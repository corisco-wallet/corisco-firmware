use std::collections::BTreeMap;
use std::fmt;
use std::time::{Duration, Instant};

use crate::invoice::{payment_code, Invoice, InvoiceError};
use crate::taproot::{lightning_htlc, pay_to_key, Script};
use crate::tx::{PrevOut, Transaction};

/// Long enough for a payment made of many coins to be signed. The limits, not this, are what bound
/// the risk.
pub const APPROVAL_TTL: Duration = Duration::from_secs(600);

/// The flat fee the SDK takes off a transaction (`DEFAULT_FEE_SATS`).
const TRANSACTION_FEE_SATS: u64 = 955;

/// All the bitcoin there can be. Keeps every digit of an amount on the device's screen.
const MAX_SATS: u64 = 2_100_000_000_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    Transaction,
    NoApproval,
    Expired,
    OverLimit,
    Destination,
    Fee,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            Self::Transaction => "transaction can't be read",
            Self::NoApproval => "no payment approved on device",
            Self::Expired => "payment approval expired",
            Self::OverLimit => "more than the approved amount",
            Self::Destination => "transaction doesn't pay the approved invoice",
            Self::Fee => "transaction fee too high",
        })
    }
}

/// A Lightning payment to show to the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentRequest {
    pub sats: u64,
    pub max_fee_sats: u64,
    /// The most the provider may get in exchange for smaller coins. The device can't check that they
    /// come back.
    pub max_swap_sats: u64,
    /// Written by the payee, so it proves nothing.
    pub description: String,
    /// The letters after "pp5" in the invoice. Only these say who gets paid: anyone can copy the
    /// rest of an invoice, its ending included, as the device can't check who signed it.
    pub payment_code: String,
    limit_sats: u64,
    htlc_script: Script,
    provider_script: Script,
}

impl PaymentRequest {
    /// `chosen_sats` only counts for an invoice without an amount.
    pub fn new(
        invoice: &str,
        chosen_sats: Option<u64>,
        max_fee_sats: u64,
        max_swap_sats: u64,
        identity_key: &[u8; 33],
    ) -> Result<Self, InvoiceError> {
        let Invoice { network, payment_hash, sats, description } = Invoice::parse(invoice)?;
        let sats = sats.or(chosen_sats).filter(|sats| *sats > 0).ok_or(InvoiceError::Amount)?;
        let limit_sats =
            sats.checked_add(max_fee_sats).filter(|limit| *limit <= MAX_SATS).ok_or(InvoiceError::Amount)?;
        if max_swap_sats > MAX_SATS {
            return Err(InvoiceError::Amount);
        }
        let provider_key = network.provider_key();
        Ok(Self {
            sats,
            max_fee_sats,
            max_swap_sats,
            description,
            payment_code: payment_code(&payment_hash),
            limit_sats,
            htlc_script: lightning_htlc(&payment_hash, &provider_key, identity_key).ok_or(InvoiceError::Format)?,
            provider_script: pay_to_key(&provider_key).ok_or(InvoiceError::Format)?,
        })
    }

    pub fn approve(self, now: Instant) -> Approval {
        Approval { payment: self, expires_at: now + APPROVAL_TTL, paid: Coins::default(), swapped: Coins::default() }
    }
}

/// A payment the user accepted on the device.
pub struct Approval {
    payment: PaymentRequest,
    expires_at: Instant,
    paid: Coins,
    swapped: Coins,
}

/// Value of each coin signed away so far, by leaf id.
#[derive(Default)]
struct Coins(BTreeMap<String, u64>);

impl Coins {
    /// A coin counts once and in full, however many versions of its transaction get signed.
    fn add(&mut self, leaf_id: &str, sats: u64, limit_sats: u64) -> Result<(), Refused> {
        let others = self.0.iter().filter(|(id, _)| *id != leaf_id).map(|(_, sats)| sats).sum::<u64>();
        let sats = sats.max(self.0.get(leaf_id).copied().unwrap_or(0));
        if others.saturating_add(sats) > limit_sats {
            return Err(Refused::OverLimit);
        }
        self.0.insert(leaf_id.to_owned(), sats);
        Ok(())
    }
}

/// A transaction the phone wants signed with the key of `leaf_id`.
pub struct Spend<'a> {
    pub leaf_id: &'a str,
    pub transaction: &'a Transaction,
    pub prevouts: &'a [PrevOut],
    pub has_adaptor: bool,
}

impl Spend<'_> {
    /// Returns the hash to sign if that needs no further tap: the money stays with the user, or
    /// goes where they approved. `leaf_public_key` is only worked out when needed, being slow.
    pub fn check(
        &self,
        leaf_public_key: impl FnOnce() -> Option<[u8; 33]>,
        approval: Option<&mut Approval>,
        now: Instant,
    ) -> Result<[u8; 32], Refused> {
        let hash = self.transaction.sighash(self.prevouts).ok_or(Refused::Transaction)?;
        let ([coin], [output, anchors @ ..]) = (self.prevouts, &self.transaction.outputs[..]) else {
            return Err(Refused::Transaction);
        };
        if anchors.iter().any(|anchor| anchor.sats != 0) {
            return Err(Refused::Destination);
        }
        if output.sats.saturating_add(TRANSACTION_FEE_SATS) < coin.sats {
            return Err(Refused::Fee);
        }

        if !self.has_adaptor && output.script == coin.script {
            return Ok(hash);
        }
        let refusal = if approval.is_some() { Refused::Destination } else { Refused::NoApproval };
        if let Some(approval) = approval {
            let Approval { payment, expires_at, paid, swapped } = approval;
            // An adaptor doesn't prove that this is a swap: a hacked phone can turn the result into
            // an ordinary signature. Only the limit the user saw protects coins sent this way.
            let (destination, coins, limit_sats) = if self.has_adaptor {
                (&payment.provider_script, swapped, payment.max_swap_sats)
            } else {
                (&payment.htlc_script, paid, payment.limit_sats)
            };
            if output.script == *destination {
                if now >= *expires_at {
                    return Err(Refused::Expired);
                }
                coins.add(self.leaf_id, coin.sats, limit_sats)?;
                return Ok(hash);
            }
        }
        let pays_own_key =
            || leaf_public_key().and_then(|key| pay_to_key(&key)).is_some_and(|own| output.script == own);
        if !self.has_adaptor && pays_own_key() {
            return Ok(hash);
        }
        Err(refusal)
    }
}
