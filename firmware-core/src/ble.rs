//! BLE GATT signing service between the phone app and the device's keys.
//!
//! Uses NimBLE (`esp32-nimble`), not Bluedroid: the controller rejects Bluedroid's advertising on
//! this chip/IDF version ("Cmd Disallowed").
//!
//! Framing: one request in flight; the first frame is `[len_lo, len_hi, payload...]` and the rest
//! are raw payload, so nothing depends on a large MTU. Responses are indications, each sent only
//! after the previous one is confirmed, which gives in-order delivery without a custom ACK.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use corisco_crypto_core::frost::{NonceCommitment, SigningCommitments, SigningNonces};
use corisco_crypto_core::SparkKeyRoots;
use esp32_nimble::utilities::mutex::Mutex as NimbleMutex;
use esp32_nimble::utilities::BleUuid;
use esp32_nimble::{enums::*, BLEAdvertisementData, BLECharacteristic, BLEDevice, NimbleProperties};
use frost_secp256k1_tr::Identifier;
use log::info;

use corisco_policy::{Approval, ClaimedLeaves, Consent, PaymentRequest, PrevOut, Spend, Transaction, UncheckedClaims};
use corisco_protocol::login::{self, Access, LoginGate, PromptId, SessionId};
pub use corisco_protocol::{DeviceInfo, REQUEST_CHARACTERISTIC_UUID, RESPONSE_CHARACTERISTIC_UUID, SERVICE_UUID};
use corisco_protocol::{
    KeyDerivationRef, LoginOutcome, PrevOutWire, Request, Response, ShareWire, StatechainCommitment,
};

use crate::pending::PendingStore;

const DEFAULT_ATT_MTU: u16 = 23;
const ATT_OVERHEAD: u16 = 3;

/// The app waits for the answer and sends nothing else meanwhile, so a prompt can't stay open.
const PROMPT_TIMEOUT: Duration = Duration::from_secs(60);

const CLAIM_MISSED: &str = "receiving was not confirmed on the device, try again in a few minutes";

fn uuid(id: u128) -> BleUuid {
    BleUuid::Uuid128(id.to_le_bytes())
}

fn resolve_private_key(roots: &SparkKeyRoots, d: &KeyDerivationRef) -> Result<[u8; 32], String> {
    match d {
        KeyDerivationRef::Leaf { leaf_id } => roots.derive_leaf_key(leaf_id).map_err(|e| e.to_string()),
        KeyDerivationRef::Deposit => Ok(roots.deposit.private_key),
        KeyDerivationRef::StaticDeposit { idx } => roots.static_deposit_private_key(*idx).map_err(|e| e.to_string()),
        KeyDerivationRef::Ecies { ciphertext } => {
            let plaintext = corisco_crypto_core::decrypt_ecies(ciphertext, &roots.identity.private_key)?;
            plaintext
                .try_into()
                .map_err(|v: Vec<u8>| format!("decrypted ECIES payload was {} bytes, expected 32", v.len()))
        }
        KeyDerivationRef::Random => Ok(corisco_crypto_core::random_private_key()),
    }
}

/// `ShareWire` lives in `corisco-protocol`, so this can't be a `From` impl (orphan rule).
fn share_wire(vs: corisco_crypto_core::vss::VerifiableSecretShare) -> ShareWire {
    ShareWire {
        threshold: vs.share.threshold as u32,
        index: vs.share.index,
        share: vs.share.share.to_vec(),
        proofs: vs.proofs.iter().map(|p| p.to_vec()).collect(),
    }
}

/// Splits `first - second` between Spark's operators. Check where `first` comes from, or ask the
/// user, before calling this.
fn split_difference(
    roots: &SparkKeyRoots,
    first: &KeyDerivationRef,
    second: &KeyDerivationRef,
    threshold: u32,
    num_shares: u32,
) -> Result<Vec<ShareWire>, String> {
    let difference = corisco_crypto_core::subtract_private_keys(
        &resolve_private_key(roots, first)?,
        &resolve_private_key(roots, second)?,
    );
    let shares =
        corisco_crypto_core::vss::split_secret_with_proofs(&difference, threshold as usize, num_shares as usize)?;
    Ok(shares.into_iter().map(share_wire).collect())
}

fn parse_commitments(
    commitments: Vec<StatechainCommitment>,
) -> Result<BTreeMap<Identifier, SigningCommitments>, String> {
    commitments
        .into_iter()
        .map(|commitment| {
            let id = Identifier::deserialize(&commitment.identifier).map_err(|e| format!("{e:?}"))?;
            let hiding = NonceCommitment::deserialize(&commitment.hiding).map_err(|e| format!("{e:?}"))?;
            let binding = NonceCommitment::deserialize(&commitment.binding).map_err(|e| format!("{e:?}"))?;
            Ok((id, SigningCommitments::new(hiding, binding)))
        })
        .collect()
}

fn err(message: impl std::fmt::Display) -> Response {
    Response::Error { message: message.to_string() }
}

/// Every decoded request goes through here: nothing reaches `handle_request` before the login gate.
/// Never waits for the user, since it runs on the NimBLE host task.
fn admit_request(signer: &Arc<Signer>, responder: &mut ResponseChannel, request: Request) -> Option<Response> {
    let access = {
        let mut login = signer.login.lock().unwrap();
        let access = login.check(responder.conn_handle, &request);
        responder.session = login.session();
        access
    };
    match access {
        Access::Allow => handle_request(signer, responder.clone(), request),
        Access::Reject(response) => Some(response),
        Access::Prompt(prompt) => {
            let responder = responder.clone();
            let login = Box::new(LoginConfirmationRequest { prompt, request, signer: signer.clone(), responder });
            if signer.confirm_tx.send(Confirmation::Login(login)).is_err() {
                return Some(err("no confirmation receiver (UI thread gone?)"));
            }
            None
        }
    }
}

/// Returns `None` when the work is deferred: fresh EC math overflows the NimBLE host task's stack,
/// and RAM is too tight to grow that stack without starving NimBLE's own buffers.
fn handle_request(signer: &Arc<Signer>, responder: ResponseChannel, req: Request) -> Option<Response> {
    let roots = &signer.roots;
    let defer = |work: Work| -> Option<Response> {
        if signer.work_tx.send(DeferredRequest(work)).is_err() {
            return Some(err("no deferred-work receiver (main thread gone?)"));
        }
        None
    };
    Some(match req {
        Request::Commit => return defer(Work::Commit { signer: signer.clone(), responder }),
        Request::GetLeafPublicKey { leaf_id } => {
            return defer(Work::GetLeafPublicKey { signer: signer.clone(), leaf_id, responder })
        }
        // No app uses it, and a signature over unknown bytes could take a payment's refund.
        Request::SignSchnorrIdentity { .. } => err("SignSchnorrIdentity is not supported"),
        Request::SignEcdsaIdentity { message, compact } => {
            return defer(Work::SignEcdsaIdentity { signer: signer.clone(), message, compact, responder })
        }
        Request::Sign {
            commitment_id,
            leaf_id,
            message,
            statechain_commitments,
            verifying_key,
            adaptor_public_key,
            requires_confirmation,
            amount_sats,
            destination,
        } => {
            let Some((nonce, self_commitment)) = signer.pending_commitments.lock().unwrap().take(commitment_id) else {
                return Some(err(format!("unknown or already-used commitment_id: {commitment_id}")));
            };

            let leaf_key = match roots.derive_leaf_key(&leaf_id) {
                Ok(k) => k,
                Err(e) => return Some(err(format!("{e:?}"))),
            };

            let statechain_commitments = match parse_commitments(statechain_commitments) {
                Ok(commitments) => commitments,
                Err(e) => return Some(err(e)),
            };

            // Boxed: mpsc allocates ~31 slots per block, and by value this struct makes that a
            // ~20KB allocation on a chip short of contiguous internal RAM.
            let confirm_req = Box::new(SignConfirmationRequest {
                leaf_id,
                message,
                leaf_key,
                nonce,
                self_commitment,
                statechain_commitments,
                verifying_key,
                adaptor_public_key,
                amount_sats,
                destination,
                responder,
            });
            // Default deny: only a leaf this device saw being claimed may skip the prompt, and the
            // phone's flag can only add one. On-device blind signing mode overrides both.
            let claimed = signer.claimed_leaves.lock().unwrap().contains(
                confirm_req.responder.session,
                &confirm_req.leaf_id,
                Instant::now(),
            );
            let needs_prompt = requires_confirmation || !claimed;
            if needs_prompt && !signer.blind_signing.load(Ordering::Relaxed) {
                if signer.confirm_tx.send(Confirmation::Sign(confirm_req)).is_err() {
                    return Some(err("no confirmation receiver (UI thread gone?)"));
                }
            } else if signer.work_tx.send(DeferredRequest(Work::AutoSign { req: confirm_req })).is_err() {
                return Some(err("no deferred-work receiver (main thread gone?)"));
            }
            return None;
        }
        Request::GetIdentityPublicKey => {
            Response::PublicKey { public_key: roots.identity.public_key_compressed().to_vec() }
        }
        Request::GetDepositPublicKey => {
            Response::PublicKey { public_key: roots.deposit.public_key_compressed().to_vec() }
        }
        Request::GetDeviceInfo => Response::DeviceInfo(signer.device_info.clone()),
        Request::ConfirmLogin => err("ConfirmLogin is answered by the login gate"),
        Request::SubtractAndSplitSecretWithProofs { first, second, threshold, num_shares } => {
            let Some(claimed_leaf_id) = KeyDerivationRef::claim_leaf_id(&first, &second).map(str::to_owned) else {
                return Some(err("SubtractAndSplitSecretWithProofs only tweaks an incoming key onto a leaf"));
            };
            let scope = (responder.session, signer.blind_signing.load(Ordering::Relaxed));
            let claim = Work::SubtractAndSplitSecretWithProofs {
                signer: signer.clone(),
                first,
                second,
                claimed_leaf_id,
                threshold,
                num_shares,
                responder,
            };
            // Also with blind signing on: the answer can tell the phone a coin's key, which it would
            // still have after blind signing is turned off.
            let consent = signer.unchecked_claims.lock().unwrap().request(scope, Instant::now());
            match consent {
                Consent::Allowed => return defer(claim),
                Consent::Refused => err("receiving was not allowed on the device"),
                Consent::Missed => err(CLAIM_MISSED),
                Consent::Ask => {
                    let claim = Box::new(UncheckedClaimRequest { claim, signer: signer.clone(), scope });
                    if signer.confirm_tx.send(Confirmation::UncheckedClaim(claim)).is_err() {
                        return Some(err("no confirmation receiver (UI thread gone?)"));
                    }
                    return None;
                }
            }
        }
        Request::DecryptEciesToPublicKey { ciphertext } => {
            return defer(Work::DecryptEciesToPublicKey { signer: signer.clone(), ciphertext, responder })
        }
        Request::SubtractSplitAndEncrypt { first, second, receiver_public_key, threshold, num_shares } => {
            return defer(Work::SubtractSplitAndEncrypt {
                signer: signer.clone(),
                first,
                second,
                receiver_public_key,
                threshold,
                num_shares,
                responder,
            })
        }
        Request::ApprovePayment { invoice, amount_sats, max_fee_sats, max_swap_sats } => {
            return defer(Work::ApprovePayment {
                signer: signer.clone(),
                invoice,
                amount_sats,
                max_fee_sats,
                max_swap_sats,
                responder,
            })
        }
        Request::SignTx {
            commitment_id,
            leaf_id,
            transaction,
            prevouts,
            statechain_commitments,
            verifying_key,
            adaptor_public_key,
        } => {
            return defer(Work::SignTx(Box::new(SignTxRequest {
                signer: signer.clone(),
                commitment_id,
                leaf_id,
                transaction,
                prevouts,
                statechain_commitments,
                verifying_key,
                adaptor_public_key,
                responder,
            })))
        }
        Request::ClaimLeaf { leaf_id, transfer_id, ciphertext, sender_signature, threshold, num_shares } => {
            return defer(Work::ClaimLeaf(Box::new(ClaimLeafRequest {
                signer: signer.clone(),
                leaf_id,
                transfer_id,
                ciphertext,
                sender_signature,
                threshold,
                num_shares,
                responder,
            })))
        }
    })
}

#[derive(Default)]
struct RequestReassembly {
    expected_len: Option<usize>,
    buf: Vec<u8>,
}

// A nonce left in RAM after use is a key-leak risk; fail the build if a dependency bump drops wipe-on-drop.
const _: fn() = || {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<SigningNonces>();
};

struct Signer {
    roots: SparkKeyRoots,
    pending_commitments: Mutex<PendingStore<(SigningNonces, SigningCommitments)>>,
    next_commitment_id: AtomicU32,
    claimed_leaves: Mutex<ClaimedLeaves<SessionId>>,
    unchecked_claims: Mutex<UncheckedClaims<ConsentScope>>,
    /// The payment the user approved, and the session it was approved in.
    approval: Mutex<Option<(SessionId, Approval)>>,
    login: Arc<Mutex<LoginGate>>,
    confirm_tx: mpsc::Sender<Confirmation>,
    work_tx: mpsc::Sender<DeferredRequest>,
    /// The on-device blind signing setting; `true` auto-signs every `Sign` regardless of the app's flag.
    blind_signing: Arc<AtomicBool>,
    device_info: DeviceInfo,
}

/// Set while an indication is unconfirmed; `on_notify_tx` clears it so the next frame can go.
#[derive(Default)]
struct IndicateState {
    awaiting_confirm: bool,
}

/// Everything needed to answer a connection later, from another thread.
#[derive(Clone)]
struct ResponseChannel {
    response_characteristic: Arc<NimbleMutex<BLECharacteristic>>,
    indicate_state: Arc<Mutex<IndicateState>>,
    indicate_cv: Arc<Condvar>,
    conn_handle: u16,
    login: Arc<Mutex<LoginGate>>,
    /// Connection handles get reused, so this is what ties an answer to its own login.
    session: SessionId,
}

impl ResponseChannel {
    fn is_live(&self) -> bool {
        self.login.lock().unwrap().is_current(self.session)
    }

    fn send(&self, response: &Response) {
        match postcard::to_allocvec(response) {
            Ok(encoded) => send_response_frames(self, &encoded),
            Err(e) => log::warn!("ble: failed to encode response: {e:?}"),
        }
    }
}

/// Something the user has to accept or decline on the device.
pub enum Confirmation {
    Login(Box<LoginConfirmationRequest>),
    /// One signature from an app older than `SignTx`, whose details the device can't check.
    Sign(Box<SignConfirmationRequest>),
    Payment(Box<PaymentConfirmationRequest>),
    /// Receiving with an app older than `ClaimLeaf`, or from someone other than the provider.
    UncheckedClaim(Box<UncheckedClaimRequest>),
}

impl Confirmation {
    /// `false` once the login that asked has ended; the prompt must then be dropped unanswered.
    pub fn is_live(&self) -> bool {
        match self {
            Self::Login(req) => req.responder.is_live(),
            Self::Sign(req) => req.responder.is_live(),
            Self::Payment(req) => req.responder.is_live(),
            Self::UncheckedClaim(req) => req.claim.responder().is_live(),
        }
    }

    /// How long the user has to answer before `dismiss` must be called.
    pub fn timeout(&self) -> Option<Duration> {
        match self {
            Self::Login(_) => Some(login::LOGIN_TIMEOUT),
            Self::Payment(_) | Self::UncheckedClaim(_) => Some(PROMPT_TIMEOUT),
            Self::Sign(_) => None,
        }
    }

    /// Called from the UI thread.
    pub fn complete(self, accept: bool) {
        match self {
            Self::Login(req) if accept => complete_login(*req, LoginOutcome::Approved),
            Self::Login(req) => complete_login(*req, LoginOutcome::Declined),
            Self::Sign(req) => complete_sign(req, accept),
            Self::Payment(req) => complete_payment(*req, accept),
            Self::UncheckedClaim(req) => complete_unchecked_claim(*req, accept),
        }
    }

    /// The prompt closed without an answer from the user. Called from the UI thread.
    pub fn dismiss(self) {
        match self {
            Self::Login(req) => complete_login(*req, LoginOutcome::TimedOut),
            Self::UncheckedClaim(req) => dismiss_unchecked_claim(*req),
            other => other.complete(false),
        }
    }
}

/// The request that triggered a login prompt, held until the user answers.
pub struct LoginConfirmationRequest {
    prompt: PromptId,
    request: Request,
    signer: Arc<Signer>,
    responder: ResponseChannel,
}

fn complete_login(login: LoginConfirmationRequest, outcome: LoginOutcome) {
    let LoginConfirmationRequest { prompt, request, signer, responder } = login;
    let resolved = signer.login.lock().unwrap().resolve(prompt, outcome);
    if !resolved {
        return;
    }
    let response = match (request, outcome) {
        (Request::ConfirmLogin, outcome) => Some(Response::LoginResult { outcome }),
        (request, LoginOutcome::Approved) => handle_request(&signer, responder.clone(), request),
        (_, outcome) => Some(login::refusal(outcome)),
    };
    if let Some(response) = response {
        responder.send(&response);
    }
}

/// A validated `Sign` request waiting on the on-screen confirmation.
pub struct SignConfirmationRequest {
    pub leaf_id: String,
    pub message: Vec<u8>,
    leaf_key: [u8; 32],
    nonce: SigningNonces,
    self_commitment: SigningCommitments,
    statechain_commitments: BTreeMap<Identifier, SigningCommitments>,
    verifying_key: Vec<u8>,
    adaptor_public_key: Option<Vec<u8>>,
    pub amount_sats: Option<u64>,
    pub destination: Option<String>,
    responder: ResponseChannel,
}

/// Signs on accept or answers with an error on decline.
fn complete_sign(req: Box<SignConfirmationRequest>, accept: bool) {
    if !req.responder.is_live() {
        return;
    }
    let response = if !accept {
        err("declined on device")
    } else {
        match corisco_crypto_core::frost::frost_sign(
            &req.message,
            &req.leaf_key,
            &req.nonce,
            req.self_commitment,
            req.statechain_commitments,
            &req.verifying_key,
            req.adaptor_public_key.as_deref(),
        ) {
            Ok(share_bytes) => Response::Sign { signature_share: share_bytes },
            Err(e) => err(format!("{e:?}")),
        }
    };
    req.responder.send(&response);
}

/// A payment waiting for the one tap that covers all its signatures.
pub struct PaymentConfirmationRequest {
    pub payment: PaymentRequest,
    signer: Arc<Signer>,
    responder: ResponseChannel,
}

fn complete_payment(request: PaymentConfirmationRequest, accept: bool) {
    let PaymentConfirmationRequest { payment, signer, responder } = request;
    if !responder.is_live() {
        return;
    }
    *signer.approval.lock().unwrap() = accept.then(|| (responder.session, payment.approve(Instant::now())));
    responder.send(&Response::PaymentApproval { approved: accept });
}

/// What an answer about unchecked claims covers: one login, while blind signing stays on or off.
type ConsentScope = (SessionId, bool);

/// A claim the device can't check, held until the user decides.
pub struct UncheckedClaimRequest {
    claim: Work,
    signer: Arc<Signer>,
    scope: ConsentScope,
}

fn complete_unchecked_claim(request: UncheckedClaimRequest, accept: bool) {
    let UncheckedClaimRequest { claim, signer, scope } = request;
    if !signer.unchecked_claims.lock().unwrap().answer(scope, accept) {
        return;
    }
    if accept {
        run_deferred(DeferredRequest(claim));
    } else if claim.responder().is_live() {
        claim.responder().send(&err("receiving was not allowed on the device"));
    }
}

fn dismiss_unchecked_claim(request: UncheckedClaimRequest) {
    let UncheckedClaimRequest { claim, signer, scope } = request;
    if signer.unchecked_claims.lock().unwrap().dismiss(scope, Instant::now()) && claim.responder().is_live() {
        claim.responder().send(&err(CLAIM_MISSED));
    }
}

struct SignTxRequest {
    signer: Arc<Signer>,
    commitment_id: u32,
    leaf_id: String,
    transaction: Vec<u8>,
    prevouts: Vec<PrevOutWire>,
    statechain_commitments: Vec<StatechainCommitment>,
    verifying_key: Vec<u8>,
    adaptor_public_key: Option<Vec<u8>>,
    responder: ResponseChannel,
}

impl SignTxRequest {
    fn sign(self) -> Result<Response, String> {
        // Taken first, so a refused request still uses up its nonce.
        let pending = self.signer.pending_commitments.lock().unwrap().take(self.commitment_id);
        let (nonce, self_commitment) =
            pending.ok_or_else(|| format!("unknown or already-used commitment_id: {}", self.commitment_id))?;
        let message = self.message_to_sign()?;
        let leaf_key = self.signer.roots.derive_leaf_key(&self.leaf_id).map_err(|e| format!("{e:?}"))?;
        let signature_share = corisco_crypto_core::frost::frost_sign(
            &message,
            &leaf_key,
            &nonce,
            self_commitment,
            parse_commitments(self.statechain_commitments)?,
            &self.verifying_key,
            self.adaptor_public_key.as_deref(),
        )
        .map_err(|e| format!("{e:?}"))?;
        Ok(Response::Sign { signature_share })
    }

    fn message_to_sign(&self) -> Result<[u8; 32], String> {
        let transaction = Transaction::parse(&self.transaction).ok_or("transaction can't be read")?;
        let prevouts: Vec<PrevOut> =
            self.prevouts.iter().map(|p| PrevOut { sats: p.sats, script: p.script.clone() }).collect();
        if self.signer.blind_signing.load(Ordering::Relaxed) {
            return transaction.sighash(&prevouts).ok_or_else(|| "transaction doesn't match its prevouts".into());
        }
        let spend = Spend {
            leaf_id: &self.leaf_id,
            transaction: &transaction,
            prevouts: &prevouts,
            has_adaptor: self.adaptor_public_key.is_some(),
        };
        let mut approval = self.signer.approval.lock().unwrap();
        let approval = approval.as_mut().filter(|(session, _)| *session == self.responder.session);
        spend
            .check(
                || self.signer.roots.derive_leaf_public_key(&self.leaf_id).ok(),
                approval.map(|(_, approval)| approval),
                Instant::now(),
            )
            .map_err(|refused| format!("not signed: {refused}"))
    }
}

struct ClaimLeafRequest {
    signer: Arc<Signer>,
    leaf_id: String,
    transfer_id: String,
    ciphertext: Vec<u8>,
    sender_signature: Vec<u8>,
    threshold: u32,
    num_shares: u32,
    responder: ResponseChannel,
}

impl ClaimLeafRequest {
    fn claim(self) -> Result<Response, String> {
        let Self { signer, leaf_id, transfer_id, ciphertext, sender_signature, threshold, num_shares, .. } = self;
        if !corisco_policy::is_sent_by_provider(&leaf_id, &transfer_id, &ciphertext, &sender_signature) {
            return Err("the sender is not the Spark service provider".into());
        }
        let shares = split_difference(
            &signer.roots,
            &KeyDerivationRef::Ecies { ciphertext },
            &KeyDerivationRef::Leaf { leaf_id },
            threshold,
            num_shares,
        )?;
        Ok(Response::Shares { shares })
    }
}

/// Work moved off the NimBLE host task's stack (see `handle_request`).
pub struct DeferredRequest(Work);

enum Work {
    Commit {
        signer: Arc<Signer>,
        responder: ResponseChannel,
    },
    GetLeafPublicKey {
        signer: Arc<Signer>,
        leaf_id: String,
        responder: ResponseChannel,
    },
    SignEcdsaIdentity {
        signer: Arc<Signer>,
        message: Vec<u8>,
        compact: bool,
        responder: ResponseChannel,
    },
    SubtractAndSplitSecretWithProofs {
        signer: Arc<Signer>,
        first: KeyDerivationRef,
        second: KeyDerivationRef,
        claimed_leaf_id: String,
        threshold: u32,
        num_shares: u32,
        responder: ResponseChannel,
    },
    DecryptEciesToPublicKey {
        signer: Arc<Signer>,
        ciphertext: Vec<u8>,
        responder: ResponseChannel,
    },
    /// A `Sign` that needs no on-screen confirmation.
    AutoSign {
        req: Box<SignConfirmationRequest>,
    },
    SubtractSplitAndEncrypt {
        signer: Arc<Signer>,
        first: KeyDerivationRef,
        second: KeyDerivationRef,
        receiver_public_key: Vec<u8>,
        threshold: u32,
        num_shares: u32,
        responder: ResponseChannel,
    },
    ApprovePayment {
        signer: Arc<Signer>,
        invoice: String,
        amount_sats: Option<u64>,
        max_fee_sats: u64,
        max_swap_sats: u64,
        responder: ResponseChannel,
    },
    SignTx(Box<SignTxRequest>),
    ClaimLeaf(Box<ClaimLeafRequest>),
}

impl Work {
    fn responder(&self) -> &ResponseChannel {
        match self {
            Self::Commit { responder, .. }
            | Self::GetLeafPublicKey { responder, .. }
            | Self::SignEcdsaIdentity { responder, .. }
            | Self::SubtractAndSplitSecretWithProofs { responder, .. }
            | Self::DecryptEciesToPublicKey { responder, .. }
            | Self::SubtractSplitAndEncrypt { responder, .. }
            | Self::ApprovePayment { responder, .. } => responder,
            Self::AutoSign { req } => &req.responder,
            Self::SignTx(req) => &req.responder,
            Self::ClaimLeaf(req) => &req.responder,
        }
    }
}

/// Runs deferred work on the main thread, whose stack is sized for curve math. Work left over from
/// an earlier login is dropped: the current one doesn't cover it.
pub fn run_deferred(req: DeferredRequest) {
    if !req.0.responder().is_live() {
        return;
    }
    match req.0 {
        Work::Commit { signer, responder } => {
            let response = match corisco_crypto_core::frost::frost_commit(&signer.roots.identity.private_key) {
                Ok((nonce, commitment)) => match (commitment.hiding().serialize(), commitment.binding().serialize()) {
                    (Ok(hiding), Ok(binding)) => {
                        let commitment_id = signer.next_commitment_id.fetch_add(1, Ordering::Relaxed);
                        signer.pending_commitments.lock().unwrap().insert(commitment_id, (nonce, commitment));
                        Response::Commit { commitment_id, hiding, binding }
                    }
                    (Err(e), _) | (_, Err(e)) => err(format!("{e:?}")),
                },
                Err(e) => err(format!("{e:?}")),
            };
            responder.send(&response);
        }
        Work::GetLeafPublicKey { signer, leaf_id, responder } => {
            let response = match signer.roots.derive_leaf_public_key(&leaf_id) {
                Ok(pk) => Response::PublicKey { public_key: pk.to_vec() },
                Err(e) => err(format!("{e:?}")),
            };
            responder.send(&response);
        }
        Work::SignEcdsaIdentity { signer, message, compact, responder } => {
            // DER unless `compact`: the SDK's auth flow omits `compact`, and spark_authn rejects
            // compact signatures.
            let response = match <[u8; 32]>::try_from(message.as_slice()) {
                Ok(digest) => {
                    let sig = corisco_crypto_core::sign_ecdsa_prehashed(&signer.roots.identity.private_key, &digest);
                    let signature = if compact { sig.to_bytes().to_vec() } else { sig.to_der().to_bytes().to_vec() };
                    Response::Signature { signature }
                }
                Err(_) => err("message must be exactly 32 bytes (a digest)"),
            };
            responder.send(&response);
        }
        Work::SubtractAndSplitSecretWithProofs {
            signer,
            first,
            second,
            claimed_leaf_id,
            threshold,
            num_shares,
            responder,
        } => {
            let response = match split_difference(&signer.roots, &first, &second, threshold, num_shares) {
                Ok(shares) => {
                    // Nothing reads this while blind signing is on, and it must not outlast it.
                    if !signer.blind_signing.load(Ordering::Relaxed) {
                        let mut claimed_leaves = signer.claimed_leaves.lock().unwrap();
                        claimed_leaves.add(responder.session, claimed_leaf_id, Instant::now());
                    }
                    Response::Shares { shares }
                }
                Err(e) => err(e),
            };
            responder.send(&response);
        }
        Work::DecryptEciesToPublicKey { signer, ciphertext, responder } => {
            let response = match corisco_crypto_core::decrypt_ecies(&ciphertext, &signer.roots.identity.private_key) {
                Ok(plaintext) => match <[u8; 32]>::try_from(plaintext.as_slice()) {
                    Ok(private_key) => {
                        let public_key = corisco_crypto_core::private_key_to_public_key_compressed(&private_key);
                        Response::PublicKey { public_key: public_key.to_vec() }
                    }
                    Err(_) => err(format!("decrypted ECIES payload was {} bytes, expected 32", plaintext.len())),
                },
                Err(e) => err(e),
            };
            responder.send(&response);
        }
        Work::AutoSign { req } => complete_sign(req, true),
        Work::ApprovePayment { signer, invoice, amount_sats, max_fee_sats, max_swap_sats, responder } => {
            let identity_key = signer.roots.identity.public_key_compressed();
            let payment = match PaymentRequest::new(&invoice, amount_sats, max_fee_sats, max_swap_sats, &identity_key) {
                Ok(payment) => payment,
                Err(e) => {
                    responder.send(&err(format!("can't read the invoice: {e:?}")));
                    return;
                }
            };
            if signer.blind_signing.load(Ordering::Relaxed) {
                responder.send(&Response::PaymentApproval { approved: true });
                return;
            }
            let confirm_tx = signer.confirm_tx.clone();
            let request = Box::new(PaymentConfirmationRequest { payment, signer, responder });
            if confirm_tx.send(Confirmation::Payment(request)).is_err() {
                log::error!("ble: no confirmation receiver (UI thread gone?)");
            }
        }
        Work::SignTx(request) => {
            let responder = request.responder.clone();
            responder.send(&request.sign().unwrap_or_else(err));
        }
        Work::ClaimLeaf(request) => {
            let responder = request.responder.clone();
            responder.send(&request.claim().unwrap_or_else(err));
        }
        Work::SubtractSplitAndEncrypt {
            signer,
            first,
            second,
            receiver_public_key,
            threshold,
            num_shares,
            responder,
        } => {
            if !KeyDerivationRef::is_leaf_swap(&first, &second) {
                responder.send(&err("SubtractSplitAndEncrypt only swaps a leaf key for a random one"));
                return;
            }
            if !corisco_policy::is_provider_key(&receiver_public_key) {
                responder.send(&err("SubtractSplitAndEncrypt only encrypts to the Spark service provider"));
                return;
            }
            let response =
                match (resolve_private_key(&signer.roots, &first), resolve_private_key(&signer.roots, &second)) {
                    (Ok(a), Ok(b)) => {
                        let diff = corisco_crypto_core::subtract_private_keys(&a, &b);
                        match corisco_crypto_core::vss::split_secret_with_proofs(
                            &diff,
                            threshold as usize,
                            num_shares as usize,
                        ) {
                            Ok(shares) => match <[u8; 33]>::try_from(receiver_public_key.as_slice()) {
                                Ok(receiver_public_key) => {
                                    match corisco_crypto_core::encrypt_ecies(&b, &receiver_public_key) {
                                        Ok(secret_cipher) => Response::SubtractSplitAndEncrypt {
                                            shares: shares.into_iter().map(share_wire).collect(),
                                            secret_cipher,
                                        },
                                        Err(e) => err(e),
                                    }
                                }
                                Err(_) => err(format!(
                                    "receiver_public_key must be 33 bytes, got {}",
                                    receiver_public_key.len()
                                )),
                            },
                            Err(e) => err(e),
                        }
                    }
                    (Err(e), _) | (_, Err(e)) => err(e),
                };
            responder.send(&response);
        }
    }
}

/// Sends `payload` as MTU-sized indications, blocking until each one is confirmed.
fn send_response_frames(channel: &ResponseChannel, payload: &[u8]) {
    let ResponseChannel { response_characteristic, indicate_state, indicate_cv, conn_handle, .. } = channel;
    let conn_handle = *conn_handle;
    let mtu = unsafe { esp_idf_svc::sys::ble_att_mtu(conn_handle) };
    let mtu = if mtu == 0 { DEFAULT_ATT_MTU } else { mtu };
    let chunk_size = mtu.saturating_sub(ATT_OVERHEAD).max(1) as usize;

    let len = (payload.len() as u16).to_le_bytes();
    let mut frames: Vec<Vec<u8>> = Vec::new();

    let mut first = Vec::with_capacity(chunk_size);
    first.extend_from_slice(&len);
    let first_payload_room = chunk_size.saturating_sub(2);
    let (first_chunk, mut rest) = payload.split_at(payload.len().min(first_payload_room));
    first.extend_from_slice(first_chunk);
    frames.push(first);

    while !rest.is_empty() {
        let take = rest.len().min(chunk_size);
        let (chunk, remainder) = rest.split_at(take);
        frames.push(chunk.to_vec());
        rest = remainder;
    }

    for frame in frames {
        let mut state = indicate_state.lock().unwrap();
        while state.awaiting_confirm {
            state = indicate_cv.wait(state).unwrap();
        }
        // Checked per frame: the wait above can outlast the connection.
        if !channel.is_live() {
            return;
        }
        {
            let mut c = response_characteristic.lock();
            c.set_value(&frame);
            state.awaiting_confirm = true;
            if let Err(e) = c.notify_with(&frame, conn_handle) {
                log::warn!("ble: indicate failed: {e:?}");
                state.awaiting_confirm = false;
            }
        }
    }
}

/// Reassembles request frames and dispatches each complete message.
#[allow(clippy::too_many_arguments)]
fn on_request_frame(
    signer: &Arc<Signer>,
    reassembly: &Mutex<RequestReassembly>,
    response_characteristic: &Arc<NimbleMutex<BLECharacteristic>>,
    indicate_state: &Arc<Mutex<IndicateState>>,
    indicate_cv: &Arc<Condvar>,
    conn_handle: u16,
    frame: &[u8],
) {
    let complete_message = {
        let mut reassembly = reassembly.lock().unwrap();
        match reassembly.expected_len {
            None => {
                if frame.len() < 2 {
                    log::warn!("ble: first request frame too short ({} bytes)", frame.len());
                    return;
                }
                let len = u16::from_le_bytes([frame[0], frame[1]]) as usize;
                reassembly.expected_len = Some(len);
                reassembly.buf.clear();
                reassembly.buf.extend_from_slice(&frame[2..]);
            }
            Some(_) => {
                reassembly.buf.extend_from_slice(frame);
            }
        }

        let expected = reassembly.expected_len.unwrap();
        if reassembly.buf.len() < expected {
            None
        } else {
            let msg = reassembly.buf[..expected].to_vec();
            reassembly.expected_len = None;
            reassembly.buf.clear();
            Some(msg)
        }
    };

    let Some(msg) = complete_message else { return };

    let mut responder = ResponseChannel {
        response_characteristic: response_characteristic.clone(),
        indicate_state: indicate_state.clone(),
        indicate_cv: indicate_cv.clone(),
        conn_handle,
        login: signer.login.clone(),
        session: signer.login.lock().unwrap().session(),
    };

    let response = match postcard::from_bytes::<Request>(&msg) {
        Ok(req) => admit_request(signer, &mut responder, req),
        Err(e) => Some(err(format!("bad request framing/encoding: {e:?}"))),
    };

    // `None`: the deferred work sends the response later.
    if let Some(response) = response {
        responder.send(&response);
    }
}

/// Pairing passkey for the UI: with `DisplayOnly` the device itself must show it.
pub struct PasskeyDisplay {
    pub passkey: u32,
}

/// A peripheral can't advertise while connected, so these are the only two states.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BleStatus {
    Advertising,
    Connected,
}

/// Starts the GATT service and blocks forever. Failed sends to the UI are logged, never fatal.
#[allow(clippy::too_many_arguments)]
pub fn run(
    roots: SparkKeyRoots,
    passkey_tx: mpsc::Sender<PasskeyDisplay>,
    confirm_tx: mpsc::Sender<Confirmation>,
    work_tx: mpsc::Sender<DeferredRequest>,
    status_tx: mpsc::Sender<BleStatus>,
    blind_signing: Arc<AtomicBool>,
    pairing_done_tx: mpsc::Sender<()>,
    device_info: DeviceInfo,
) -> anyhow::Result<()> {
    let device = BLEDevice::take();

    // DisplayOnly: the phone asks for the passkey shown on this screen. `resolve_rpa` keeps bonded
    // iOS devices reconnecting across private-address rotation.
    device.security().set_auth(AuthReq::all()).set_io_cap(SecurityIOCap::DisplayOnly).resolve_rpa();

    let signer = Arc::new(Signer {
        roots,
        pending_commitments: Mutex::new(PendingStore::new()),
        next_commitment_id: AtomicU32::new(0),
        claimed_leaves: Mutex::new(ClaimedLeaves::new()),
        unchecked_claims: Mutex::new(UncheckedClaims::new()),
        approval: Mutex::new(None),
        login: Arc::new(Mutex::new(LoginGate::new())),
        confirm_tx,
        work_tx,
        blind_signing,
        device_info,
    });

    let reassembly = Arc::new(Mutex::new(RequestReassembly::default()));
    let server = device.get_server();

    {
        let passkey_tx = passkey_tx.clone();
        server.on_passkey_request(move || {
            let passkey = rng_passkey();
            if passkey_tx.send(PasskeyDisplay { passkey }).is_err() {
                log::warn!("ble: no receiver for passkey display (UI thread gone?)");
            }
            passkey
        });
    }
    server.on_authentication_complete(move |_, desc, result| {
        info!("ble: pairing complete for {desc:?}: {result:?}");
        if pairing_done_tx.send(()).is_err() {
            log::warn!("ble: no receiver for pairing-done signal (UI thread gone?)");
        }
    });
    {
        let status_tx = status_tx.clone();
        let signer = signer.clone();
        let reassembly = reassembly.clone();
        server.on_connect(move |_server, desc| {
            info!("ble: connected {desc:?}");
            signer.login.lock().unwrap().connected(desc.conn_handle());
            // A request cut off by a disconnect must not swallow the next connection's first one.
            *reassembly.lock().unwrap() = RequestReassembly::default();
            if status_tx.send(BleStatus::Connected).is_err() {
                log::warn!("ble: no receiver for status display (UI thread gone?)");
            }
        });
    }
    // NimBLE stops advertising on connect and never resumes, so restart it on every disconnect.
    let advertising = device.get_advertising();
    {
        let status_tx = status_tx.clone();
        let signer = signer.clone();
        server.on_disconnect(move |desc, reason| {
            info!("ble: disconnected {desc:?}: {reason:?}");
            signer.login.lock().unwrap().disconnected(desc.conn_handle());
            signer.pending_commitments.lock().unwrap().clear();
            if let Err(e) = advertising.lock().start() {
                log::error!("ble: failed to restart advertising after disconnect: {e:?}");
            }
            if status_tx.send(BleStatus::Advertising).is_err() {
                log::warn!("ble: no receiver for status display (UI thread gone?)");
            }
        });
    }

    let service = server.create_service(uuid(SERVICE_UUID));

    let response_characteristic =
        service.lock().create_characteristic(uuid(RESPONSE_CHARACTERISTIC_UUID), NimbleProperties::INDICATE);

    let indicate_state = Arc::new(Mutex::new(IndicateState::default()));
    let indicate_cv = Arc::new(Condvar::new());
    {
        let indicate_state = indicate_state.clone();
        let indicate_cv = indicate_cv.clone();
        response_characteristic.lock().on_notify_tx(move |tx| {
            log::info!("ble: indicate {:?}", tx.status());
            let mut state = indicate_state.lock().unwrap();
            state.awaiting_confirm = false;
            indicate_cv.notify_all();
        });
    }

    {
        let signer = signer.clone();
        let response_characteristic = response_characteristic.clone();
        let indicate_state = indicate_state.clone();
        let indicate_cv = indicate_cv.clone();
        let request_characteristic = service.lock().create_characteristic(
            uuid(REQUEST_CHARACTERISTIC_UUID),
            NimbleProperties::WRITE | NimbleProperties::WRITE_ENC | NimbleProperties::WRITE_AUTHEN,
        );
        request_characteristic.lock().on_write(move |args| {
            let conn_handle = args.desc().conn_handle();
            on_request_frame(
                &signer,
                &reassembly,
                &response_characteristic,
                &indicate_state,
                &indicate_cv,
                conn_handle,
                args.recv_data(),
            );
        });
    }

    BLEDevice::set_device_name(&device_name())?;
    advertising
        .lock()
        .set_data(BLEAdvertisementData::new().name(&device_name()).add_service_uuid(uuid(SERVICE_UUID)))?;
    advertising.lock().start()?;
    if status_tx.send(BleStatus::Advertising).is_err() {
        log::warn!("ble: no receiver for status display (UI thread gone?)");
    }

    info!("ble: identity pubkey {}", hex::encode(signer.roots.identity.public_key_compressed()));
    info!("ble: advertising started");

    loop {
        esp_idf_svc::hal::delay::FreeRtos::delay_ms(1000);
    }
}

/// Last 3 bytes of the BT MAC, uppercase hex: unique per chip and stable across wipes.
pub fn device_id() -> String {
    let mut mac = [0u8; 6];
    unsafe { esp_idf_svc::sys::esp_read_mac(mac.as_mut_ptr(), esp_idf_svc::sys::esp_mac_type_t_ESP_MAC_BT) };
    format!("{:02X}{:02X}{:02X}", mac[3], mac[4], mac[5])
}

/// Advertised BLE name; the app's `isSignerName` matches on the `Corisco-` prefix.
pub fn device_name() -> String {
    format!("Corisco-{}", device_id())
}

/// Random 6-digit pairing passkey from the hardware RNG.
fn rng_passkey() -> u32 {
    let mut buf = [0u8; 4];
    unsafe { esp_idf_svc::sys::esp_fill_random(buf.as_mut_ptr().cast(), buf.len()) };
    u32::from_le_bytes(buf) % 1_000_000
}
