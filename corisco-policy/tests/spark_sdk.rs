//! Checks the payment rules against transactions recorded from `@buildonspark/spark-sdk` 0.9.0
//! (throwaway keys, fake servers), and against what a hacked phone could send instead.

use std::collections::BTreeMap;
use std::time::Instant;

use corisco_policy::{Approval, InvoiceError, PaymentRequest, PrevOut, Refused, Spend, Transaction, APPROVAL_TTL};
use serde_json::Value;

const ONE_SAT: [u8; 8] = 1u64.to_le_bytes();
const FOREIGN_SCRIPT: [u8; 34] = {
    let mut script = [7; 34];
    script[0] = 0x51;
    script[1] = 0x20;
    script
};

#[derive(Clone)]
struct Recorded {
    leaf_id: String,
    leaf_public_key: [u8; 33],
    has_adaptor: bool,
    transaction: Vec<u8>,
    prevout: PrevOut,
    hash: [u8; 32],
}

fn recording() -> Value {
    serde_json::from_str(include_str!("fixtures/spark-sdk-0.9.0.json")).unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn recorded(name: &str) -> Vec<Recorded> {
    let recording = recording();
    let spends = recording[name].as_array().unwrap().iter().map(|spend| Recorded {
        leaf_id: spend["leaf_id"].as_str().unwrap().into(),
        leaf_public_key: bytes(&spend["leaf_public_key"]).try_into().unwrap(),
        has_adaptor: spend["has_adaptor"].as_bool().unwrap(),
        transaction: bytes(&spend["transaction"]),
        prevout: PrevOut {
            sats: spend["prevout"]["sats"].as_u64().unwrap(),
            script: bytes(&spend["prevout"]["script"]),
        },
        hash: bytes(&spend["hash"]).try_into().unwrap(),
    });
    spends.collect()
}

fn payment(invoice: &str) -> PaymentRequest {
    payment_with_swaps(invoice, swapped_sats())
}

fn payment_with_swaps(invoice: &str, max_swap_sats: u64) -> PaymentRequest {
    let recording = recording();
    let identity_key = bytes(&recording["identity_key"]).try_into().unwrap();
    let max_fee_sats = recording["max_fee_sats"].as_u64().unwrap();
    let invoice = recording[invoice].as_str().unwrap();
    PaymentRequest::new(invoice, None, max_fee_sats, max_swap_sats, &identity_key).unwrap()
}

/// What the recorded payment with change gave the provider.
fn swapped_sats() -> u64 {
    let swaps = recorded("with_change").into_iter().filter(|spend| spend.has_adaptor);
    swaps.map(|spend| (spend.leaf_id, spend.prevout.sats)).collect::<BTreeMap<_, _>>().values().sum()
}

fn approved() -> Option<Approval> {
    Some(payment("invoice").approve(Instant::now()))
}

impl Recorded {
    fn check(&self, approval: &mut Option<Approval>) -> Result<[u8; 32], Refused> {
        self.check_at(approval, Instant::now())
    }

    fn check_at(&self, approval: &mut Option<Approval>, now: Instant) -> Result<[u8; 32], Refused> {
        let transaction = Transaction::parse(&self.transaction).ok_or(Refused::Transaction)?;
        let spend = Spend {
            leaf_id: &self.leaf_id,
            transaction: &transaction,
            prevouts: std::slice::from_ref(&self.prevout),
            has_adaptor: self.has_adaptor,
        };
        spend.check(|| Some(self.leaf_public_key), approval.as_mut(), now)
    }

    /// Where the first output starts: after the version, one input and the output count.
    const FIRST_OUTPUT: usize = 4 + 1 + 41 + 1;

    fn with_destination(mut self, script: [u8; 34]) -> Self {
        let start = Self::FIRST_OUTPUT + 9;
        self.transaction[start..start + 34].copy_from_slice(&script);
        self
    }

    fn with_output_sats(mut self, sats: u64) -> Self {
        self.transaction[Self::FIRST_OUTPUT..Self::FIRST_OUTPUT + 8].copy_from_slice(&sats.to_le_bytes());
        self
    }
}

fn assert_all_signed(name: &str, mut approval: Option<Approval>) {
    for (index, spend) in recorded(name).iter().enumerate() {
        assert_eq!(spend.check(&mut approval), Ok(spend.hash), "{name} signature {index}");
    }
}

#[test]
fn one_approval_covers_a_whole_payment() {
    for name in ["exact_coin", "with_change", "two_coins"] {
        assert_all_signed(name, approved());
    }
}

#[test]
fn renewing_coins_needs_no_approval() {
    assert_all_signed("renewal", None);
}

#[test]
fn claiming_change_needs_no_approval() {
    let claims = recorded("with_change").into_iter().filter(|spend| spend.check(&mut None).is_ok()).count();
    assert_eq!(claims, 6, "two coins come back, each with three transactions");
}

#[test]
fn shows_what_the_invoice_says() {
    let payment = payment("invoice");
    assert_eq!((payment.sats, payment.max_fee_sats), (250_000, 710));
    assert_eq!(payment.description, "Coffee at Ana's");
    assert_eq!(payment.payment_code.len(), 12);
    assert!(recording()["invoice"].as_str().unwrap().contains(&format!("pp5{}", payment.payment_code)));
}

#[test]
fn an_amount_is_only_taken_from_the_phone_if_the_invoice_has_none() {
    let recording = recording();
    let invoice = recording["invoice"].as_str().unwrap();
    assert_eq!(PaymentRequest::new(invoice, Some(1), 0, 0, &[2; 33]).unwrap().sats, 250_000);

    let without_amount = recording["any_amount_invoice"].as_str().unwrap();
    assert_eq!(PaymentRequest::new(without_amount, Some(7), 0, 0, &[2; 33]).unwrap().sats, 7);
    for missing in [None, Some(0)] {
        assert_eq!(PaymentRequest::new(without_amount, missing, 0, 0, &[2; 33]), Err(InvoiceError::Amount));
    }
}

#[test]
fn a_forged_lookalike_invoice_shows_another_code() {
    let recording = recording();
    let [real, forged] = ["invoice", "lookalike_invoice"].map(|name| recording[name].as_str().unwrap());
    assert_eq!(real[real.len() - 12..], forged[forged.len() - 12..]);
    assert_ne!(payment("invoice").payment_code, payment("lookalike_invoice").payment_code);
}

#[test]
fn more_than_all_bitcoin_is_refused() {
    let recording = recording();
    let invoice = recording["invoice"].as_str().unwrap();
    let most = 2_100_000_000_000_000 - payment("invoice").sats;
    assert!(PaymentRequest::new(invoice, None, most, 2_100_000_000_000_000, &[2; 33]).is_ok());
    for too_much in [most + 1, u64::MAX] {
        assert_eq!(PaymentRequest::new(invoice, None, too_much, 0, &[2; 33]), Err(InvoiceError::Amount));
    }
    for too_much in [2_100_000_000_000_001, u64::MAX] {
        assert_eq!(PaymentRequest::new(invoice, None, 0, too_much, &[2; 33]), Err(InvoiceError::Amount));
    }
}

#[test]
fn nothing_is_sent_without_an_approval() {
    for spend in recorded("exact_coin") {
        assert_eq!(spend.check(&mut None), Err(Refused::NoApproval));
    }
    let swap = recorded("with_change").remove(0);
    assert!(swap.has_adaptor);
    assert_eq!(swap.check(&mut None), Err(Refused::NoApproval));
}

#[test]
fn another_invoice_is_refused() {
    let mut approval = Some(payment("other_invoice").approve(Instant::now()));
    for spend in recorded("exact_coin") {
        assert_eq!(spend.check(&mut approval), Err(Refused::Destination));
    }
}

#[test]
fn another_destination_is_refused() {
    for (name, index) in [("exact_coin", 0), ("with_change", 0), ("renewal", 0)] {
        let spend = recorded(name).remove(index).with_destination(FOREIGN_SCRIPT);
        assert_eq!(spend.check(&mut approved()), Err(Refused::Destination), "{name}");
    }
}

#[test]
fn a_gift_to_the_provider_is_refused() {
    let mut swap = recorded("with_change").remove(0);
    swap.has_adaptor = false;
    assert_eq!(swap.check(&mut approved()), Err(Refused::Destination));
}

#[test]
fn an_adaptor_cannot_be_used_outside_a_swap() {
    let payment = recorded("exact_coin").remove(0);
    let renewal = recorded("renewal").remove(0);
    let claim = recorded("with_change").into_iter().find(|spend| spend.check(&mut None).is_ok()).unwrap();
    for mut spend in [payment, renewal, claim] {
        assert!(spend.check(&mut approved()).is_ok());
        spend.has_adaptor = true;
        assert_eq!(spend.check(&mut approved()), Err(Refused::Destination));
    }
}

#[test]
fn the_limit_is_exact() {
    let recording = recording();
    let coin = recorded("exact_coin").remove(0);
    let approve = |max_fee_sats| {
        let identity_key = bytes(&recording["identity_key"]).try_into().unwrap();
        let invoice = recording["invoice"].as_str().unwrap();
        Some(PaymentRequest::new(invoice, None, max_fee_sats, 0, &identity_key).unwrap().approve(Instant::now()))
    };
    let fee = coin.prevout.sats - 250_000;
    assert!(coin.check(&mut approve(fee)).is_ok());
    assert_eq!(coin.check(&mut approve(fee - 1)), Err(Refused::OverLimit));
}

#[test]
fn spending_more_coins_than_approved_is_refused() {
    let mut approval = approved();
    let spends = recorded("exact_coin");
    for spend in spends.iter().chain(&spends) {
        assert!(spend.check(&mut approval).is_ok(), "the same coin counts once");
    }
    let mut another_coin = spends[0].clone();
    another_coin.leaf_id = "019765d1-ad06-79ed-b30e-0afc064cabcd".into();
    assert_eq!(another_coin.check(&mut approval), Err(Refused::OverLimit));

    let mut made_to_look_small = spends[0].clone();
    made_to_look_small.prevout.sats = 1;
    assert!(made_to_look_small.check(&mut approval).is_ok());
    assert_eq!(another_coin.check(&mut approval), Err(Refused::OverLimit), "a lie must not free up the limit");
}

#[test]
fn the_swap_limit_is_exact() {
    let swap = recorded("with_change").remove(0);
    let approve = |max_swap_sats| Some(payment_with_swaps("invoice", max_swap_sats).approve(Instant::now()));
    assert!(swap.has_adaptor);
    assert!(swap.check(&mut approve(swap.prevout.sats)).is_ok());
    for too_little in [swap.prevout.sats - 1, 0] {
        assert_eq!(swap.check(&mut approve(too_little)), Err(Refused::OverLimit));
    }
}

#[test]
fn swapping_more_coins_than_approved_is_refused() {
    let mut approval = approved();
    let swaps: Vec<_> = recorded("with_change").into_iter().filter(|spend| spend.has_adaptor).collect();
    for swap in swaps.iter().chain(&swaps) {
        assert!(swap.check(&mut approval).is_ok(), "the same coin counts once");
    }
    let mut another_coin = swaps[0].clone();
    another_coin.leaf_id = "019765d1-ad06-79ed-b30e-0afc064cabcd".into();
    assert_eq!(another_coin.check(&mut approval), Err(Refused::OverLimit));
}

#[test]
fn a_swap_leaves_the_payment_limit_alone() {
    let mut approval = Some(payment_with_swaps("invoice", u64::from(u32::MAX)).approve(Instant::now()));
    for spend in recorded("with_change") {
        assert!(spend.check(&mut approval).is_ok());
    }
    let mut another_coin = recorded("exact_coin").remove(0);
    another_coin.leaf_id = "019765d1-ad06-79ed-b30e-0afc064cabcd".into();
    assert_eq!(another_coin.check(&mut approval), Err(Refused::OverLimit));
}

#[test]
fn every_part_of_a_transaction_is_signed() {
    assert_all_signed("other_version_and_lock_time", None);
}

#[test]
fn lying_about_the_coin_gives_a_useless_signature() {
    let honest = recorded("exact_coin").remove(0);
    let mut cheaper = honest.clone();
    cheaper.prevout.sats = 1000;
    assert_ne!(cheaper.check(&mut approved()), Ok(honest.hash));

    let stolen = recorded("renewal").remove(0).with_destination(FOREIGN_SCRIPT);
    let real_hash =
        Transaction::parse(&stolen.transaction).unwrap().sighash(std::slice::from_ref(&stolen.prevout)).unwrap();
    let mut claims_to_stay = stolen.clone();
    claims_to_stay.prevout.script = FOREIGN_SCRIPT.to_vec();
    assert_ne!(claims_to_stay.check(&mut None).unwrap(), real_hash);
}

#[test]
fn a_second_paying_output_is_refused() {
    let mut spend = recorded("exact_coin").remove(0);
    let anchor_sats = Recorded::FIRST_OUTPUT + 8 + 1 + 34;
    assert_eq!(spend.transaction[anchor_sats..anchor_sats + 8], [0; 8]);
    spend.transaction[anchor_sats..anchor_sats + 8].copy_from_slice(&ONE_SAT);
    assert_eq!(spend.check(&mut approved()), Err(Refused::Destination));
}

#[test]
fn burning_money_as_fee_is_refused() {
    for (name, mut approval) in [("renewal", None), ("exact_coin", approved())] {
        let spend = recorded(name).remove(0);
        let lowest = spend.prevout.sats - 955;
        assert!(spend.clone().with_output_sats(lowest).check(&mut approval).is_ok(), "{name}");
        assert_eq!(spend.with_output_sats(lowest - 1).check(&mut approval), Err(Refused::Fee), "{name}");
    }
}

#[test]
fn an_approval_ends() {
    let start = Instant::now();
    let mut approval = Some(payment("invoice").approve(start));
    let mut spends = recorded("exact_coin");
    spends.extend(recorded("with_change").into_iter().take(1));
    for spend in spends {
        assert!(spend.check_at(&mut approval, start).is_ok());
        assert_eq!(spend.check_at(&mut approval, start + APPROVAL_TTL), Err(Refused::Expired));
    }
}

#[test]
fn unreadable_transactions_are_refused() {
    let spend = recorded("exact_coin").remove(0);
    for length in 0..spend.transaction.len() {
        let mut cut = spend.clone();
        cut.transaction.truncate(length);
        assert_eq!(cut.check(&mut approved()), Err(Refused::Transaction));
    }
    let mut longer = spend.clone();
    longer.transaction.push(0);
    assert_eq!(longer.check(&mut approved()), Err(Refused::Transaction));

    let input = 5..5 + 41;
    let mut two_inputs = spend.clone();
    two_inputs.transaction[4] = 2;
    two_inputs.transaction.splice(input.end..input.end, spend.transaction[input.clone()].to_vec());
    assert!(Transaction::parse(&two_inputs.transaction).is_some());
    assert_eq!(two_inputs.check(&mut approved()), Err(Refused::Transaction));

    let script_length = input.start + 36;
    let mut input_script = spend.clone();
    input_script.transaction[script_length] = 1;
    assert_eq!(input_script.check(&mut approved()), Err(Refused::Transaction));

    let mut long_script = spend;
    long_script.prevout.script = vec![0; 300];
    assert_eq!(long_script.check(&mut approved()), Err(Refused::Transaction));
}
