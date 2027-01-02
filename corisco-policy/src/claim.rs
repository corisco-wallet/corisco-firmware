use std::time::{Duration, Instant};

use k256::ecdsa::signature::hazmat::PrehashVerifier;
use k256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::provider::PROVIDER_KEYS;

/// Leaf and transfer ids are UUIDs. The signed bytes have no separators, so a fixed length is what
/// stops bytes moving from one field to the next.
const ID_LENGTH: usize = 36;

/// The app sends one claim per coin and the SDK retries each transfer five times, so asking every
/// time would block the device for many minutes when nobody is there.
const ASK_AGAIN_AFTER: Duration = Duration::from_secs(120);

/// True if the Spark service provider signed this transfer of a coin, so the phone can't have made
/// it up.
pub fn is_sent_by_provider(leaf_id: &str, transfer_id: &str, ciphertext: &[u8], signature: &[u8]) -> bool {
    PROVIDER_KEYS.iter().any(|key| is_signed_by(key, leaf_id, transfer_id, ciphertext, signature))
}

fn is_signed_by(key: &[u8; 33], leaf_id: &str, transfer_id: &str, ciphertext: &[u8], signature: &[u8]) -> bool {
    if leaf_id.len() != ID_LENGTH || transfer_id.len() != ID_LENGTH {
        return false;
    }
    let Ok(key) = VerifyingKey::from_sec1_bytes(key) else { return false };
    // The SDK accepts both encodings.
    let Ok(signature) = Signature::from_der(signature).or_else(|_| Signature::from_slice(signature)) else {
        return false;
    };
    let digest = Sha256::new().chain_update(leaf_id).chain_update(transfer_id).chain_update(ciphertext).finalize();
    key.verify_prehash(&digest, &signature).is_ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Consent {
    Allowed,
    Refused,
    /// Nobody answered the last prompt, and it's too soon for another.
    Missed,
    /// Ask the user, then call `answer` or `dismiss`.
    Ask,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    Waiting,
    Allowed,
    Refused,
    Missed { at: Instant },
}

/// Claims whose sender the device can't check, which is all an app older than `ClaimLeaf` can
/// send. The user decides once per session `S`, so those apps can still receive.
pub struct UncheckedClaims<S> {
    asked: Option<(S, Answer)>,
}

impl<S: Copy + PartialEq> UncheckedClaims<S> {
    pub fn new() -> Self {
        Self { asked: None }
    }

    pub fn request(&mut self, session: S, now: Instant) -> Consent {
        match self.asked.filter(|(asked, _)| *asked == session).map(|(_, answer)| answer) {
            Some(Answer::Allowed) => Consent::Allowed,
            Some(Answer::Refused | Answer::Waiting) => Consent::Refused,
            Some(Answer::Missed { at }) if now.duration_since(at) < ASK_AGAIN_AFTER => Consent::Missed,
            Some(Answer::Missed { .. }) | None => {
                self.asked = Some((session, Answer::Waiting));
                Consent::Ask
            }
        }
    }

    /// Returns `false`, changing nothing, if that session is no longer waiting for an answer.
    pub fn answer(&mut self, session: S, allowed: bool) -> bool {
        if self.asked != Some((session, Answer::Waiting)) {
            return false;
        }
        self.asked = Some((session, if allowed { Answer::Allowed } else { Answer::Refused }));
        true
    }

    /// The prompt closed without an answer, so a claim may ask again after a while. Returns `false`
    /// like `answer`.
    pub fn dismiss(&mut self, session: S, now: Instant) -> bool {
        if self.asked != Some((session, Answer::Waiting)) {
            return false;
        }
        self.asked = Some((session, Answer::Missed { at: now }));
        true
    }
}

impl<S: Copy + PartialEq> Default for UncheckedClaims<S> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    struct Claim {
        sender: [u8; 33],
        leaf_id: String,
        transfer_id: String,
        ciphertext: Vec<u8>,
        signature: Vec<u8>,
    }

    /// A transfer the Spark SDK itself accepted, signed by a test key instead of the provider's.
    fn claim() -> Claim {
        let recorded: Value = serde_json::from_str(include_str!("../tests/fixtures/spark-sdk-0.9.0.json")).unwrap();
        let claim = &recorded["claim"];
        let text = |name: &str| claim[name].as_str().unwrap().to_owned();
        let bytes = |name: &str| hex::decode(text(name)).unwrap();
        Claim {
            sender: bytes("sender").try_into().unwrap(),
            leaf_id: text("leaf_id"),
            transfer_id: text("transfer_id"),
            ciphertext: bytes("ciphertext"),
            signature: bytes("signature"),
        }
    }

    impl Claim {
        fn is_valid(&self) -> bool {
            is_signed_by(&self.sender, &self.leaf_id, &self.transfer_id, &self.ciphertext, &self.signature)
        }
    }

    #[test]
    fn accepts_what_the_sdk_accepts_in_either_encoding() {
        let mut claim = claim();
        assert!(claim.is_valid());
        claim.signature = Signature::from_slice(&claim.signature).unwrap().to_der().as_bytes().to_vec();
        assert!(claim.is_valid());
    }

    #[test]
    fn only_the_pinned_provider_counts_as_sender() {
        let claim = claim();
        assert!(!is_sent_by_provider(&claim.leaf_id, &claim.transfer_id, &claim.ciphertext, &claim.signature));
    }

    #[test]
    fn a_changed_field_is_refused() {
        let changed = |change: fn(&mut Claim)| {
            let mut claim = claim();
            change(&mut claim);
            claim.is_valid()
        };
        assert!(!changed(|c| c.ciphertext[40] ^= 1));
        assert!(!changed(|c| c.signature[10] ^= 1));
        assert!(!changed(|c| c.signature.clear()));
        assert!(!changed(|c| std::mem::swap(&mut c.leaf_id, &mut c.transfer_id)));
    }

    #[test]
    fn bytes_cannot_move_between_fields() {
        let mut claim = claim();
        let moved = claim.transfer_id.remove(0);
        claim.leaf_id.push(moved);
        assert!(!claim.is_valid());
    }

    #[test]
    fn bytes_cannot_move_along_all_fields() {
        let mut claim = claim();
        claim.transfer_id.insert(0, claim.leaf_id.pop().unwrap());
        claim.ciphertext.insert(0, claim.transfer_id.pop().unwrap() as u8);
        assert!(!claim.is_valid());
    }

    #[test]
    fn consent_is_asked_once_per_session() {
        let now = Instant::now();
        let mut claims = UncheckedClaims::new();
        assert_eq!(claims.request(1, now), Consent::Ask);
        assert_eq!(claims.request(1, now), Consent::Refused, "no second prompt while one is open");
        assert!(claims.answer(1, true));
        assert_eq!(claims.request(1, now), Consent::Allowed);
        assert_eq!(claims.request(2, now), Consent::Ask, "a new connection asks again");
    }

    #[test]
    fn an_answer_ends_when_blind_signing_changes() {
        let (blind, checked) = ((1, true), (1, false));
        let now = Instant::now();
        let mut claims = UncheckedClaims::new();
        claims.request(blind, now);
        assert!(claims.answer(blind, true));
        assert_eq!(claims.request(checked, now), Consent::Ask);
        assert!(claims.answer(checked, false));
        assert_eq!(claims.request(blind, now), Consent::Ask, "the first answer isn't remembered");
    }

    #[test]
    fn a_refusal_lasts_for_the_session() {
        let now = Instant::now();
        let mut claims = UncheckedClaims::new();
        claims.request(1, now);
        assert!(claims.answer(1, false));
        assert_eq!(claims.request(1, now), Consent::Refused);
        assert!(!claims.answer(1, true), "an old prompt can't change the answer");
    }

    #[test]
    fn a_missed_prompt_asks_again_later() {
        let now = Instant::now();
        let mut claims = UncheckedClaims::new();
        claims.request(1, now);
        assert!(!claims.dismiss(2, now));
        assert!(claims.dismiss(1, now));
        assert!(!claims.answer(1, true), "a closed prompt can't be answered");
        let almost = now + ASK_AGAIN_AFTER - Duration::from_secs(1);
        assert_eq!(claims.request(1, almost), Consent::Missed);
        assert_eq!(claims.request(1, now + ASK_AGAIN_AFTER), Consent::Ask, "being refused doesn't extend the wait");
        assert!(claims.answer(1, true));
        assert!(!claims.dismiss(1, now), "an answered prompt can't be closed");
        assert_eq!(claims.request(1, now), Consent::Allowed);
    }

    #[test]
    fn closing_a_prompt_keeps_an_answer_already_given() {
        let now = Instant::now();
        for (allowed, consent) in [(true, Consent::Allowed), (false, Consent::Refused)] {
            let mut claims = UncheckedClaims::new();
            claims.request(1, now);
            claims.answer(1, allowed);
            assert!(!claims.dismiss(1, now));
            assert_eq!(claims.request(1, now), consent);
        }
    }

    #[test]
    fn a_late_answer_does_not_cover_a_new_session() {
        let now = Instant::now();
        let mut claims = UncheckedClaims::new();
        claims.request(1, now);
        claims.request(2, now);
        assert!(!claims.answer(1, true));
        assert_eq!(claims.request(2, now), Consent::Refused);
    }

    #[test]
    fn a_new_session_asks_right_after_a_missed_prompt() {
        let now = Instant::now();
        let mut claims = UncheckedClaims::new();
        claims.request(1, now);
        assert!(claims.dismiss(1, now));
        assert_eq!(claims.request(2, now), Consent::Ask);
    }
}
