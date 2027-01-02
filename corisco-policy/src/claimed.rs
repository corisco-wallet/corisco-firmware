use std::collections::HashMap;
use std::time::{Duration, Instant};

const TTL: Duration = Duration::from_secs(600);
const MAX_LEAVES: usize = 64;

/// Leaves the device itself saw being claimed in the current session `S`. Only these may be signed
/// for with `Sign` without a tap.
pub struct ClaimedLeaves<S> {
    session: Option<S>,
    claimed_at: HashMap<String, Instant>,
}

impl<S: Copy + PartialEq> ClaimedLeaves<S> {
    pub fn new() -> Self {
        Self { session: None, claimed_at: HashMap::new() }
    }

    pub fn add(&mut self, session: S, leaf_id: String, now: Instant) {
        if self.session != Some(session) {
            self.session = Some(session);
            self.claimed_at.clear();
        }
        self.claimed_at.retain(|_, claimed_at| now.duration_since(*claimed_at) < TTL);
        if self.claimed_at.len() >= MAX_LEAVES {
            if let Some(oldest) = self.claimed_at.iter().min_by_key(|(_, at)| **at).map(|(id, _)| id.clone()) {
                self.claimed_at.remove(&oldest);
            }
        }
        self.claimed_at.insert(leaf_id, now);
    }

    pub fn contains(&self, session: S, leaf_id: &str, now: Instant) -> bool {
        self.session == Some(session)
            && self.claimed_at.get(leaf_id).is_some_and(|claimed_at| now.duration_since(*claimed_at) < TTL)
    }
}

impl<S: Copy + PartialEq> Default for ClaimedLeaves<S> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_claim_covers_one_leaf_for_a_while() {
        let mut leaves = ClaimedLeaves::new();
        let now = Instant::now();
        leaves.add(1, "a".into(), now);
        assert!(leaves.contains(1, "a", now));
        assert!(!leaves.contains(1, "b", now));
        assert!(!leaves.contains(1, "a", now + TTL));
    }

    #[test]
    fn a_claim_ends_with_its_session() {
        let mut leaves = ClaimedLeaves::new();
        let now = Instant::now();
        leaves.add(1, "a".into(), now);
        assert!(!leaves.contains(2, "a", now));
        leaves.add(2, "b".into(), now);
        assert!(!leaves.contains(2, "a", now));
        assert!(leaves.contains(2, "b", now));
    }

    #[test]
    fn the_oldest_claim_makes_room() {
        let mut leaves = ClaimedLeaves::new();
        let now = Instant::now();
        for i in 0..=MAX_LEAVES {
            leaves.add(1, i.to_string(), now + Duration::from_millis(i as u64));
        }
        assert!(!leaves.contains(1, "0", now));
        for i in 1..=MAX_LEAVES {
            assert!(leaves.contains(1, &i.to_string(), now + Duration::from_secs(1)));
        }
    }
}
