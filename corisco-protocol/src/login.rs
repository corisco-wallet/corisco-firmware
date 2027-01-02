//! Login gate: nothing but `GetDeviceInfo` is served on a connection until the user allows it on
//! the device. Lives here, free of ESP-IDF, so its tests run on the host.

use crate::{LoginOutcome, Request, Response};
use std::time::Duration;

pub const LOGIN_TIMEOUT: Duration = Duration::from_secs(60);

/// Identifies one login on one connection. Unlike BLE connection handles, never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionId(u64);

/// Identifies one login prompt, so a stale answer can't approve a later login.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PromptId(u64);

#[derive(Debug, PartialEq)]
pub enum Access {
    Allow,
    /// Hold the request and ask the user, then report the answer with [`LoginGate::resolve`].
    Prompt(PromptId),
    Reject(Response),
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum State {
    Locked,
    Waiting(PromptId),
    Approved,
    Refused(LoginOutcome),
}

pub struct LoginGate {
    connection: Option<u16>,
    session: u64,
    last_prompt: u64,
    state: State,
}

impl LoginGate {
    pub fn new() -> Self {
        Self { connection: None, session: 0, last_prompt: 0, state: State::Locked }
    }

    pub fn connected(&mut self, conn_handle: u16) {
        self.start_session(Some(conn_handle));
    }

    pub fn disconnected(&mut self, conn_handle: u16) {
        if self.connection == Some(conn_handle) {
            self.start_session(None);
        }
    }

    fn start_session(&mut self, connection: Option<u16>) {
        self.connection = connection;
        self.session += 1;
        self.state = State::Locked;
    }

    pub fn session(&self) -> SessionId {
        SessionId(self.session)
    }

    pub fn is_current(&self, session: SessionId) -> bool {
        self.connection.is_some() && session == self.session()
    }

    /// Decides what happens to a request; requests not named here need an approved login.
    ///
    /// A prompt starts a new session, so read [`LoginGate::session`] after this, not before.
    pub fn check(&mut self, conn_handle: u16, request: &Request) -> Access {
        if self.connection != Some(conn_handle) {
            return reject("connection is not active");
        }
        match (request, self.state) {
            (Request::GetDeviceInfo, _) => Access::Allow,
            (_, State::Waiting(_)) => reject("login is waiting for confirmation on the device"),
            (Request::ConfirmLogin, State::Refused(outcome)) => Access::Reject(Response::LoginResult { outcome }),
            (_, State::Refused(outcome)) => Access::Reject(refusal(outcome)),
            // Logging in again always asks again: the link can outlive the app's own session.
            (Request::ConfirmLogin, State::Locked | State::Approved) | (_, State::Locked) => {
                // Nothing allowed under the previous login may carry over.
                self.session += 1;
                self.last_prompt += 1;
                let prompt = PromptId(self.last_prompt);
                self.state = State::Waiting(prompt);
                Access::Prompt(prompt)
            }
            (_, State::Approved) => Access::Allow,
        }
    }

    /// Records the answer to a prompt. Returns `false`, changing nothing, if it's no longer pending.
    pub fn resolve(&mut self, prompt: PromptId, outcome: LoginOutcome) -> bool {
        if self.state != State::Waiting(prompt) {
            return false;
        }
        self.state = match outcome {
            LoginOutcome::Approved => State::Approved,
            LoginOutcome::Declined | LoginOutcome::TimedOut => State::Refused(outcome),
        };
        true
    }
}

impl Default for LoginGate {
    fn default() -> Self {
        Self::new()
    }
}

/// The answer to a request refused because its login wasn't approved. Always `Error`, the only
/// variant apps that predate `ConfirmLogin` can decode.
pub fn refusal(outcome: LoginOutcome) -> Response {
    let message = match outcome {
        LoginOutcome::TimedOut => "login not confirmed on device in time",
        LoginOutcome::Approved | LoginOutcome::Declined => "login rejected on device",
    };
    Response::Error { message: message.into() }
}

fn reject(message: &str) -> Access {
    Access::Reject(Response::Error { message: message.into() })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONN: u16 = 1;

    fn connected() -> LoginGate {
        let mut gate = LoginGate::new();
        gate.connected(CONN);
        gate
    }

    fn prompt(gate: &mut LoginGate, request: &Request) -> PromptId {
        match gate.check(CONN, request) {
            Access::Prompt(prompt) => prompt,
            other => panic!("expected a prompt, got {other:?}"),
        }
    }

    fn assert_rejected_with_error(access: Access) {
        assert!(matches!(access, Access::Reject(Response::Error { .. })), "got {access:?}");
    }

    fn wallet_requests() -> Vec<Request> {
        use crate::KeyDerivationRef::{Deposit, Random};
        vec![
            Request::Commit,
            Request::Sign {
                commitment_id: 0,
                leaf_id: "leaf".into(),
                message: vec![],
                statechain_commitments: vec![],
                verifying_key: vec![],
                adaptor_public_key: None,
                requires_confirmation: false,
                amount_sats: None,
                destination: None,
            },
            Request::GetIdentityPublicKey,
            Request::GetDepositPublicKey,
            Request::GetLeafPublicKey { leaf_id: "leaf".into() },
            Request::SignSchnorrIdentity { message: vec![] },
            Request::SignEcdsaIdentity { message: vec![], compact: false },
            Request::SubtractAndSplitSecretWithProofs { first: Random, second: Deposit, threshold: 2, num_shares: 3 },
            Request::DecryptEciesToPublicKey { ciphertext: vec![] },
            Request::SubtractSplitAndEncrypt {
                first: Random,
                second: Deposit,
                receiver_public_key: vec![],
                threshold: 2,
                num_shares: 3,
            },
            Request::ApprovePayment { invoice: "lnbc1".into(), amount_sats: None, max_fee_sats: 0, max_swap_sats: 0 },
            Request::SignTx {
                commitment_id: 0,
                leaf_id: "leaf".into(),
                transaction: vec![],
                prevouts: vec![],
                statechain_commitments: vec![],
                verifying_key: vec![],
                adaptor_public_key: None,
            },
            Request::ClaimLeaf {
                leaf_id: "leaf".into(),
                transfer_id: "transfer".into(),
                ciphertext: vec![],
                sender_signature: vec![],
                threshold: 2,
                num_shares: 3,
            },
        ]
    }

    #[test]
    fn every_wallet_request_needs_an_approved_login() {
        for request in wallet_requests() {
            let mut gate = connected();
            let id = prompt(&mut gate, &request);
            assert_rejected_with_error(gate.check(CONN, &request));
            assert!(gate.resolve(id, LoginOutcome::Approved));
            assert_eq!(gate.check(CONN, &request), Access::Allow);
        }
    }

    #[test]
    fn device_info_is_always_served_and_never_prompts() {
        let mut gate = connected();
        assert_eq!(gate.check(CONN, &Request::GetDeviceInfo), Access::Allow);
        let id = prompt(&mut gate, &Request::ConfirmLogin);
        assert_eq!(gate.check(CONN, &Request::GetDeviceInfo), Access::Allow);
        gate.resolve(id, LoginOutcome::Declined);
        assert_eq!(gate.check(CONN, &Request::GetDeviceInfo), Access::Allow);
        assert_rejected_with_error(gate.check(CONN, &Request::Commit));
    }

    #[test]
    fn one_approval_covers_the_whole_connection() {
        let mut gate = connected();
        let id = prompt(&mut gate, &Request::ConfirmLogin);
        gate.resolve(id, LoginOutcome::Approved);
        for _ in 0..3 {
            for request in wallet_requests() {
                assert_eq!(gate.check(CONN, &request), Access::Allow);
            }
        }
    }

    #[test]
    fn a_refused_connection_is_not_asked_again() {
        for outcome in [LoginOutcome::Declined, LoginOutcome::TimedOut] {
            let mut gate = connected();
            let id = prompt(&mut gate, &Request::GetIdentityPublicKey);
            assert!(gate.resolve(id, outcome));
            for request in wallet_requests() {
                assert_eq!(gate.check(CONN, &request), Access::Reject(refusal(outcome)));
            }
            let repeated = gate.check(CONN, &Request::ConfirmLogin);
            assert_eq!(repeated, Access::Reject(Response::LoginResult { outcome }));
            assert!(!gate.resolve(id, LoginOutcome::Approved));
        }
    }

    #[test]
    fn logging_in_again_revokes_the_approval() {
        let mut gate = connected();
        let first = prompt(&mut gate, &Request::ConfirmLogin);
        gate.resolve(first, LoginOutcome::Approved);

        let second = prompt(&mut gate, &Request::ConfirmLogin);
        assert_ne!(first, second);
        assert_rejected_with_error(gate.check(CONN, &Request::Commit));
        assert!(!gate.resolve(first, LoginOutcome::Approved));
        gate.resolve(second, LoginOutcome::Declined);
        assert_rejected_with_error(gate.check(CONN, &Request::Commit));
    }

    #[test]
    fn logging_in_again_starts_a_new_session() {
        let mut gate = connected();
        let first = prompt(&mut gate, &Request::ConfirmLogin);
        let session = gate.session();
        gate.resolve(first, LoginOutcome::Approved);
        for request in wallet_requests() {
            gate.check(CONN, &request);
            assert!(gate.is_current(session), "a login covers every request that follows it");
        }

        prompt(&mut gate, &Request::ConfirmLogin);
        assert!(!gate.is_current(session), "already while the prompt is open");
        assert!(gate.is_current(gate.session()));
    }

    #[test]
    fn repeated_logins_share_one_prompt() {
        let mut gate = connected();
        let id = prompt(&mut gate, &Request::ConfirmLogin);
        assert_rejected_with_error(gate.check(CONN, &Request::ConfirmLogin));
        assert!(gate.resolve(id, LoginOutcome::Approved));
    }

    #[test]
    fn a_stale_answer_cannot_approve_a_reused_connection_handle() {
        let mut gate = connected();
        let old = prompt(&mut gate, &Request::ConfirmLogin);
        gate.disconnected(CONN);
        assert!(!gate.resolve(old, LoginOutcome::Approved));

        gate.connected(CONN);
        assert!(!gate.resolve(old, LoginOutcome::Approved));
        let new = prompt(&mut gate, &Request::ConfirmLogin);
        assert!(!gate.resolve(old, LoginOutcome::Approved));
        assert!(gate.resolve(new, LoginOutcome::Approved));
    }

    #[test]
    fn reconnecting_needs_a_new_login() {
        for outcome in [LoginOutcome::Approved, LoginOutcome::Declined, LoginOutcome::TimedOut] {
            let mut gate = connected();
            let id = prompt(&mut gate, &Request::ConfirmLogin);
            gate.resolve(id, outcome);
            gate.disconnected(CONN);
            gate.connected(CONN);
            prompt(&mut gate, &Request::Commit);
        }
    }

    #[test]
    fn a_missed_disconnect_still_locks_the_next_connection() {
        let mut gate = connected();
        let id = prompt(&mut gate, &Request::ConfirmLogin);
        gate.resolve(id, LoginOutcome::Approved);
        gate.connected(CONN);
        prompt(&mut gate, &Request::Commit);
    }

    #[test]
    fn only_the_latest_connection_is_served() {
        let mut gate = connected();
        let id = prompt(&mut gate, &Request::ConfirmLogin);
        gate.resolve(id, LoginOutcome::Approved);
        assert_rejected_with_error(gate.check(CONN + 1, &Request::Commit));

        gate.connected(CONN + 1);
        assert_rejected_with_error(gate.check(CONN, &Request::Commit));
        gate.disconnected(CONN);
        assert!(matches!(gate.check(CONN + 1, &Request::Commit), Access::Prompt(_)));
    }

    #[test]
    fn sessions_end_on_disconnect_and_are_never_reused() {
        let mut gate = connected();
        let first = gate.session();
        assert!(gate.is_current(first));
        gate.disconnected(CONN);
        assert!(!gate.is_current(first));
        assert!(!gate.is_current(gate.session()));
        gate.connected(CONN);
        assert!(!gate.is_current(first));
        assert!(gate.is_current(gate.session()));
    }
}
