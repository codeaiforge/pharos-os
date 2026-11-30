//! The model broker's pure part (broker.md, D-041, #366), host-tested; the
//! program is `bin/broker.rs`.
//!
//! The broker speaks `inference` v1 to its clients (the agent runtime) in
//! place of the inference service. Local models (below
//! [`FIRST_REMOTE`]) go to the inference service unchanged, under the
//! broker's own session numbers ([`Sessions`]); remote models come with
//! #367–#369 and are refused [`Status::NoModel`] until then.

use alloc::vec::Vec;

use pharos_proto::infer::{GENERATE_US, MAX_NEW, MAX_PROMPT, Status};

/// The first remote model number (broker.md, "Models"): local models keep
/// 1 to 31.
pub const FIRST_REMOTE: u8 = 32;

/// How long the broker waits for the inference service: a second less
/// than its client, so the client hears the broker's answer (`BUSY`)
/// rather than its own timeout. `GENERATE` as [`GENERATE_US`]; the rest as
/// the runtime's other calls (10 s). `INFO` briefly: it must not hold the
/// broker while `init` checks its health.
pub const GENERATE_FORWARD_US: u64 = GENERATE_US - 1_000_000;
pub const FORWARD_US: u64 = 9_000_000;
pub const INFO_FORWARD_US: u64 = 1_000_000;

/// Most clients with an attached buffer (the runtime, and a test client).
pub const MAX_CLIENTS: usize = 4;

/// Whether a `GENERATE` goes on to the inference service, in the order
/// the service checks: the model, then sizes, then the client's buffer
/// (`buffer`: its length, if attached). The service checks again.
pub fn admit(
    model: u8,
    max_new: u16,
    prompt_len: u32,
    buffer: Option<usize>,
) -> Result<(), Status> {
    // Remote models (32–63) are #369's: refused until their table exists.
    if model >= FIRST_REMOTE {
        return Err(Status::NoModel);
    }
    if max_new == 0 || prompt_len == 0 {
        return Err(Status::BadRequest);
    }
    if max_new > MAX_NEW || prompt_len > MAX_PROMPT {
        return Err(Status::TooLarge);
    }
    match buffer {
        Some(len) if prompt_len as usize <= len => Ok(()),
        _ => Err(Status::NoBuffer),
    }
}

/// One of the broker's sessions: its number, the client's badge, and the
/// inference service's session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Session {
    number: u32,
    badge: u32,
    service: u32,
}

/// The broker's sessions: at most one running (the service runs one at a
/// time), and each client's last ended one with its record (`RESULT`'s
/// reply), kept per client as the service keeps them (M3.2 review F1): at
/// the service every session is the broker's, so its record would be
/// replaced by the next client's.
#[derive(Default)]
pub struct Sessions {
    running: Option<Session>,
    ended: Vec<(Session, Vec<u8>)>,
    next: u32,
}

impl Sessions {
    /// A new session of `badge`'s, the service's `service`: the broker's
    /// number for it. Any session running before is forgotten: the
    /// service answered `GENERATE`, so it had ended there.
    pub fn start(&mut self, badge: u32, service: u32) -> u32 {
        self.next = self.next.wrapping_add(1).max(1);
        self.running = Some(Session {
            number: self.next,
            badge,
            service,
        });
        self.next
    }

    /// The service's session for `badge`'s running session `number`.
    pub fn running(&self, badge: u32, number: u32) -> Option<u32> {
        self.running
            .filter(|s| s.badge == badge && s.number == number)
            .map(|s| s.service)
    }

    /// `badge`'s running session `number` ended; `record` is the service's
    /// `RESULT` reply for it, if it gave one. Returns the service's
    /// session.
    pub fn end(&mut self, badge: u32, number: u32, record: Option<Vec<u8>>) -> Option<u32> {
        let s = self
            .running
            .filter(|s| s.badge == badge && s.number == number)?;
        self.running = None;
        self.ended.retain(|(e, _)| e.badge != badge);
        if let Some(r) = record {
            self.ended.push((s, r));
        }
        Some(s.service)
    }

    /// `badge`'s kept record of ended session `number`.
    pub fn record(&self, badge: u32, number: u32) -> Option<&[u8]> {
        self.ended
            .iter()
            .find(|(s, _)| s.badge == badge && s.number == number)
            .map(|(_, r)| r.as_slice())
    }

    /// Forgets client `badge` (`RELEASE` from `init`); the service's
    /// session to cancel, if it had one running.
    pub fn release(&mut self, badge: u32) -> Option<u32> {
        self.ended.retain(|(s, _)| s.badge != badge);
        let s = self.running.filter(|s| s.badge == badge)?;
        self.running = None;
        Some(s.service)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_is_admitted_in_the_services_order() {
        assert_eq!(admit(2, 20, 11, Some(4096)), Ok(()));
        // A remote model, before anything else (#369).
        for model in [32, 63, 64, 255] {
            assert_eq!(admit(model, 0, 0, None), Err(Status::NoModel), "{model}");
        }
        // A local model the service does not have is the service's to refuse.
        assert_eq!(admit(9, 20, 11, Some(4096)), Ok(()));
        assert_eq!(admit(31, 20, 11, Some(4096)), Ok(()));
        assert_eq!(admit(2, 0, 11, Some(4096)), Err(Status::BadRequest));
        assert_eq!(admit(2, 20, 0, Some(4096)), Err(Status::BadRequest));
        assert_eq!(admit(2, MAX_NEW + 1, 11, None), Err(Status::TooLarge));
        assert_eq!(admit(2, 1, MAX_PROMPT + 1, None), Err(Status::TooLarge));
        assert_eq!(admit(2, MAX_NEW, MAX_PROMPT, Some(64 << 10)), Ok(()));
        assert_eq!(admit(2, 20, 11, None), Err(Status::NoBuffer));
        assert_eq!(admit(2, 20, 4097, Some(4096)), Err(Status::NoBuffer));
    }

    #[test]
    fn forwarded_calls_end_before_the_clients() {
        // The runtime waits 10 s for NEXT, CANCEL, and RESULT; `init` 100 ms
        // for INFO, but a broker silent for 30 s is only then unresponsive.
        const {
            assert!(GENERATE_FORWARD_US < GENERATE_US);
            assert!(FORWARD_US < 10_000_000);
            assert!(INFO_FORWARD_US <= 1_000_000);
        }
    }

    #[test]
    fn sessions_map_to_the_services_and_stay_with_their_client() {
        let mut s = Sessions::default();
        let a = s.start(1, 70);
        assert_eq!(s.running(1, a), Some(70));
        assert_eq!(s.running(2, a), None, "another client's");
        assert_eq!(s.running(1, a + 1), None);
        assert_eq!(s.record(1, a), None, "running: no record yet");
        assert_eq!(s.end(1, a, Some(alloc::vec![0, 2])), Some(70));
        assert_eq!(s.running(1, a), None);
        assert_eq!(s.end(1, a, None), None, "ended once");
        assert_eq!(s.record(1, a), Some(&[0, 2][..]));
        // Another client's session: client 1's record stays (M3.2 F1).
        let b = s.start(2, 71);
        assert_ne!(a, b);
        assert_eq!(s.end(2, b, Some(alloc::vec![0, 9])), Some(71));
        assert_eq!(s.record(1, a), Some(&[0, 2][..]));
        assert_eq!(s.record(2, b), Some(&[0, 9][..]));
        assert_eq!(s.record(2, a), None);
        // Client 1's next session replaces its record when it ends.
        let c = s.start(1, 72);
        assert_eq!(s.record(1, a), Some(&[0, 2][..]));
        assert_eq!(s.end(1, c, None), Some(72));
        assert_eq!(s.record(1, a), None);
        // A release cancels the running session and drops the records.
        let d = s.start(2, 73);
        assert_eq!(s.release(1), None);
        assert_eq!(s.release(2), Some(73));
        assert_eq!(s.running(2, d), None);
        assert_eq!(s.record(2, b), None);
        // Numbers never 0, even past u32::MAX.
        s.next = u32::MAX;
        assert_eq!(s.start(1, 1), 1);
    }
}
