//! Backpressure as a recorded pause (#383; tenants.md, "Backpressure as a
//! pause"; D-042). When what an agent asks for is only taken for now (the
//! inference service's or the model broker's `BUSY` or tokens-a-minute
//! `OVER_LIMIT`, the runtime's one inference session held by another
//! agent, or a full channel), the agent runtime keeps the request and its
//! reply capability in the slot, as it does past the agent's rate, and
//! tries it again every [`RETRY_US`], or at once when a receiver
//! acknowledges. An inference waits at most [`INFER_US`], a channel send
//! the attempt's remaining time; then the agent gets the status it would
//! have had at once. The agent uses no CPU meanwhile.
//!
//! A pause is recorded twice, whatever the number of tries: when it starts
//! (`paused <reason>`, [`Pause::started`]) and when it ends (`<how>
//! <reason> <ms> ms`, [`Pause::ended`]). Exhausted per-task totals stay
//! refusals: waiting cannot fix them.

use alloc::vec::Vec;

use pharos_proto::status;

/// How often a paused request is tried again.
pub const RETRY_US: u64 = 50_000;
/// The longest an inference waits: the `GENERATE` call's own wait.
pub const INFER_US: u64 = pharos_proto::infer::GENERATE_US;

/// What a paused request waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// A channel holding as many unacknowledged messages as it may.
    Channel,
    /// The runtime's one inference session, another agent's.
    Session,
    /// The inference service's or broker's `BUSY`.
    Busy,
    /// The inference service's or broker's tokens-a-minute `OVER_LIMIT`.
    Limit,
}

impl Reason {
    pub fn name(self) -> &'static [u8] {
        match self {
            Self::Channel => b"channel",
            Self::Session => b"session",
            Self::Busy => b"busy",
            Self::Limit => b"limit",
        }
    }

    /// Whether an inference waits for it, so [`INFER_US`] bounds it.
    pub fn inference(self) -> bool {
        self != Self::Channel
    }
}

/// What the inference service's or broker's answer `code` to a `GENERATE`
/// waits for, if anything: only its `BUSY` and its `OVER_LIMIT` pause.
pub fn infer_reply(code: u8) -> Option<Reason> {
    match code {
        status::BUSY => Some(Reason::Busy),
        status::OVER_LIMIT => Some(Reason::Limit),
        _ => None,
    }
}

/// How a pause ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// Tried again and answered with something other than the pause's
    /// status (the request went through, or was refused otherwise).
    Served,
    /// At its bound: the status it would have had at once.
    TimedOut,
    /// The attempt ended (a stop, its deadline, or a crash).
    Ended,
}

impl End {
    pub fn name(self) -> &'static [u8] {
        match self {
            Self::Served => b"served",
            Self::TimedOut => b"timed out",
            Self::Ended => b"ended",
        }
    }
}

/// One paused request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pause {
    pub reason: Reason,
    /// When it started.
    pub since: u64,
    /// When it is answered with its status, if not served before.
    pub until: u64,
    /// When it is tried next.
    next: u64,
}

impl Pause {
    /// A pause for `reason` starting at `now`, in an attempt that ends at
    /// `attempt_ends`: an inference waits [`INFER_US`], a channel send
    /// what is left of the attempt; neither past the attempt's end.
    pub fn new(reason: Reason, now: u64, attempt_ends: u64) -> Self {
        let until = if reason.inference() {
            now.saturating_add(INFER_US).min(attempt_ends)
        } else {
            attempt_ends
        };
        let until = until.max(now);
        Self {
            reason,
            since: now,
            until,
            next: now.saturating_add(RETRY_US).min(until),
        }
    }

    /// Whether it is to be tried at `now`.
    pub fn due(&self, now: u64) -> bool {
        now >= self.next
    }

    /// How long from `now` until it is tried.
    pub fn wait(&self, now: u64) -> u64 {
        self.next.saturating_sub(now)
    }

    /// Tried at once: a receiver acknowledged.
    pub fn wake(&mut self) {
        self.next = self.since;
    }

    /// A try at `now` that would pause again: true to keep waiting (the
    /// next try set), false at its bound.
    pub fn again(&mut self, now: u64) -> bool {
        if now >= self.until {
            return false;
        }
        self.next = now.saturating_add(RETRY_US).min(self.until);
        true
    }

    /// The detail of its start record: `paused <reason>`.
    pub fn started(&self) -> Vec<u8> {
        [&b"paused "[..], self.reason.name()].concat()
    }

    /// The detail of its end record at `now`: `<how> <reason> <ms> ms`,
    /// the milliseconds it waited.
    pub fn ended(&self, how: End, now: u64) -> Vec<u8> {
        let ms = now.saturating_sub(self.since) / 1000;
        let mut d = Vec::from(how.name());
        d.push(b' ');
        d.extend_from_slice(self.reason.name());
        d.extend_from_slice(alloc::format!(" {ms} ms").as_bytes());
        d
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pharos_proto::audit::MAX_DETAIL;

    #[test]
    fn only_busy_and_over_limit_from_the_service_pause() {
        assert_eq!(infer_reply(status::BUSY), Some(Reason::Busy));
        assert_eq!(infer_reply(status::OVER_LIMIT), Some(Reason::Limit));
        for code in [
            status::OK,
            status::NO_ACCESS,
            status::NO_BUFFER,
            status::TOO_LARGE,
            status::INTERNAL,
            status::BAD_REQUEST,
        ] {
            assert_eq!(infer_reply(code), None, "status {code}");
        }
    }

    #[test]
    fn an_inference_waits_60_s_a_channel_the_attempt() {
        let s = 1_000_000;
        let p = Pause::new(Reason::Busy, s, u64::MAX);
        assert_eq!(p.until, s + 60_000_000);
        for r in [Reason::Session, Reason::Limit] {
            assert_eq!(Pause::new(r, s, u64::MAX).until, s + INFER_US);
        }
        // Never past the attempt's end.
        assert_eq!(
            Pause::new(Reason::Busy, s, s + 5_000_000).until,
            s + 5_000_000
        );
        let c = Pause::new(Reason::Channel, s, s + 90_000_000);
        assert_eq!(
            c.until,
            s + 90_000_000,
            "a channel waits the attempt's time"
        );
        // An attempt already over: answered at the first try.
        let mut over = Pause::new(Reason::Channel, s, s - 1);
        assert_eq!(over.until, s);
        assert!(over.due(s) && !over.again(s));
    }

    #[test]
    fn tried_every_50_ms_until_the_bound() {
        let s = 1_000_000;
        let mut p = Pause::new(Reason::Session, s, u64::MAX);
        assert!(!p.due(s) && p.due(s + RETRY_US));
        assert_eq!(p.wait(s + 10_000), 40_000);
        let mut tries = 0;
        let mut now = s + RETRY_US;
        // Bounded, so a pause without its bound fails rather than spins.
        while tries < 2_000 && p.again(now) {
            tries += 1;
            assert!(!p.due(now) && p.due(now + RETRY_US));
            now += RETRY_US;
        }
        assert_eq!(now, p.until);
        assert_eq!(tries, (INFER_US / RETRY_US) as usize - 1);
        // The last try is at the bound, not after it.
        let mut q = Pause::new(Reason::Busy, s, s + 70_000);
        assert!(q.again(s + RETRY_US) && q.due(s + 70_000) && !q.due(s + 69_999));
        assert!(!q.again(s + 70_000));
    }

    #[test]
    fn an_acknowledgement_wakes_it() {
        let s = 1_000_000;
        let mut p = Pause::new(Reason::Channel, s, s + 60_000_000);
        assert!(p.again(s + 20_000) && !p.due(s + 30_000));
        p.wake();
        assert!(p.due(s + 30_000));
    }

    #[test]
    fn recorded_with_what_it_waited_for_and_how_long() {
        let s = 1_000_000;
        let p = Pause::new(Reason::Channel, s, u64::MAX);
        assert_eq!(p.started(), b"paused channel");
        assert_eq!(
            p.ended(End::Served, s + 1_834_999),
            b"served channel 1834 ms"
        );
        let b = Pause::new(Reason::Busy, s, u64::MAX);
        assert_eq!(b.started(), b"paused busy");
        assert_eq!(b.ended(End::TimedOut, b.until), b"timed out busy 60000 ms");
        let l = Pause::new(Reason::Limit, s, u64::MAX);
        assert_eq!(l.ended(End::Ended, s + 250_000), b"ended limit 250 ms");
        let n = Pause::new(Reason::Session, s, u64::MAX);
        assert_eq!(n.started(), b"paused session");
        // The longest fits a record's detail.
        let longest = n.ended(End::TimedOut, u64::MAX);
        assert!(longest.len() <= MAX_DETAIL, "{}", longest.len());
    }
}
