//! What agents use against their budgets and their groups' (D-022 items 4
//! and 5, resources.md, #116). The agent runtime keeps a [`Usage`] per
//! running attempt and a [`GroupUse`] per group; each request is checked
//! against both before anything is charged, so a refused request costs
//! nothing.

use pharos_proto::manifest::{Budget, Group};

/// The resource a request would exceed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Over {
    Tokens,
    NetSends,
    NetBytes,
    Data,
    /// Granted files read with `read_file` (#127).
    Files,
    /// Messages to other agents (#133).
    Messages,
    /// Knowledge versions (#144).
    Knowledge,
    /// A message or subtask past the budget's `depth` (#381).
    Depth,
    GroupTokens,
    GroupNet,
}

/// A group's shared amount over one minute.
// ponytail: a fixed window from its first use, not a sliding one; up to
// twice the rate across a window's edge. A sliding log if that matters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Window {
    start_us: u64,
    used: u64,
}

const MINUTE_US: u64 = 60_000_000;

impl Window {
    /// Whether `amount` more fits `limit` in the minute at `now`.
    pub fn fits(&self, now: u64, limit: u32, amount: u64) -> bool {
        let used = if now.saturating_sub(self.start_us) >= MINUTE_US {
            0
        } else {
            self.used
        };
        used.saturating_add(amount) <= u64::from(limit)
    }

    /// Counts `amount` in the minute at `now`.
    pub fn charge(&mut self, now: u64, amount: u64) {
        if now.saturating_sub(self.start_us) >= MINUTE_US {
            *self = Self {
                start_us: now,
                used: 0,
            };
        }
        self.used = self.used.saturating_add(amount);
    }
}

impl Window {
    /// What this minute has used at `now`.
    pub fn used(&self, now: u64) -> u64 {
        if now.saturating_sub(self.start_us) >= MINUTE_US {
            0
        } else {
            self.used
        }
    }

    /// Gives back `amount` charged at `charged_at` (what a request did not
    /// use, #118), into the minute it was charged in; nothing once a later
    /// minute has started, which that charge never counted in (M6.9 review
    /// F6: the refund took from whatever minute was current).
    pub fn refund(&mut self, charged_at: u64, amount: u64) {
        // A minute started after the charge started after `charged_at`.
        if charged_at >= self.start_us {
            self.used = self.used.saturating_sub(amount);
        }
    }
}

/// What one group's agents have used this minute.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GroupUse {
    pub tokens: Window,
    pub net: Window,
}

/// What one attempt has used.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub tokens: u64,
    pub net_sends: u64,
    pub net_bytes: u64,
    /// Bytes of granted files read (#127).
    pub file_bytes: u64,
    /// Messages sent (#133).
    pub messages: u64,
    /// Knowledge versions put (#144).
    pub knowledge: u64,
}

fn within(used: u64, amount: u64, limit: u32) -> bool {
    used.saturating_add(amount) <= u64::from(limit)
}

impl Usage {
    /// Charges `n` inference tokens, or refuses with what they would
    /// exceed.
    pub fn tokens(
        &mut self,
        budget: &Budget,
        group: Option<(&Group, &mut GroupUse)>,
        now: u64,
        n: u64,
    ) -> Result<(), Over> {
        if !within(self.tokens, n, budget.tokens) {
            return Err(Over::Tokens);
        }
        if let Some((g, u)) = &group
            && !u.tokens.fits(now, g.tokens_per_min, n)
        {
            return Err(Over::GroupTokens);
        }
        self.tokens += n;
        if let Some((_, u)) = group {
            u.tokens.charge(now, n);
        }
        Ok(())
    }

    /// Charges reading `bytes` of a granted file, or refuses (#127).
    pub fn read_file(&mut self, budget: &Budget, bytes: u64) -> Result<(), Over> {
        let limit = u64::from(budget.file_kb).saturating_mul(1024);
        if self.file_bytes.saturating_add(bytes) > limit {
            return Err(Over::Files);
        }
        self.file_bytes += bytes;
        Ok(())
    }

    /// Charges one message to another agent, or refuses (#133).
    pub fn message(&mut self, budget: &Budget) -> Result<(), Over> {
        if !within(self.messages, 1, budget.messages) {
            return Err(Over::Messages);
        }
        self.messages += 1;
        Ok(())
    }

    /// Charges one knowledge version, or refuses (#144).
    pub fn knowledge(&mut self, budget: &Budget) -> Result<(), Over> {
        if !within(self.knowledge, 1, budget.knowledge) {
            return Err(Over::Knowledge);
        }
        self.knowledge += 1;
        Ok(())
    }

    /// Charges `bytes` already received (an HTTPS answer, #282): never
    /// refused, so a later request is refused instead once over.
    // ponytail: the group's per-minute bucket is charged on sending only.
    pub fn received(&mut self, bytes: u64) {
        self.net_bytes = self.net_bytes.saturating_add(bytes);
    }

    /// Charges one datagram of `bytes`, or refuses with what it would
    /// exceed.
    pub fn send(
        &mut self,
        budget: &Budget,
        group: Option<(&Group, &mut GroupUse)>,
        now: u64,
        bytes: u64,
    ) -> Result<(), Over> {
        if !within(self.net_sends, 1, budget.net_sends) {
            return Err(Over::NetSends);
        }
        if !within(self.net_bytes, bytes, budget.net_bytes) {
            return Err(Over::NetBytes);
        }
        if let Some((g, u)) = &group
            && !u.net.fits(now, g.net_bytes_per_min, bytes)
        {
            return Err(Over::GroupNet);
        }
        self.net_sends += 1;
        self.net_bytes += bytes;
        if let Some((_, u)) = group {
            u.net.charge(now, bytes);
        }
        Ok(())
    }
}

/// An attempt's requests over time: `rate` a second, with a burst of
/// `rate` (D-022 item 4: one past it is held, not refused).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bucket {
    /// Requests available, in millionths.
    level: u64,
    at_us: u64,
}

const ONE: u64 = 1_000_000;

impl Bucket {
    /// A full bucket at `now`.
    pub fn full(rate: u32, now: u64) -> Self {
        Self {
            level: u64::from(rate).saturating_mul(ONE),
            at_us: now,
        }
    }

    /// Takes one request at `now`; else how many microseconds until one is
    /// there. `u32::MAX` is no limit.
    pub fn take(&mut self, rate: u32, now: u64) -> Result<(), u64> {
        if rate == u32::MAX {
            return Ok(());
        }
        let rate = u64::from(rate);
        let gained = now.saturating_sub(self.at_us).saturating_mul(rate);
        self.level = self
            .level
            .saturating_add(gained)
            .min(rate.saturating_mul(ONE));
        self.at_us = now;
        if self.level >= ONE {
            self.level -= ONE;
            Ok(())
        } else if rate == 0 {
            Err(u64::MAX)
        } else {
            Err((ONE - self.level).div_ceil(rate))
        }
    }
}

impl Usage {
    /// Gives back `n` tokens charged at `charged_at` but not used (#118):
    /// to the group only within the minute they were charged in.
    pub fn refund_tokens(&mut self, group: Option<&mut GroupUse>, charged_at: u64, n: u64) {
        self.tokens = self.tokens.saturating_sub(n);
        if let Some(g) = group {
            g.tokens.refund(charged_at, n);
        }
    }

    /// Charges `n` tokens already spent, past the budget if need be: a
    /// provider's input count over what was charged for it (#369,
    /// broker.md, "Origin, tokens, and fallback").
    pub fn spent_tokens(&mut self, group: Option<&mut GroupUse>, now: u64, n: u64) {
        self.tokens = self.tokens.saturating_add(n);
        if let Some(g) = group {
            g.tokens.charge(now, n);
        }
    }
}

/// A remote model's request framing (broker.md, open question 3): tokens
/// charged per request beyond the prompt's bytes, corrected after.
pub const REMOTE_FRAMING: u64 = 64;

/// What an inference request is charged for its prompt before the answer
/// (#118, #369): its bytes, which bound a local model's tokens, plus
/// [`REMOTE_FRAMING`] for a remote model (`remote`).
pub fn prompt_charge(remote: bool, prompt_len: u32) -> u64 {
    u64::from(prompt_len) + if remote { REMOTE_FRAMING } else { 0 }
}

/// The prompt's charge corrected by the reported count: tokens to give
/// back, or to charge on top (a provider's count over the charge is
/// charged anyway, #369).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settle {
    Refund(u64),
    Extra(u64),
}

/// Settles `charged` prompt tokens against the `reported` count.
pub fn settle(charged: u64, reported: u32) -> Settle {
    let reported = u64::from(reported);
    if reported > charged {
        Settle::Extra(reported - charged)
    } else {
        Settle::Refund(charged - reported)
    }
}

/// Whether a remote model's `GENERATE` that did not start keeps its whole
/// charge (M6.9 review F2, broker.md, "Origin, tokens, and fallback"):
/// `reply` is the broker's status, `None` for no reply or one the runtime
/// cannot read. The broker keeps its own charge for a request that may
/// have reached the provider and did not fail there (the gateway's `sent`,
/// and not a TLS failure, a timeout, or HTTP 429 or 5xx); the runtime sees
/// only the status, so it mirrors that rule where the status tells, and
/// keeps the charge where it does not:
///
/// - **Given back:** refusals before anything is sent (`BAD_REQUEST`,
///   `VERSION`, `NO_ACCESS`, `BUSY`, `TOO_LARGE`, `NO_BUFFER`, `NO_MODEL`,
///   `CONTEXT`, `OVER_LIMIT`); a fallback that could not start in time
///   is `BUSY`, given back as at the broker.
/// - **Kept:** `ANSWER` (an HTTP status other than 200, an answer the
///   broker refused, or the gateway's own after sending), and, as the
///   status alone does not say whether the request left, `NO_SECRET`,
///   `NO_AUDIT`, `INTERNAL`, `TLS` and `TIMEOUT` (either may come after the
///   request left), any other status, and no reply. An HTTP 429
///   or 5xx with no fallback is `ANSWER` here, kept, where the broker
///   gives its own charge back: the conservative side.
pub fn remote_failure_keeps(reply: Option<u8>) -> bool {
    use pharos_proto::infer::Status;
    let Some(code) = reply else {
        return true;
    };
    // A code the interface does not know reads as `BAD_REQUEST`: kept.
    let status = Status::from_code(code);
    status as u8 != code
        || !matches!(
            status,
            Status::BadRequest
                | Status::Version
                | Status::NoAccess
                | Status::Busy
                | Status::TooLarge
                | Status::NoBuffer
                | Status::NoModel
                | Status::Context
                | Status::OverLimit
        )
}

/// Whether replacing a file of `old` bytes by `new` keeps the agent's
/// files, now `stored` bytes in total, within its `data_kb`.
pub fn data_fits(budget: &Budget, stored: u64, old: u64, new: u64) -> Result<(), Over> {
    let total = stored.saturating_sub(old).saturating_add(new);
    if total <= u64::from(budget.data_kb).saturating_mul(1024) {
        Ok(())
    } else {
        Err(Over::Data)
    }
}

/// Whether one more attempt of `pages` fits `group`, which has `running`
/// attempts whose page limits come to `pages_running`.
pub fn room(group: &Group, running: u32, pages_running: u64, pages: u32) -> bool {
    running < group.agents
        && pages_running.saturating_add(u64::from(pages)) <= u64::from(group.pages)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITED: Budget = Budget {
        cpu_ms: 100,
        tokens: 40,
        net_sends: 2,
        net_bytes: 64,
        data_kb: 1,
        file_kb: 2,
        messages: 2,
        knowledge: 1,
        rate: 2,
        depth: 2,
        group: b"g",
    };
    const GROUP: Group = Group {
        name: b"g",
        agents: 1,
        pages: 300,
        tokens_per_min: 30,
        net_bytes_per_min: 48,
        supervisor: b"",
        workers: &[],
        verifier: pharos_proto::manifest::Verifier::None,
    };

    #[test]
    fn an_attempt_stays_within_its_budget() {
        let mut u = Usage::default();
        assert_eq!(u.tokens(&LIMITED, None, 0, 41), Err(Over::Tokens));
        assert_eq!(u.tokens(&LIMITED, None, 0, 40), Ok(()));
        assert_eq!(u.tokens(&LIMITED, None, 0, 1), Err(Over::Tokens));
        assert_eq!(u.send(&LIMITED, None, 0, 40), Ok(()));
        assert_eq!(u.send(&LIMITED, None, 0, 40), Err(Over::NetBytes));
        assert_eq!(u.send(&LIMITED, None, 0, 10), Ok(()));
        assert_eq!(u.send(&LIMITED, None, 0, 1), Err(Over::NetSends));
        assert_eq!((u.net_sends, u.net_bytes), (2, 50), "refusals cost nothing");
    }

    #[test]
    fn granted_files_read_within_the_budget() {
        let mut u = Usage::default();
        assert_eq!(u.read_file(&LIMITED, 2049), Err(Over::Files));
        assert_eq!(u.file_bytes, 0, "a refused read costs nothing");
        assert_eq!(u.read_file(&LIMITED, 2000), Ok(()));
        assert_eq!(u.read_file(&LIMITED, 48), Ok(()));
        assert_eq!(u.read_file(&LIMITED, 1), Err(Over::Files));
        assert_eq!(
            Usage::default().read_file(&Budget::UNLIMITED, u64::from(u32::MAX)),
            Ok(())
        );
    }

    #[test]
    fn messages_within_the_budget() {
        let mut u = Usage::default();
        assert_eq!(u.message(&LIMITED), Ok(()));
        assert_eq!(u.message(&LIMITED), Ok(()));
        assert_eq!(u.message(&LIMITED), Err(Over::Messages));
        assert_eq!(u.messages, 2, "a refused message costs nothing");
        assert_eq!(u.knowledge(&LIMITED), Ok(()));
        assert_eq!(u.knowledge(&LIMITED), Err(Over::Knowledge));
        assert_eq!(u.knowledge, 1, "a refused put costs nothing");
    }

    #[test]
    fn a_group_shares_its_minute() {
        let mut g = GroupUse::default();
        let (mut a, mut b) = (Usage::default(), Usage::default());
        let free = Budget::UNLIMITED;
        assert_eq!(a.send(&free, Some((&GROUP, &mut g)), 1, 40), Ok(()));
        assert_eq!(
            b.send(&free, Some((&GROUP, &mut g)), 2, 10),
            Err(Over::GroupNet)
        );
        assert_eq!(b.net_sends, 0, "nothing charged");
        assert_eq!(b.send(&free, Some((&GROUP, &mut g)), 3, 8), Ok(()));
        assert_eq!(
            b.send(&free, Some((&GROUP, &mut g)), 1 + MINUTE_US, 40),
            Ok(()),
            "a new minute"
        );
        assert_eq!(
            a.tokens(&free, Some((&GROUP, &mut g)), 5, 31),
            Err(Over::GroupTokens)
        );
        assert_eq!(a.tokens(&free, Some((&GROUP, &mut g)), 5, 30), Ok(()));
    }

    #[test]
    fn unused_tokens_come_back() {
        let mut g = GroupUse::default();
        let mut u = Usage::default();
        assert_eq!(u.tokens(&LIMITED, Some((&GROUP, &mut g)), 0, 30), Ok(()));
        u.refund_tokens(Some(&mut g), 0, 20);
        assert_eq!(u.tokens, 10);
        assert_eq!(
            u.tokens(&LIMITED, Some((&GROUP, &mut g)), 0, 20),
            Ok(()),
            "the group's too"
        );
        u.refund_tokens(None, 0, 100);
        assert_eq!(u.tokens, 0, "never below zero");
    }

    #[test]
    fn a_failed_remote_request_keeps_its_charge_if_it_may_have_reached_the_provider() {
        use pharos_proto::infer::Status;
        // M6.9 review F2: refunded only when the broker refused before
        // sending; a TLS failure or a timeout may come after the request
        // left, so it keeps its charge.
        for s in [
            Status::BadRequest,
            Status::Version,
            Status::NoAccess,
            Status::Busy,
            Status::TooLarge,
            Status::NoBuffer,
            Status::NoModel,
            Status::Context,
            Status::OverLimit,
        ] {
            assert!(!remote_failure_keeps(Some(s as u8)), "{s:?}");
        }
        for s in [
            Status::Answer,
            Status::Tls,
            Status::Timeout,
            Status::NoSecret,
            Status::NoAudit,
            Status::Internal,
            Status::ModelInvalid,
            Status::NoSession,
            Status::NotFound,
        ] {
            assert!(remote_failure_keeps(Some(s as u8)), "{s:?}");
        }
        assert!(remote_failure_keeps(None), "no reply");
        // A code the interface does not know is no refusal it knows.
        assert!(remote_failure_keeps(Some(200)));
    }

    #[test]
    fn a_refund_after_the_minute_leaves_the_next_one_alone() {
        // M6.9 review F6: 30 charged in one minute, 10 in the next, then
        // the first request's 30 refunded: the new minute keeps its 10.
        let mut w = Window::default();
        w.charge(5, 30);
        w.charge(5 + MINUTE_US, 10);
        w.refund(5, 30);
        assert_eq!(w.used(5 + MINUTE_US), 10);
        // Within its own minute it comes back, from a charge at its start
        // or later.
        w.refund(5 + MINUTE_US, 4);
        assert_eq!(w.used(6 + MINUTE_US), 6);
        w.refund(MINUTE_US + 30, 100);
        assert_eq!(w.used(6 + MINUTE_US), 0, "never below zero");
        // Through an attempt's usage: its own count still comes back.
        let mut g = GroupUse::default();
        let mut u = Usage::default();
        assert_eq!(u.tokens(&LIMITED, Some((&GROUP, &mut g)), 1, 30), Ok(()));
        let later = 1 + MINUTE_US;
        u.refund_tokens(Some(&mut g), later, 0);
        assert_eq!(
            u.tokens(&LIMITED, Some((&GROUP, &mut g)), later, 10),
            Ok(())
        );
        u.refund_tokens(Some(&mut g), 1, 30);
        assert_eq!((u.tokens, g.tokens.used(later)), (10, 10));
    }

    #[test]
    fn data_counts_the_replaced_file_once() {
        assert_eq!(data_fits(&LIMITED, 0, 0, 600), Ok(()));
        assert_eq!(data_fits(&LIMITED, 600, 0, 600), Err(Over::Data));
        assert_eq!(data_fits(&LIMITED, 600, 600, 300), Ok(()));
        assert_eq!(data_fits(&LIMITED, 300, 0, 724), Ok(()), "exactly 1 KiB");
        assert_eq!(data_fits(&LIMITED, 300, 0, 725), Err(Over::Data));
    }

    #[test]
    fn requests_come_at_the_rate_after_a_burst() {
        let mut b = Bucket::full(2, 0);
        assert_eq!(b.take(2, 0), Ok(()));
        assert_eq!(b.take(2, 0), Ok(()), "a burst of 2");
        assert_eq!(b.take(2, 0), Err(500_000), "the next in half a second");
        assert_eq!(b.take(2, 499_999), Err(1));
        assert_eq!(b.take(2, 500_000), Ok(()));
        assert_eq!(b.take(2, 10_000_000), Ok(()), "refilled, at most 2");
        assert_eq!(b.take(2, 10_000_000), Ok(()));
        assert_eq!(b.take(2, 10_000_000), Err(500_000));
        assert_eq!(Bucket::full(0, 0).take(u32::MAX, 0), Ok(()), "no limit");
    }

    #[test]
    fn a_group_holds_attempts_and_pages() {
        assert!(room(&GROUP, 0, 0, 256));
        assert!(!room(&GROUP, 1, 0, 1), "one attempt at a time");
        let wide = Group { agents: 4, ..GROUP };
        assert!(room(&wide, 1, 256, 44));
        assert!(!room(&wide, 1, 256, 45), "pages together");
    }

    #[test]
    fn a_remote_prompt_is_charged_its_framing_and_settled_by_the_count() {
        // #369: bytes plus 64 for a remote model, bytes alone for a local.
        assert_eq!(prompt_charge(false, 100), 100);
        assert_eq!(prompt_charge(true, 100), 164);
        assert_eq!(prompt_charge(true, u32::MAX), u64::from(u32::MAX) + 64);
        assert_eq!(settle(164, 30), Settle::Refund(134));
        assert_eq!(settle(164, 164), Settle::Refund(0));
        assert_eq!(settle(164, 200), Settle::Extra(36));
        assert_eq!(settle(0, u32::MAX), Settle::Extra(u64::from(u32::MAX)));

        // A count over the charge is charged past the budget, and comes
        // back as a refund would.
        let mut u = Usage::default();
        let mut g = GroupUse::default();
        let wide = Group {
            tokens_per_min: 1000,
            ..GROUP
        };
        u.tokens(&LIMITED, Some((&wide, &mut g)), 0, 40).unwrap();
        u.spent_tokens(Some(&mut g), 0, 25);
        assert_eq!(u.tokens, 65);
        assert_eq!(g.tokens.used(0), 65);
        assert_eq!(u.tokens(&LIMITED, None, 0, 1), Err(Over::Tokens));
        u.refund_tokens(Some(&mut g), 0, 65);
        assert_eq!((u.tokens, g.tokens.used(0)), (0, 0));
    }
}
