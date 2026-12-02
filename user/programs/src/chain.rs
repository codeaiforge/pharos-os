//! An attempt's place in its chain of messages and subtasks (#381;
//! tenants.md, "Correlation, causation, and depth"; D-042 (j)). The agent
//! runtime keeps one [`Chain`] per running attempt and sets every field
//! itself: nothing an agent sends changes them.
//!
//! An attempt starts at its task's correlation and depth (a root task: its
//! own ID and 0). Each message it receives raises its depth to the
//! message's, and makes that message's `message` intent the cause of what
//! it sends next. A message or subtask it sends is one deeper than the
//! attempt; past the sender's budget `depth` it is refused ([`within`],
//! [`Over::Depth`]), so agents triggering each other cannot loop without
//! bound.

use pharos_proto::manifest::{Budget, MAX_DEPTH};
use pharos_proto::trace::{Cause, Trace};

use crate::budgets::Over;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chain {
    task: u32,
    correlation: u32,
    /// The deepest task or message this attempt has received.
    depth: u32,
    /// The audit sequence of the last received message's intent.
    last: Option<u64>,
}

impl Chain {
    /// An attempt of task `task`, of the chain `correlation`, at `depth`.
    pub fn start(task: u32, correlation: u32, depth: u32) -> Self {
        Self {
            task,
            correlation,
            depth: depth.min(MAX_DEPTH),
            last: None,
        }
    }

    /// A message received at `depth`, sent under the `message` intent
    /// `sequence`; a record from before #381 has neither, and counts as
    /// depth 1, the least a message has.
    pub fn received(&mut self, depth: Option<u32>, sequence: Option<u64>) {
        let depth = depth.unwrap_or(1).min(MAX_DEPTH);
        self.depth = self.depth.max(depth);
        if sequence.is_some() {
            self.last = sequence;
        }
    }

    /// The deepest received.
    pub fn depth(&self) -> u32 {
        self.depth
    }

    /// A message sent now: its trace, one deeper than the attempt, which
    /// [`within`] then checks.
    pub fn message(&self) -> Trace {
        Trace {
            correlation: self.correlation,
            cause: Some(match self.last {
                Some(seq) => Cause::Message(seq),
                None => Cause::Task(self.task),
            }),
            depth: self.depth + 1,
        }
    }

    /// A subtask submitted now: its trace (it inherits the correlation;
    /// its cause is the record's task, so none is recorded).
    pub fn subtask(&self) -> Trace {
        Trace {
            cause: None,
            ..self.message()
        }
    }
}

/// Whether a message or subtask at `trace` is within `budget`: refused
/// past its `depth`, never at it.
pub fn within(trace: &Trace, budget: &Budget) -> Result<(), Over> {
    if trace.depth > budget.depth {
        return Err(Over::Depth);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn budget(depth: u32) -> Budget {
        Budget {
            depth,
            ..Budget::UNLIMITED
        }
    }

    #[test]
    fn a_message_is_one_deeper_than_the_deepest_received() {
        let mut c = Chain::start(4, 4, 0);
        assert_eq!(
            c.message(),
            Trace {
                correlation: 4,
                cause: Some(Cause::Task(4)),
                depth: 1
            }
        );
        // Sending does not deepen the sender.
        assert_eq!(c.message().depth, 1);
        // A deeper message raises it, a shallower one does not lower it.
        c.received(Some(3), Some(70));
        c.received(Some(1), Some(71));
        let next = c.message();
        assert_eq!(next.depth, 4);
        assert_eq!(next.cause, Some(Cause::Message(71)), "the last received");
        assert_eq!(next.correlation, 4, "its own task's chain");
        assert_eq!(c.depth(), 3);
    }

    #[test]
    fn a_subtask_is_its_supervisors_depth_plus_one_in_its_chain() {
        // A root task: its own ID, depth 0.
        let root = Chain::start(9, 9, 0);
        let sub = root.subtask();
        assert_eq!(
            sub,
            Trace {
                correlation: 9,
                cause: None,
                depth: 1
            }
        );
        // The subtask's attempt inherits the correlation and its depth.
        let mut worker = Chain::start(12, sub.correlation, sub.depth);
        assert_eq!(worker.message().correlation, 9);
        assert_eq!(worker.message().cause, Some(Cause::Task(12)));
        assert_eq!(worker.subtask().depth, 2);
        // A supervisor that received a deeper message submits deeper.
        worker.received(Some(5), Some(3));
        assert_eq!(worker.subtask().depth, 6);
    }

    #[test]
    fn refused_past_the_budget_not_at_it() {
        let mut c = Chain::start(1, 1, 0);
        c.received(Some(7), Some(10));
        // Depth 8 with a budget of 8: allowed; 9: refused.
        assert_eq!(c.message().depth, 8);
        assert_eq!(within(&c.message(), &budget(8)), Ok(()));
        assert_eq!(within(&c.subtask(), &budget(8)), Ok(()));
        c.received(Some(8), Some(11));
        assert_eq!(within(&c.message(), &budget(8)), Err(Over::Depth));
        assert_eq!(within(&c.subtask(), &budget(8)), Err(Over::Depth));
        assert_eq!(within(&c.message(), &budget(9)), Ok(()));
        // A budget of 0: no message or subtask at all.
        let root = Chain::start(1, 1, 0);
        assert_eq!(within(&root.message(), &budget(0)), Err(Over::Depth));
        // Never past `MAX_DEPTH`, whatever a record claims.
        let mut deep = Chain::start(1, 1, u32::MAX);
        deep.received(Some(u32::MAX), None);
        assert_eq!(deep.depth(), MAX_DEPTH);
        assert_eq!(
            within(&deep.message(), &Budget::UNLIMITED),
            Err(Over::Depth)
        );
    }

    #[test]
    fn a_record_from_before_381_counts_as_depth_one() {
        let mut c = Chain::start(2, 2, 0);
        c.received(None, None);
        let t = c.message();
        assert_eq!((t.depth, t.cause), (2, Some(Cause::Task(2))));
    }
}
