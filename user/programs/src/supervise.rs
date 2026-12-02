//! `init`'s restart rules (#150, services.md, D-026): a policy per service
//! table entry, the delay before each restart, and who depends on whom.

use alloc::vec::Vec;

pub use pharos_services::Restart;

/// The first restart's delay; each later one is 4 times the one before.
pub const FIRST_DELAY_US: u64 = 100_000;

/// How long to wait before restart `done + 1`, in microseconds, when the
/// first waits `first_us` (`FIRST_DELAY_US` unless the configuration says
/// otherwise, M4.5); `None` once the policy's restarts are used up.
pub fn delay(policy: Restart, first_us: u64, done: u8) -> Option<u64> {
    (done < policy.limit()).then(|| first_us.saturating_mul(1 << (2 * u32::from(done.min(20)))))
}

/// How often `init` checks each ready daemon's health (M4.5, D-030).
pub const CHECK_US: u64 = 10_000_000;
/// How long one check waits for an answer.
pub const INFO_US: u64 = 100_000;

/// How long service `name` may answer no check before it is
/// unresponsive: the inference service serves one generation at a time,
/// the agent runtime waits for it up to twice [`pharos_proto::infer::GENERATE_US`] in one
/// request (M4.5 review F1), as the model broker does (#366), and the store
/// may be reading a 16 MiB image;
/// compiled, never configured (services.md).
pub fn quiet_us(name: &str) -> u64 {
    match name {
        "infer" => 600_000_000,
        "agents" | "broker" => 180_000_000,
        "store" => 60_000_000,
        _ => 30_000_000,
    }
}

/// Whether a service that last answered at `answered` is unresponsive at
/// `now` (both `uptime`s).
pub fn unresponsive(name: &str, answered: u64, now: u64) -> bool {
    now.saturating_sub(answered) > quiet_us(name)
}

/// The entries that depend on entry `i`, directly or through others, in
/// table order; `after[j]` lists the entries `j` needs.
pub fn dependents(after: &[&[usize]], i: usize) -> Vec<usize> {
    let mut found: Vec<usize> = Vec::new();
    // Entries only depend on earlier ones, so one pass in order finds all.
    for (j, needs) in after.iter().enumerate() {
        if needs.iter().any(|&n| n == i || found.contains(&n)) {
            found.push(j);
        }
    }
    found
}

/// `text` cut to at most `max` bytes after a `,` or `;` (then ` ...`), so
/// a cut list never ends in part of a name (M4.1 review, F1); `text`
/// itself if it fits, its first `max` bytes if it has no such place.
pub fn cut_list(text: &[u8], max: usize) -> Vec<u8> {
    if text.len() <= max {
        return text.to_vec();
    }
    let room = max.saturating_sub(4);
    match text[..room].iter().rposition(|b| matches!(b, b',' | b';')) {
        Some(i) => [&text[..=i], b" ..."].concat(),
        None => text[..max].to_vec(),
    }
}

/// `init`'s `RUNTIME` to `trust` for tenant `t`'s runtime (#170, #378):
/// `[version, op]`, then the tenant's byte for tenants 1 to 3, which
/// `trust` registers as that tenant's runtime (#379).
pub fn registration(t: u8) -> alloc::vec::Vec<u8> {
    let mut m = alloc::vec![
        pharos_proto::trust::VERSION,
        pharos_proto::trust::op::RUNTIME
    ];
    if t != 0 {
        m.push(t);
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_rights_are_the_kernels() {
        use pharos_services::rights as m;
        use pharos_user::rights as k;
        assert_eq!(
            [
                m::SEND,
                m::RECEIVE,
                m::GRANT,
                m::WRITE,
                m::READ,
                m::MAP,
                m::IRQ,
                m::CONFIG,
                m::WAIT,
                m::STOP,
                m::MOUNT
            ],
            [
                k::SEND,
                k::RECEIVE,
                k::GRANT,
                k::WRITE,
                k::READ,
                k::MAP,
                k::IRQ,
                k::CONFIG,
                k::WAIT,
                k::STOP,
                k::MOUNT
            ]
        );
    }

    #[test]
    fn tenants_numbers_agree_with_the_services() {
        // tenants.md, #378: `pharos_services` has no dependencies, so the
        // numbers each service reads are checked against its table here.
        use pharos_proto::{audit, knowledge, store, trust};
        use pharos_services::{TENANT_BADGES, arg_running, runtime_arg};
        for (t, b) in TENANT_BADGES.iter().enumerate() {
            let (name, files) = match t {
                0 => (&b"agents"[..], &b"files"[..]),
                _ => (&RUNTIME_NAME[t][..], &FILES_NAME[t][..]),
            };
            assert_eq!(store::namespace(b.store), Some((name, false)), "{t}");
            let ro = b.files | store::READ_ONLY;
            assert_eq!(store::namespace(ro), Some((files, true)), "{t}");
            assert_eq!(u32::from(audit::client::RUNTIMES[t]), b.audit, "{t}");
            // `trust` takes each tenant's runtime by its badge (#379); the
            // knowledge service each tenant's, in its own scopes only (#385):
            // scope 0 is tenant 0's.
            assert_eq!(trust::RUNTIMES[t], b.trust, "{t}");
            assert_eq!(knowledge::client::RUNTIMES[t], b.knowledge, "{t}");
            assert_eq!(trust::runtime_tenant(b.trust), Some(t as u8), "{t}");
            let get = knowledge::Request::Get {
                scope: 0,
                key: b"k",
                version: 0,
                readable: 0,
            };
            assert_eq!(
                crate::knowledge::Service::allowed(b.knowledge, &get),
                t == 0,
                "{t}"
            );
            assert!(usize::try_from(b.broker).unwrap() <= crate::broker::MAX_CLIENTS);
        }
        assert_eq!(
            pharos_services::DEFAULT_RUNNING as usize,
            pharos_proto::agents::DEFAULT_RUNNING
        );
        assert_eq!(
            usize::from(pharos_services::MAX_RUNNING),
            pharos_proto::agents::SLOTS
        );
        for running in [0, 1, 4, 16, 17, 255] {
            let a = pharos_proto::agents::RuntimeArg::parse(runtime_arg(6, 3, running));
            assert_eq!((a.policy, a.tenant), (6, 3));
            assert_eq!(
                a.running,
                usize::from(arg_running(runtime_arg(6, 3, running)))
            );
        }
        // Each tenant's runtime is registered as its own (#379), so none
        // takes tenant 0's place.
        for t in 0..4 {
            assert_eq!(
                trust::parse(&registration(t)),
                Ok(trust::Request::Runtime { tenant: t }),
                "{t}"
            );
        }
        assert_eq!(pharos_services::MAX_TENANTS, trust::TENANTS);
    }

    const RUNTIME_NAME: [[u8; 8]; 4] = [*b"agents-0", *b"agents-1", *b"agents-2", *b"agents-3"];
    const FILES_NAME: [[u8; 7]; 4] = [*b"files-0", *b"files-1", *b"files-2", *b"files-3"];

    #[test]
    fn a_service_is_unresponsive_only_past_its_window() {
        let s = 1_000_000;
        assert!(!unresponsive("net", 0, 30 * s));
        assert!(unresponsive("net", 0, 30 * s + 1));
        assert!(!unresponsive("store", 0, 60 * s));
        assert!(!unresponsive("infer", 0, 599 * s));
        assert!(unresponsive("infer", 0, 601 * s));
        // An answer after `now` (a clock read before it) is not silence.
        assert!(!unresponsive("net", 50 * s, 10 * s));
        // At least two checks fit in every window.
        assert!(
            ["net", "store", "infer", "agents"]
                .iter()
                .all(|n| quiet_us(n) >= 2 * CHECK_US)
        );
    }

    #[test]
    fn the_runtime_outlasts_its_longest_inference_call() {
        use pharos_proto::infer::GENERATE_US;
        // A `GENERATE`, sent again once on `NO_BUFFER`, from just after a
        // check (M4.5 review F1).
        assert!(quiet_us("agents") > 2 * GENERATE_US + CHECK_US);
        assert!(!unresponsive("agents", 0, 2 * GENERATE_US + CHECK_US));
        // The broker forwards it the same way (#366).
        assert!(quiet_us("broker") > 2 * GENERATE_US + CHECK_US);
        assert!(quiet_us("broker") > quiet_us("tls"));
    }

    #[test]
    fn delays_grow_and_end() {
        let f = FIRST_DELAY_US;
        assert_eq!(delay(Restart::Never, f, 0), None);
        let up = Restart::Up(3);
        assert_eq!(
            [
                delay(up, f, 0),
                delay(up, f, 1),
                delay(up, f, 2),
                delay(up, f, 3)
            ],
            [Some(100_000), Some(400_000), Some(1_600_000), None]
        );
        assert_eq!(delay(Restart::Up(255), f, 254), Some(FIRST_DELAY_US << 40));
        // A configured first delay (M4.5), and the longest saturates.
        assert_eq!(delay(up, 500_000, 1), Some(2_000_000));
        assert_eq!(delay(Restart::Up(255), 60_000_000, 254), Some(u64::MAX));
        assert_eq!((Restart::Never.limit(), up.limit()), (0, 3));
    }

    #[test]
    fn dependents_directly_and_through_others() {
        // 0 store; 1 audit and 2 knowledge on it; 3 trust on 1 and 2; 4 on
        // nothing; 5 on 4.
        let after: [&[usize]; 6] = [&[], &[0], &[0], &[1, 2], &[], &[4]];
        assert_eq!(dependents(&after, 0), [1, 2, 3]);
        assert_eq!(dependents(&after, 2), [3]);
        assert_eq!(dependents(&after, 3), [] as [usize; 0]);
        assert_eq!(dependents(&after, 4), [5]);
    }

    #[test]
    fn lists_are_cut_after_a_whole_name() {
        let line = b"restarting 1 of 3 in 100 ms; used by audit, trust, infer, client, holder";
        let cut = cut_list(line, 64);
        assert_eq!(
            cut,
            b"restarting 1 of 3 in 100 ms; used by audit, trust, infer, ..."
        );
        assert!(cut.len() <= 64);
        assert_eq!(cut_list(b"killed 13", 64), b"killed 13");
        assert_eq!(cut_list(&line[..64], 64), &line[..64], "exactly the limit");
        // Only the dependents part is a list.
        assert_eq!(
            cut_list(b"used by audit-and-trust-infer", 12),
            b"used by audi"
        );
        assert_eq!(cut_list(b"ab; cdefgh", 8), b"ab; ...");
        for max in 0..line.len() + 2 {
            let c = cut_list(line, max);
            assert!(c.len() <= max.max(0), "{max}");
            assert!(c.ends_with(b" ...") || line.starts_with(&c) || c.is_empty());
        }
    }
}
