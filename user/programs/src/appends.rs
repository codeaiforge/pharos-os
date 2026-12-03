//! The audit service's per-client rate of appends (#354, M6.7 review F4):
//! a compromised service holding an audit client (the TLS service, the
//! vault, the gateway, `evidence`) cannot fill the trail at once. `init`,
//! `trust`, and tenant 0's runtime are not limited: they are the trusted
//! base, and a refused append refuses the person's or agent's action.
//! Tenants 1 to 3's runtimes (#378) are limited, each at its own rate, so
//! one tenant cannot fill the trail every tenant shares (M6.10 review R2);
//! a refused append fails that tenant's action closed. An append
//! over the rate answers `OVER_LIMIT` (the caller fails closed, as on
//! `UNWRITABLE`), and the count refused is recorded before the client's
//! next append taken.

use alloc::vec::Vec;

use pharos_proto::audit::client;

use crate::output::Limit;

/// Appends a limited client may make at once, then one per [`EVERY_US`]
/// (20 a second): a gateway request writes two records, a TLS
/// connection three.
pub const BURST: u64 = 128;
pub const EVERY_US: u64 = 50_000;

/// Whether appends from `client` are limited: all but the trusted base's,
/// tenant 0's runtime among them (M6.10 review R2).
pub fn limited(c: u8) -> bool {
    !matches!(
        c,
        client::AUDIT | client::INIT | client::TRUST | client::RUNTIME
    )
}

/// Whether an append may be taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit {
    /// Taken; `dropped` were refused since the last one taken, to record
    /// first.
    Yes {
        dropped: u64,
    },
    No,
}

/// One rate per limited client: 4 to 7 and tenants 1 to 3's runtimes (8
/// to 10) each, any other badge shared.
pub struct Appends {
    limits: [Limit; 8],
}

impl Default for Appends {
    fn default() -> Self {
        Self::new()
    }
}

impl Appends {
    pub const fn new() -> Self {
        Self {
            limits: [const { Limit::rate(BURST, EVERY_US) }; 8],
        }
    }

    /// Whether an append from client `c` at `now` (microseconds since
    /// boot) is taken.
    pub fn admit(&mut self, c: u8, now: u64) -> Admit {
        if !limited(c) {
            return Admit::Yes { dropped: 0 };
        }
        let slot = match c {
            4..=10 => usize::from(c - 4),
            _ => 7,
        };
        let limit = &mut self.limits[slot];
        if limit.admit(now) {
            Admit::Yes {
                dropped: limit.take_dropped(),
            }
        } else {
            Admit::No
        }
    }
}

/// The detail of the record of appends refused: `client <c>: <n> over
/// the rate, refused`.
pub fn dropped_detail(c: u8, n: u64) -> Vec<u8> {
    let mut d = Vec::with_capacity(48);
    d.extend_from_slice(b"client ");
    decimal(&mut d, c.into());
    d.extend_from_slice(b": ");
    decimal(&mut d, n);
    d.extend_from_slice(b" over the rate, refused");
    d
}

fn decimal(out: &mut Vec<u8>, mut n: u64) {
    let mut digits = [0u8; 20];
    let mut i = digits.len();
    loop {
        i -= 1;
        digits[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(&digits[i..]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_limited_client_is_held_to_its_rate_and_the_refused_counted() {
        let mut a = Appends::new();
        let gw = client::GATEWAY;
        for _ in 0..BURST {
            assert_eq!(a.admit(gw, 0), Admit::Yes { dropped: 0 });
        }
        assert_eq!(a.admit(gw, 0), Admit::No);
        assert_eq!(a.admit(gw, EVERY_US - 1), Admit::No);
        // Another client has its own rate.
        assert_eq!(a.admit(client::TLS, 0), Admit::Yes { dropped: 0 });
        // One more after each period, with the count refused.
        assert_eq!(a.admit(gw, EVERY_US), Admit::Yes { dropped: 2 });
        assert_eq!(a.admit(gw, EVERY_US), Admit::No);
        assert_eq!(a.admit(gw, 3 * EVERY_US), Admit::Yes { dropped: 1 });
        // Unknown badges share one rate.
        for _ in 0..BURST {
            assert_eq!(a.admit(11, 0), Admit::Yes { dropped: 0 });
        }
        assert_eq!(a.admit(200, 0), Admit::No);
        assert_eq!(a.admit(client::EVIDENCE, 0), Admit::Yes { dropped: 0 });
    }

    #[test]
    fn the_trusted_base_is_not_limited() {
        let mut a = Appends::new();
        for c in [client::INIT, client::TRUST, client::RUNTIME] {
            for _ in 0..10 * BURST {
                assert_eq!(a.admit(c, 0), Admit::Yes { dropped: 0 });
            }
        }
        // Tenants 1 to 3's runtimes are not the trusted base: each is
        // held to its own rate (M6.10 review R2).
        assert_eq!(client::RUNTIMES, [client::RUNTIME, 8, 9, 10]);
        for c in &client::RUNTIMES[1..] {
            for _ in 0..BURST {
                assert_eq!(a.admit(*c, 0), Admit::Yes { dropped: 0 });
            }
            assert_eq!(a.admit(*c, 0), Admit::No, "client {c}");
        }
        // None takes another's, nor the badges shared by unknown ones.
        assert_eq!(a.admit(11, 0), Admit::Yes { dropped: 0 });
        assert_eq!(a.admit(client::GATEWAY, 0), Admit::Yes { dropped: 0 });
        assert_eq!(
            dropped_detail(6, 12),
            b"client 6: 12 over the rate, refused"
        );
    }
}
