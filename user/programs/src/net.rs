//! Network constants, the client side of the network interface, and the
//! counters' indexes (networking.md). The stack itself is smoltcp in the
//! network service since #270 (D-034, tls.md); the own Ethernet, ARP, IPv4,
//! ICMP, and UDP parsers and builders it replaced are retired with their
//! tests.

/// Our IPv4 address on the slirp network.
pub const OUR_IP: [u8; 4] = [10, 0, 2, 15];
/// The slirp gateway (and host).
pub const GATEWAY: [u8; 4] = [10, 0, 2, 2];

pub mod client {
    use pharos_proto::net::{Request, encode, parse_datagram, parse_stats};
    use pharos_user::{Error, Handle, Received, call_reply};

    pub use pharos_proto::net::{BAD_REQUEST, BUSY, MAX_PAYLOAD, NO_PORT, NO_ROOM, OK};

    /// Sends `req` by `call`; returns the reply's length in `buf`.
    fn call(
        net: Handle,
        reply: Handle,
        req: &Request<'_>,
        buf: &mut [u8; 256],
    ) -> Result<usize, Error> {
        let mut msg = [0u8; 256];
        let n = encode(req, &mut msg).ok_or(Error::TooLarge)?;
        match call_reply(net, &msg[..n], reply, buf)? {
            Received::Message { len, .. } if len >= 1 => Ok(len.min(buf.len())),
            _ => Err(Error::Other(0)),
        }
    }

    /// Sends `payload` to `ip:port`; returns the service's status.
    pub fn send_to(
        net: Handle,
        reply_ep: Handle,
        ip: [u8; 4],
        port: u16,
        payload: &[u8],
    ) -> Result<u8, Error> {
        let mut buf = [0u8; 256];
        call(
            net,
            reply_ep,
            &Request::Send { ip, port, payload },
            &mut buf,
        )?;
        Ok(buf[0])
    }

    /// Waits for a datagram; returns `(status, source ip, source port,
    /// payload length)` with the payload in `out`.
    pub fn recv(
        net: Handle,
        reply_ep: Handle,
        out: &mut [u8],
    ) -> Result<(u8, [u8; 4], u16, usize), Error> {
        let mut buf = [0u8; 256];
        let n = call(net, reply_ep, &Request::Recv, &mut buf)?;
        match parse_datagram(&buf[..n]) {
            Some((ip, port, payload)) => {
                let len = payload.len().min(out.len());
                out[..len].copy_from_slice(&payload[..len]);
                Ok((OK, ip, port, len))
            }
            None => Ok((buf[0], [0; 4], 0, 0)),
        }
    }

    /// Pings `ip` and waits for the reply; returns the status.
    pub fn ping(net: Handle, reply_ep: Handle, ip: [u8; 4], seq: u16) -> Result<u8, Error> {
        let mut buf = [0u8; 256];
        call(net, reply_ep, &Request::Ping { ip, seq }, &mut buf)?;
        Ok(buf[0])
    }

    /// The service's counters, in [`super::stat`] order.
    pub fn stats(net: Handle, reply_ep: Handle) -> Result<(u8, [u32; super::STATS]), Error> {
        let mut buf = [0u8; 256];
        let n = call(net, reply_ep, &Request::Stats, &mut buf)?;
        Ok((buf[0], parse_stats(&buf[..n]).unwrap_or_default()))
    }

    /// Sends raw bytes by `call` (for tests of refusals); returns the reply
    /// and its length.
    pub fn raw(net: Handle, reply_ep: Handle, msg: &[u8]) -> Result<([u8; 256], usize), Error> {
        let mut buf = [0u8; 256];
        match call_reply(net, msg, reply_ep, &mut buf)? {
            Received::Message { len, .. } => Ok((buf, len.min(buf.len()))),
            _ => Err(Error::Other(0)),
        }
    }
}

/// Counters the service reports with `stats`.
pub use pharos_proto::net::STATS;

/// Indexes into the `stats` counters.
pub mod stat {
    pub const RECEIVED: usize = 0;
    pub const SENT: usize = 1;
    /// Frames dropped before smoltcp saw them (its queue was full), and
    /// datagrams over the interface's payload limit.
    pub const DROPPED: usize = 2;
    /// Datagrams for a port no client holds.
    pub const NO_PORT: usize = 3;
    /// Replies dropped because the client was not waiting.
    pub const REPLY_DROPPED: usize = 4;
    /// Datagrams dropped from a full client queue.
    pub const QUEUE_FULL: usize = 5;
}

/// `TCP_WAIT` (#389, tls.md, networking.md): how the network service tells
/// a client that one of its TCP connections has news, so the TLS service
/// waits for that instead of polling on a timer. Host-tested; the service
/// keeps one [`Waiter`] per client and one [`Seen`] per connection.
pub mod wait {
    /// What the service last saw of a connection: its TCP state (any
    /// comparable value), whether it was refused, the bytes waiting to be
    /// read, and whether its send buffer had room.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Seen<S> {
        pub state: S,
        pub refused: bool,
        pub queued: usize,
        pub writable: bool,
    }

    /// Whether `now` is news after `before`: a new state, a refusal, more
    /// bytes to read, or room to send after none. Fewer bytes to read (the
    /// client read them) and a send buffer filling up are not: they are
    /// the client's own doing.
    pub fn news<S: PartialEq>(before: &Seen<S>, now: &Seen<S>) -> bool {
        now.state != before.state
            || now.refused != before.refused
            || now.queued > before.queued
            || (now.writable && !before.writable)
    }

    /// What to do with a `TCP_WAIT`.
    #[derive(Debug, PartialEq, Eq)]
    pub enum Wait<H> {
        /// Answer it at once: there was news since the last answer.
        Now(H),
        /// Kept until news; a replaced older reply (its call has ended,
        /// since a client makes one call at a time) is to be let go.
        Kept(Option<H>),
    }

    /// One client's `TCP_WAIT`: the reply kept, or news not yet told.
    #[derive(Debug, Default)]
    pub struct Waiter<H> {
        reply: Option<H>,
        pending: bool,
    }

    impl<H> Waiter<H> {
        pub const fn new() -> Self {
            Self {
                reply: None,
                pending: false,
            }
        }

        /// A `TCP_WAIT` with reply capability `reply`.
        pub fn wait(&mut self, reply: H) -> Wait<H> {
            if core::mem::take(&mut self.pending) {
                return Wait::Now(reply);
            }
            Wait::Kept(self.reply.replace(reply))
        }

        /// News: the kept reply to answer, if any; else it is told at the
        /// next `TCP_WAIT`.
        pub fn news(&mut self) -> Option<H> {
            let reply = self.reply.take();
            self.pending |= reply.is_none();
            reply
        }

        /// The answer [`Self::news`] gave could not be delivered (the
        /// client's call had already ended): told at the next `TCP_WAIT`,
        /// so no news is lost between a poll and a wait.
        pub fn missed(&mut self) {
            self.pending = true;
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn seen(state: u8, refused: bool, queued: usize, writable: bool) -> Seen<u8> {
            Seen {
                state,
                refused,
                queued,
                writable,
            }
        }

        #[test]
        fn news_is_a_change_from_outside() {
            let before = seen(1, false, 10, true);
            assert!(!news(&before, &before), "nothing new");
            assert!(news(&before, &seen(2, false, 10, true)), "a new state");
            assert!(news(&before, &seen(1, true, 10, true)), "refused");
            assert!(news(&before, &seen(1, false, 11, true)), "more bytes");
            assert!(
                !news(&before, &seen(1, false, 0, true)),
                "read by the client"
            );
            assert!(
                !news(&before, &seen(1, false, 10, false)),
                "the client filled it"
            );
            let full = seen(1, false, 10, false);
            assert!(news(&full, &before), "room again");
        }

        #[test]
        fn a_wait_ends_at_news_and_none_is_lost() {
            let mut w = Waiter::new();
            assert_eq!(w.wait(1), Wait::Kept(None), "nothing yet: kept");
            assert_eq!(w.news(), Some(1), "news answers the kept reply");
            assert_eq!(w.news(), None, "news with no wait is kept");
            assert_eq!(w.wait(2), Wait::Now(2), "and told at the next wait");
            assert_eq!(w.wait(3), Wait::Kept(None), "told once");
            assert_eq!(w.wait(4), Wait::Kept(Some(3)), "a newer wait replaces it");
            assert_eq!(w.news(), Some(4));
            w.missed();
            assert_eq!(
                w.wait(5),
                Wait::Now(5),
                "an answer not delivered is not lost"
            );
        }
    }
}
