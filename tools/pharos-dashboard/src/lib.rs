//! The read-only dashboard (dashboard.md, M6.8, D-040): one static HTML
//! page from the evidence collector's copy of the trail. It reads a
//! directory on the host and writes files beside its page; it opens no
//! socket, holds no capability or credential for Pharos, and approves
//! nothing.

pub mod drift;
pub mod page;
pub mod trail;
pub mod views;
