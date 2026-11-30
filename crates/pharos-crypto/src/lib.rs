//! Hashing and key derivation for Pharos OS (D-047,
//! [release-integrity.md](../../../docs/architecture/release-integrity.md)):
//! SHA-256 (FIPS 180-4), HMAC-SHA256 (RFC 2104), HKDF-SHA256 (RFC 5869)
//! for 32-byte keys, and PBKDF2-HMAC-SHA256 (RFC 8018) for passphrases. One crate for the kernel, the services, and the host
//! tools, so each derives the same keys.
//!
//! `no_std`, no dependencies, `unsafe` forbidden (workspace lint). Not
//! constant-time against a local timing attacker beyond what the code's
//! shape gives; comparisons of MACs use [`equal`].

#![no_std]

#[cfg(test)]
extern crate std;

mod sha256;

pub use sha256::{Sha256, sha256};

const BLOCK: usize = 64;

/// HMAC-SHA256 of `parts` concatenated, keyed with `key` (RFC 2104).
pub fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        k[..32].copy_from_slice(&sha256(&[key]));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = keyed(&k, 0x36);
    let mut outer = keyed(&k, 0x5c);
    wipe(&mut k);
    for p in parts {
        inner.update(p);
    }
    let inner_hash = inner.clone().finish();
    inner.wipe();
    let mut o = outer.clone();
    outer.wipe();
    o.update(&inner_hash);
    o.finish()
}

/// A hash started with `key` XOR `byte` (HMAC's ipad or opad), keeping no
/// other copy of that padded key (M6.5 review F9, #319).
fn keyed(key: &[u8; BLOCK], byte: u8) -> Sha256 {
    let mut pad = key.map(|b| b ^ byte);
    let mut h = Sha256::new();
    h.update(&pad);
    wipe(&mut pad);
    h
}

/// Zeroes `b`, kept by `black_box` from being optimised away.
fn wipe(b: &mut [u8]) {
    b.fill(0);
    core::hint::black_box(&*b);
}

/// The first 32-byte block of PBKDF2-HMAC-SHA256 (RFC 8018 section 5.2)
/// of `password` with `salt` and `iterations` (at least 1): the identity
/// records' passphrase hash (identity.md, #310). The key's padded states
/// are hashed once, so each iteration costs two compressions.
pub fn pbkdf2(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut p = Pbkdf2::new(password, salt, iterations);
    loop {
        if let Some(t) = p.run(u32::MAX) {
            return t;
        }
    }
}

/// [`pbkdf2`] a slice at a time (#315): a single-threaded service hashing
/// a passphrase can answer its callers between slices. Its state stands
/// for the passphrase and is wiped when dropped.
pub struct Pbkdf2 {
    inner: Sha256,
    outer: Sha256,
    u: [u8; 32],
    t: [u8; 32],
    left: u32,
}

impl Pbkdf2 {
    /// Starts the hash, with its first iteration done.
    pub fn new(password: &[u8], salt: &[u8], iterations: u32) -> Self {
        let mut k = [0u8; BLOCK];
        if password.len() > BLOCK {
            k[..32].copy_from_slice(&sha256(&[password]));
        } else {
            k[..password.len()].copy_from_slice(password);
        }
        let (inner, outer) = (keyed(&k, 0x36), keyed(&k, 0x5c));
        wipe(&mut k);
        let mut p = Self {
            inner,
            outer,
            u: [0; 32],
            t: [0; 32],
            left: iterations.saturating_sub(1),
        };
        p.u = p.mac(&[salt, &1u32.to_be_bytes()]);
        p.t = p.u;
        p
    }

    fn mac(&self, parts: &[&[u8]]) -> [u8; 32] {
        let mut i = self.inner.clone();
        for p in parts {
            i.update(p);
        }
        let mut o = self.outer.clone();
        o.update(&i.finish());
        o.finish()
    }

    /// Runs at most `iterations` more; the hash once none are left.
    pub fn run(&mut self, iterations: u32) -> Option<[u8; 32]> {
        let n = iterations.min(self.left);
        for _ in 0..n {
            self.u = self.mac(&[&self.u]);
            for (a, b) in self.t.iter_mut().zip(self.u) {
                *a ^= b;
            }
        }
        self.left -= n;
        (self.left == 0).then_some(self.t)
    }
}

impl Drop for Pbkdf2 {
    // The midstates stand for the passphrase: no copy is kept (#319).
    fn drop(&mut self) {
        self.inner.wipe();
        self.outer.wipe();
        wipe(&mut self.u);
        wipe(&mut self.t);
    }
}

/// A 32-byte key for purpose `info`, derived from the secret `ikm` with
/// HKDF-SHA256 and no salt (RFC 5869: extract, then the first block of
/// expand).
pub fn derive(ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let prk = hmac(&[0; 32], &[ikm]);
    hmac(&prk, &[info, &[1]])
}

/// The boot measurement (D-047, release-integrity.md section 3): SHA-256
/// over each measured file's name (its length as one byte, then the name)
/// and SHA-256, in boot order. The kernel computes it at boot; the release
/// publishes the one its files give.
pub fn measurement<'a>(files: impl IntoIterator<Item = (&'a [u8], [u8; 32])>) -> [u8; 32] {
    let mut h = Sha256::new();
    for (name, hash) in files {
        let name = &name[..name.len().min(255)];
        h.update(&[name.len() as u8]);
        h.update(name);
        h.update(&hash);
    }
    h.finish()
}

/// Whether `a` and `b` are equal, without stopping at the first difference.
pub fn equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests;
