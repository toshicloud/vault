//! The one sealed format: a version byte, a fresh random 24-byte nonce and the plaintext under XChaCha20-Poly1305.

use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use zeroize::Zeroizing;

use crate::node_key_file::NODE_KEY_SEED_LEN;

/// Why nothing was sealed.
pub(crate) enum Error {
    /// The operating system's random source failed.
    Random,
    /// The cipher refused the plaintext.
    Cipher,
}

/// The first byte of everything sealed: the format above.
const VERSION: u8 = 1;

/// A nonce's length.
pub(crate) const NONCE_LEN: usize = 24;

/// `plain` sealed under `secret`, bound to `aad`.
pub(crate) fn seal(
    secret: &[u8; NODE_KEY_SEED_LEN],
    aad: &[u8],
    plain: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| Error::Random)?;
    let body = XChaCha20Poly1305::new(secret.into())
        .encrypt((&nonce).into(), Payload { msg: plain, aad })
        .map_err(|_| Error::Cipher)?;
    let mut out = Vec::with_capacity(1 + NONCE_LEN + body.len());
    out.push(VERSION);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&body);
    Ok(out)
}

/// What `sealed` holds, or `None` when it was altered, cut, or sealed under another secret, for another `aad` or in
/// another format.
pub(crate) fn open(
    secret: &[u8; NODE_KEY_SEED_LEN],
    aad: &[u8],
    sealed: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    let (&version, rest) = sealed.split_first()?;
    if version != VERSION {
        return None;
    }
    let (nonce, body) = rest.split_first_chunk::<NONCE_LEN>()?;
    XChaCha20Poly1305::new(secret.into())
        .decrypt(nonce.into(), Payload { msg: body, aad })
        .ok()
        .map(Zeroizing::new)
}
