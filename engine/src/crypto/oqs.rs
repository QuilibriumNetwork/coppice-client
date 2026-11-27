//! Bounds-checked calls to the exact liboqs submission-format algorithms.
//! Secret outputs are written directly into zeroizing Rust-owned allocations.
use super::Secret;
use crate::{Error, Result};
use std::{ffi::c_int, sync::OnceLock};

unsafe extern "C" {
    fn coppice_crypto_init() -> c_int;
    fn coppice_ntru_keypair(pk: *mut u8, sk: *mut u8) -> c_int;
    fn coppice_ntru_encaps(ct: *mut u8, ss: *mut u8, pk: *const u8) -> c_int;
    fn coppice_ntru_decaps(ss: *mut u8, ct: *const u8, sk: *const u8) -> c_int;
    fn coppice_falcon_keypair(pk: *mut u8, sk: *mut u8) -> c_int;
    fn coppice_falcon_sign(
        sig: *mut u8,
        len: *mut usize,
        msg: *const u8,
        msg_len: usize,
        sk: *const u8,
    ) -> c_int;
    fn coppice_falcon_verify(
        msg: *const u8,
        msg_len: usize,
        sig: *const u8,
        sig_len: usize,
        pk: *const u8,
    ) -> c_int;
}
pub(super) fn init() -> Result<()> {
    static READY: OnceLock<bool> = OnceLock::new();
    // SAFETY: takes no pointers, and OnceLock serializes initialization of liboqs global state.
    if *READY.get_or_init(|| unsafe { coppice_crypto_init() == 0 }) {
        Ok(())
    } else {
        Err(Error::Crypto)
    }
}
fn status(code: c_int) -> Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(Error::Crypto)
    }
}

pub(super) fn signing_keypair() -> (Vec<u8>, Secret) {
    init().expect("exact Coppice crypto suite unavailable");
    let mut pk = vec![0; 897];
    let mut sk = Secret(vec![0; 1281]);
    // SAFETY: disjoint writable buffers match C's compile-time-asserted key sizes.
    let code = unsafe { coppice_falcon_keypair(pk.as_mut_ptr(), sk.0.as_mut_ptr()) };
    status(code).expect("Falcon key generation failed");
    (pk, sk)
}
pub(super) fn sign(sk: &Secret, message: &[u8]) -> Result<Vec<u8>> {
    init()?;
    if sk.0.len() != 1281 {
        return Err(Error::Crypto);
    }
    let mut signature = vec![0; 666];
    let mut len = signature.len();
    // SAFETY: key/signature lengths are exact; message is readable for message.len() bytes,
    // len points to a valid size_t, and the backend never retains these pointers.
    status(unsafe {
        coppice_falcon_sign(
            signature.as_mut_ptr(),
            &mut len,
            message.as_ptr(),
            message.len(),
            sk.0.as_ptr(),
        )
    })?;
    if len != 666 {
        return Err(Error::Crypto);
    }
    Ok(signature)
}
pub(super) fn verify(pk: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    init()?;
    if pk.len() != 897 || signature.len() != 666 {
        return Err(Error::Crypto);
    }
    // SAFETY: all input buffers are readable for the checked/supplied lengths.
    status(unsafe {
        coppice_falcon_verify(
            message.as_ptr(),
            message.len(),
            signature.as_ptr(),
            signature.len(),
            pk.as_ptr(),
        )
    })
}
pub(super) fn kem_keypair() -> (Vec<u8>, Secret) {
    init().expect("exact Coppice crypto suite unavailable");
    let mut pk = vec![0; 930];
    let mut sk = Secret(vec![0; 1234]);
    // SAFETY: disjoint writable buffers match C's compile-time-asserted key sizes.
    status(unsafe { coppice_ntru_keypair(pk.as_mut_ptr(), sk.0.as_mut_ptr()) })
        .expect("NTRU key generation failed");
    (pk, sk)
}
pub(super) fn encapsulate(pk: &[u8]) -> Result<(Vec<u8>, Secret)> {
    init()?;
    if pk.len() != 930 {
        return Err(Error::Crypto);
    }
    let mut cipher = vec![0; 930];
    let mut shared = Secret(vec![0; 32]);
    // SAFETY: checked public-key size; disjoint writable outputs have exactly the C ABI sizes.
    status(unsafe {
        coppice_ntru_encaps(cipher.as_mut_ptr(), shared.0.as_mut_ptr(), pk.as_ptr())
    })?;
    Ok((cipher, shared))
}
pub(super) fn decapsulate(sk: &Secret, cipher: &[u8]) -> Result<Secret> {
    init()?;
    if sk.0.len() != 1234 || cipher.len() != 930 {
        return Err(Error::Crypto);
    }
    let mut shared = Secret(vec![0; 32]);
    // SAFETY: checked key/ciphertext sizes; writable output is exactly 32 bytes.
    status(unsafe { coppice_ntru_decaps(shared.0.as_mut_ptr(), cipher.as_ptr(), sk.0.as_ptr()) })?;
    Ok(shared)
}
