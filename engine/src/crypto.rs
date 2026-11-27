//! Exact submission-format suite backed by pinned, maintained liboqs.
use crate::{
    codec::{args, Reader, Wire},
    Error, Id, Result,
};
use chacha20poly1305::{
    aead::{Aead, Payload},
    ChaCha20Poly1305, KeyInit,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
pub const SUITE: &[u8] = b"COPPICE4_NTRUHPS2048677_FALCON512_PADDED_SHAKE256_CHACHA20POLY1305";
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct Secret(pub Vec<u8>);
impl Secret {
    pub fn random() -> Self {
        Self(random::<32>().to_vec())
    }
}
impl Wire for Secret {
    fn put(&self, w: &mut Vec<u8>) {
        self.0.put(w)
    }
    fn get(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self(Vec::get(r)?))
    }
}
pub(crate) fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    OsRng.fill_bytes(&mut b);
    b
}
pub(crate) fn hash(label: &[u8], values: &[&[u8]]) -> Id {
    let _metric = crate::metrics::Span::new("crypto.hash");
    let mut h = Shake256::default();
    // Stream the same length-delimited transcript, avoiding a full extra copy of
    // large public catalogs, ciphertext chunks or secret-derived inputs.
    h.update(&((values.len() + 2) as u32).to_be_bytes());
    for value in [b"Coppice/4 hash".as_slice(), label]
        .into_iter()
        .chain(values.iter().copied())
    {
        h.update(&(value.len() as u32).to_be_bytes());
        h.update(value);
    }
    let mut out = [0; 32];
    h.finalize_xof().read(&mut out);
    out
}
pub(crate) fn kdf(secret: &[u8], label: &[u8], context: &[u8], n: usize) -> Secret {
    let transcript = Zeroizing::new(args(&[
        b"Coppice/4 derive",
        SUITE,
        secret,
        label,
        context,
        &(n as u32).to_be_bytes(),
    ]));
    let mut h = Shake256::default();
    h.update(&transcript);
    let mut out = vec![0; n];
    h.finalize_xof().read(&mut out);
    Secret(out)
}
mod oqs;
pub(crate) fn initialize() -> Result<()> {
    oqs::init()
}
pub(crate) fn signing_keypair() -> (Vec<u8>, Secret) {
    oqs::signing_keypair()
}
pub(crate) fn sign(sk: &Secret, group: &Id, kind: &[u8], body: &[u8]) -> Result<Vec<u8>> {
    let _metric = crate::metrics::Span::new("crypto.sign");
    oqs::sign(
        sk,
        &Zeroizing::new(args(&[b"Coppice/4 sign", SUITE, group, kind, body])),
    )
}
pub(crate) fn verify(pk: &[u8], group: &Id, kind: &[u8], body: &[u8], sig: &[u8]) -> Result<()> {
    let _metric = crate::metrics::Span::new("crypto.verify");
    if pk.len() != 897 {
        return crate::authority::rotation::verify(pk, group, kind, body, sig);
    }
    oqs::verify(
        pk,
        &Zeroizing::new(args(&[b"Coppice/4 sign", SUITE, group, kind, body])),
        sig,
    )
}
pub(crate) fn kem_keypair() -> (Vec<u8>, Secret) {
    let _metric = crate::metrics::Span::new("crypto.kem_keypair");
    oqs::kem_keypair()
}
pub(crate) fn encapsulate(pk: &[u8]) -> Result<(Vec<u8>, Secret)> {
    let _metric = crate::metrics::Span::new("crypto.encapsulate");
    oqs::encapsulate(pk)
}
pub(crate) fn decapsulate(sk: &Secret, cipher: &[u8]) -> Result<Secret> {
    let _metric = crate::metrics::Span::new("crypto.decapsulate");
    oqs::decapsulate(sk, cipher)
}
pub(crate) fn seal(key: &[u8], nonce: &[u8], plain: &[u8], ad: &[u8]) -> Result<Vec<u8>> {
    let _metric = crate::metrics::Span::new("crypto.seal");
    if key.len() != 32 || nonce.len() != 12 {
        return Err(Error::Crypto);
    }
    ChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| Error::Crypto)?
        .encrypt(
            nonce.into(),
            Payload {
                msg: plain,
                aad: ad,
            },
        )
        .map_err(|_| Error::Crypto)
}
pub(crate) fn open(key: &[u8], nonce: &[u8], cipher: &[u8], ad: &[u8]) -> Result<Secret> {
    let _metric = crate::metrics::Span::new("crypto.open");
    if key.len() != 32 || nonce.len() != 12 {
        return Err(Error::Crypto);
    }
    ChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| Error::Crypto)?
        .decrypt(
            nonce.into(),
            Payload {
                msg: cipher,
                aad: ad,
            },
        )
        .map(Secret)
        .map_err(|_| Error::Crypto)
}
pub(crate) fn seal_derived(
    base: &Secret,
    label: &[u8],
    ctx: &[u8],
    plain: &[u8],
) -> Result<Vec<u8>> {
    let material = kdf(&base.0, label, ctx, 44);
    seal(&material.0[..32], &material.0[32..], plain, ctx)
}
pub(crate) fn open_derived(
    base: &Secret,
    label: &[u8],
    ctx: &[u8],
    cipher: &[u8],
) -> Result<Secret> {
    let material = kdf(&base.0, label, ctx, 44);
    open(&material.0[..32], &material.0[32..], cipher, ctx)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
    #[test]
    fn shake_transcripts_match_independent_python_hashlib_vectors() {
        let secret: Vec<_> = (0..32u8).collect();
        assert_eq!(
            hex(&hash(b"vector", &[b"abc", &secret])),
            "acff6a174a26ca00f1151ea7a28386ed64e8bc926bb11f1c65b19a23b846f856"
        );
        assert_eq!(hex(&kdf(&secret,b"vector",b"context",44).0),"2cd7ce310fa433427c0e2a82a1580b76a44ca1a852895d572b4ddf916aa5ae277e9074290764a726b7c0fd07");
    }
    #[test]
    fn exact_submission_formats_and_real_post_quantum_roundtrips() {
        let (pk, sk) = kem_keypair();
        assert_eq!(pk.len(), 930);
        assert_eq!(sk.0.len(), 1234);
        let (cipher, key) = encapsulate(&pk).unwrap();
        assert_eq!(cipher.len(), 930);
        assert_eq!(key.0.len(), 32);
        assert_eq!(decapsulate(&sk, &cipher).unwrap().0, key.0);
        let (pk, sk) = signing_keypair();
        assert_eq!(pk.len(), 897);
        assert_eq!(sk.0.len(), 1281);
        let sig = sign(&sk, &[3; 32], b"test", b"message").unwrap();
        assert_eq!(sig.len(), 666);
        verify(&pk, &[3; 32], b"test", b"message", &sig).unwrap();
        assert!(verify(&pk, &[3; 32], b"other domain", b"message", &sig).is_err());
    }
    fn fixture_parts(mut bytes: &[u8]) -> Vec<&[u8]> {
        let mut parts = Vec::new();
        while !bytes.is_empty() {
            let length = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
            bytes = &bytes[4..];
            parts.push(&bytes[..length]);
            bytes = &bytes[length..];
        }
        assert_eq!(parts.len(), 8);
        parts
    }
    #[test]
    fn submission_formats_are_compatible_with_both_backend_fixtures() {
        for fixture in [
            include_bytes!("../tests/fixtures/legacy-suite.bin").as_slice(),
            include_bytes!("../tests/fixtures/liboqs-suite.bin").as_slice(),
        ] {
            let p = fixture_parts(fixture);
            let signing = Secret(p[2].to_vec());
            let receiving = Secret(p[5].to_vec());
            // Frozen legacy signatures and ciphertexts must remain accepted by this backend.
            oqs::verify(p[1], p[0], p[3]).unwrap();
            assert_eq!(decapsulate(&receiving, p[6]).unwrap().0, p[7]);
            // Import each generation's private encodings and generate fresh compatible objects.
            let signature = oqs::sign(&signing, p[0]).unwrap();
            assert_eq!(signature.len(), 666);
            oqs::verify(p[1], p[0], &signature).unwrap();
            let (cipher, secret) = encapsulate(p[4]).unwrap();
            assert_eq!(decapsulate(&receiving, &cipher).unwrap().0, secret.0);
        }
    }
    #[test]
    fn native_boundary_rejects_bad_lengths_and_invalid_signatures() {
        let p = fixture_parts(include_bytes!("../tests/fixtures/legacy-suite.bin"));
        assert!(oqs::sign(&Secret(vec![0; 1280]), p[0]).is_err());
        assert!(oqs::sign(&Secret(vec![0; 1281]), p[0]).is_err());
        assert!(oqs::verify(&p[1][..896], p[0], p[3]).is_err());
        assert!(oqs::verify(p[1], p[0], &p[3][..665]).is_err());
        let mut signature = p[3].to_vec();
        signature[0] ^= 1;
        assert!(oqs::verify(p[1], p[0], &signature).is_err());
        assert!(encapsulate(&p[4][..929]).is_err());
        assert!(decapsulate(&Secret(p[5][..1233].to_vec()), p[6]).is_err());
        assert!(decapsulate(&Secret(p[5].to_vec()), &p[6][..929]).is_err());
        let mut cipher = p[6].to_vec();
        cipher[0] ^= 1;
        assert_ne!(
            decapsulate(&Secret(p[5].to_vec()), &cipher).unwrap().0,
            p[7]
        );
    }
    #[test]
    fn ciphertext_dependent_header_material_and_domains_are_distinct() {
        let key = Secret(vec![1; 32]);
        let first = kdf(&key.0, b"sender envelope", b"body 1", 44);
        let second = kdf(&key.0, b"sender envelope", b"body 2", 44);
        assert_ne!(first.0, second.0);
        assert_ne!(first.0, kdf(&key.0, b"control envelope", b"body 1", 44).0);
        let sealed = seal_derived(&key, b"test", b"context", b"payload").unwrap();
        assert!(open_derived(&key, b"test", b"different", &sealed).is_err());
    }
}
