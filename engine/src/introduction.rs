//! Recipient-bound envelopes for first contact, before a group or owner exists.
use crate::{
    codec::args,
    crypto::{self, Secret},
    Error, Id, Result,
};
use zeroize::Zeroizing;

const PUBLIC: usize = 930;
const PRIVATE: usize = 1234;
const MAGIC: &[u8; 8] = b"CoppIn01";
const TAG: usize = 16;
/// Maximum plaintext carried by an initial private application invitation.
pub const MAX_INTRODUCTION_BYTES: usize = 64 * 1024;
/// Maximum wire size including the NTRU encapsulation and authentication tag.
pub const MAX_INTRODUCTION_WIRE: usize = MAGIC.len() + PUBLIC + MAX_INTRODUCTION_BYTES + TAG;

/// Validate the public framing before routing or opening an introduction.
pub fn validate_introduction_wire(wire: &[u8]) -> Result<()> {
    if !wire.starts_with(MAGIC)
        || !(MAGIC.len() + PUBLIC + TAG + 1..=MAX_INTRODUCTION_WIRE).contains(&wire.len())
    {
        return Err(Error::Malformed);
    }
    Ok(())
}

/// A fresh NTRU receiving key. The account SDK commits its erasure together
/// with an authenticated inbox receipt. Never synchronize or back it up.
pub struct IntroductionKey {
    public: Vec<u8>,
    private: Secret,
}

impl IntroductionKey {
    /// Generate an independent key for one receiving offer.
    pub fn generate() -> Result<Self> {
        crypto::initialize()?;
        let (public, private) = crypto::kem_keypair();
        Ok(Self { public, private })
    }

    /// Exact public NTRU key to bind to an authorized recipient device.
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }

    /// Device-local encoding for independently witnessed storage.
    pub fn to_protected_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(PUBLIC + PRIVATE));
        bytes.extend_from_slice(&self.public);
        bytes.extend_from_slice(&self.private.0);
        bytes
    }

    /// Reopen a device-local key, checking that its public and secret halves match.
    pub fn from_protected_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PUBLIC + PRIVATE {
            return Err(Error::Malformed);
        }
        crypto::initialize()?;
        let (public, private) = bytes.split_at(PUBLIC);
        let private = Secret(private.to_vec());
        let (probe, expected) = crypto::encapsulate(public)?;
        if crypto::decapsulate(&private, &probe)?.0 != expected.0 {
            return Err(Error::Crypto);
        }
        Ok(Self {
            public: public.to_vec(),
            private,
        })
    }

    /// Open under the verified account context. The caller authenticates the
    /// sender before consumption and commits the result before returning it.
    pub fn open(&self, context: &Id, wire: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        validate_introduction_wire(wire)?;
        if *context == [0; 32] {
            return Err(Error::Malformed);
        }
        let (kem, cipher) = wire[MAGIC.len()..].split_at(PUBLIC);
        let secret = crypto::decapsulate(&self.private, kem)?;
        let mut clear = crypto::open_derived(
            &secret,
            b"account introduction/1",
            &associated(context, &self.public, kem),
            cipher,
        )?;
        Ok(Zeroizing::new(std::mem::take(&mut clear.0)))
    }
}

fn associated(context: &Id, recipient: &[u8], kem: &[u8]) -> Vec<u8> {
    args(&[MAGIC, context, recipient, kem])
}

/// Encrypt one bounded application invitation to an independently authenticated
/// receiving key and context. Each call creates a fresh encapsulation. Persist
/// the first envelope before transport and retry its exact bytes.
pub fn seal_introduction(public: &[u8], context: &Id, body: &[u8]) -> Result<Vec<u8>> {
    if public.len() != PUBLIC || *context == [0; 32] || body.is_empty() {
        return Err(Error::Malformed);
    }
    if body.len() > MAX_INTRODUCTION_BYTES {
        return Err(Error::Limit);
    }
    let (kem, secret) = crypto::encapsulate(public)?;
    let cipher = crypto::seal_derived(
        &secret,
        b"account introduction/1",
        &associated(context, public, &kem),
        body,
    )?;
    let mut wire = Vec::with_capacity(MAGIC.len() + kem.len() + cipher.len());
    wire.extend_from_slice(MAGIC);
    wire.extend_from_slice(&kem);
    wire.extend_from_slice(&cipher);
    Ok(wire)
}
