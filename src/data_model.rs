use anyhow::{Context, Result};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use ed25519_dalek::{Signer as _, SigningKey};
use jiff::Timestamp;
use serde::Serialize;
use serde_with::{base64::Base64, serde_as};
use sha2::{Digest, Sha256};

#[derive(Serialize)]
pub struct Transition {
    /// Unix epoch seconds
    #[serde(rename = "t")]
    pub timestamp: i64,
    /// Total UTC offset in seconds from this moment on
    #[serde(rename = "o")]
    pub offset: i32,
    /// Abbreviation, e.g. "BST"
    #[serde(rename = "a")]
    pub abbreviation: String,
}

#[derive(Serialize)]
pub struct ZoneHeader<'a> {
    /// tzdata release, e.g. "2026b"
    #[serde(rename = "v")]
    pub tz_version: &'a str,
    /// IANA name
    #[serde(rename = "n")]
    pub iana_name: &'a str,
    /// Abbreviation in effect at generation time
    #[serde(rename = "a")]
    pub abbreviation: String,
    /// Total UTC offset in effect at generation time
    #[serde(rename = "o")]
    pub offset: i32,
    /// Data is valid up to here; refetch after
    #[serde(rename = "u")]
    pub valid_until: i64,
    /// Number of transitions
    #[serde(rename = "tn")]
    pub transitions_n: u16,
}

pub struct ZoneDoc<'a> {
    pub header: ZoneHeader<'a>,
    pub transitions: Vec<Transition>,
}

impl ZoneDoc<'_> {
    pub fn body(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        push_line(&mut buf, &self.header)?;
        for t in &self.transitions {
            push_line(&mut buf, t)?;
        }
        Ok(buf)
    }
}

/// First line of index.tzsi.ndjson.
#[derive(Serialize)]
pub struct IndexHeader<'a> {
    /// tzdata release the whole site was generated from, e.g. "2026b"
    #[serde(rename = "v")]
    pub tz_version: &'a str,
    /// Unix epoch seconds when the site was generated (the same value as the
    /// timestamp in every signature of the run)
    #[serde(rename = "t")]
    pub generated_at: i64,
    /// Data is valid up to given timestamp
    #[serde(rename = "u")]
    pub valid_until: i64,
    /// Number of entries in index
    #[serde(rename = "en")]
    pub entry_n: u16,
}

#[serde_as]
#[derive(Serialize)]
pub struct IndexRow<'a> {
    /// Zone name
    #[serde(rename = "n")]
    pub zone_name: &'a str,
    #[serde_as(as = "Base64")]
    #[serde(rename = "h")]
    /// SHA-256 of the zone body
    pub hash: Box<[u8]>,
}

/// A hash of everything above it.
///
/// Goes after tz-data, but before signatures
#[serde_as]
#[derive(Serialize)]
pub struct IntegrityTrailer {
    /// SHA-256 of every byte above this line, including the
    /// newline ending the last data line. Always present
    #[serde_as(as = "Base64")]
    #[serde(rename = "h")]
    pub hash: Box<[u8]>,
}

impl IntegrityTrailer {
    pub fn sign(&self, signer: &Signer) -> Signature<'_> {
        let generated_at = Timestamp::now().as_second();
        // Signed message: raw digest bytes, then the timestamp little-endian.
        let mut msg = Vec::with_capacity(40);
        msg.extend_from_slice(&self.hash);
        msg.extend_from_slice(&generated_at.to_le_bytes());
        Signature {
            algorithm: "ed25519",
            value: Box::new(signer.key.sign(&msg).to_bytes()),
            key_id: signer.key_id.clone(),
            generated_at,
        }
    }
}

/// Signature over `raw SHA-256 digest (32 bytes) || timestamp (8 bytes, little-endian)`.
#[serde_as]
#[derive(Serialize)]
pub struct Signature<'a> {
    /// Algorithm, currently always "ed25519"
    #[serde(rename = "a")]
    pub algorithm: &'a str,
    /// raw signature
    #[serde_as(as = "Base64")]
    #[serde(rename = "v")]
    pub value: Box<[u8]>,
    /// SHA-256 of the raw public key. Lets a device
    /// pick the right key from the ones it trusts (e.g. during key rotation)
    #[serde_as(as = "Base64")]
    #[serde(rename = "k")]
    pub key_id: Box<[u8]>,
    /// Creation time in Unix epoch seconds, shared by every file in one run.
    /// It is part of the signed message, so it cannot be altered; devices can
    /// use it to reject data older than what they already hold
    #[serde(rename = "t")]
    pub generated_at: i64,
}

pub fn push_line<T: Serialize>(buf: &mut Vec<u8>, value: &T) -> Result<()> {
    serde_json::to_writer(&mut *buf, value)?;
    buf.push(b'\n');
    Ok(())
}

/// SHA-256 of a raw public key, used as the key id in signatures.
pub fn key_id(public_key: &[u8; 32]) -> Box<[u8]> {
    Sha256::digest(public_key).to_vec().into_boxed_slice()
}

/// An ed25519 signing key together with its id.
pub struct Signer {
    pub key: SigningKey,
    /// SHA-256 of the public key
    pub key_id: Box<[u8]>,
}

/// Produces the trailer line. It always hashes the body and signs it only
/// when a signing key was supplied.
pub struct Integrity {
    /// None means files are written with `"sig": null`
    pub signer: Option<Signer>,
}

impl Integrity {
    pub fn new(key_b64: Option<&str>) -> Result<Self> {
        let signer = key_b64
            .map(|raw| -> Result<Signer> {
                let bytes = B64
                    .decode(raw.trim())
                    .context("signing key is not valid base64")?;
                let seed: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("signing key must be exactly 32 bytes"))?;
                let key = SigningKey::from_bytes(&seed);
                let key_id = key_id(&key.verifying_key().to_bytes());
                Ok(Signer { key, key_id })
            })
            .transpose()?;
        Ok(Self { signer })
    }

    pub fn trailer(&self, body: &[u8]) -> IntegrityTrailer {
        let digest = Sha256::digest(body);
        IntegrityTrailer {
            hash: digest.to_vec().into_boxed_slice(),
        }
    }

    /// Append the trailer as the final NDJSON line (always present).
    /// Returns the finished file bytes and the trailer that was written.
    pub fn seal(&self, mut body: Vec<u8>) -> Result<(Vec<u8>, IntegrityTrailer)> {
        let trailer = self.trailer(&body);
        push_line(&mut body, &trailer)?;
        if let Some(signer) = &self.signer {
            let signature = trailer.sign(signer);
            push_line(&mut body, &signature)?;
        }
        Ok((body, trailer))
    }
}
