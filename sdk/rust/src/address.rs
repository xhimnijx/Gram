//! Local verification of Gram payment addresses.
//!
//! The SDK does not derive addresses -- that needs the wallet seed and lattice
//! key generation, i.e. the node's wallet. It *verifies* them before they are used:
//! a mistyped character must be a fast local error, not a failed send after the
//! node has spent a minute signing.
//!
//! Two formats, not interchangeable:
//!
//! * `gramm1...` **meta-address**, 5011 characters: the published receive address.
//!   The 3744-byte payload is the spend public key (2048 bytes) + the tag image
//!   (512 bytes) + an ML-KEM-768 viewing public key (1184 bytes). A payer derives
//!   a fresh one-time key, so payments are not linkable on-chain.
//! * `gram1...` **payment address**, 2749 characters: the pre-C-8 form, linkable by
//!   design. The payload is 2048 bytes (4 x 128 ring coefficients x 4 bytes).
//!
//! The checksum is 9 bytes (72 bits) of SHA-256 over a domain-separated frame.
//! This is a corruption check, not authentication: anyone can mint a valid address
//! for any key. Verification here does **not** decode the lattice keys; the node
//! does that before it spends anything. "Verified locally" means "not a typo or a
//! truncated paste", not "the key is well formed".

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use sha2::{Digest, Sha256};

use crate::error::{ErrorKind, RadixError};

/// The address format version this crate reads.
pub const ADDRESS_VERSION: u8 = 1;
/// 9 bytes of checksum, rendered as 12 unpadded base64url characters.
pub const CHECKSUM_BYTES: usize = 9;
/// 12 characters of checksum text.
pub const CHECKSUM_CHARS: usize = 12;
/// Bytes of key material in a plain payment address.
pub const PAYLOAD_BYTES: usize = 2048;
/// Bytes of key material in a meta-address: spend key + tag image + ML-KEM-768 view key.
pub const META_PAYLOAD_BYTES: usize = 2048 + 512 + 1184;

const SEPARATOR: &str = "1";
const PLAIN_DOMAIN: &[u8] = b"radix/address/checksum/v1";
const META_DOMAIN: &[u8] = b"radix/meta-address/checksum/v1";

/// The network name -> plain payment-address prefix.
pub const NETWORK_PREFIXES: &[(&str, &str)] = &[
    ("testnet", "gram"),
    ("devnet", "grmd"),
    ("stagenet", "grms"),
    ("mainnet", "grmn"),
];

/// The network name -> meta-address prefix.
pub const META_PREFIXES: &[(&str, &str)] = &[
    ("testnet", "gramm"),
    ("devnet", "grmdm"),
    ("stagenet", "grmsm"),
    ("mainnet", "grmnm"),
];

/// Which address format a string claims to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressKind {
    /// `gram1...`, the pre-C-8 payment address (linkable by design).
    Payment,
    /// `gramm1...`, the one-time-addressing meta-address (the one to publish).
    Meta,
}

impl AddressKind {
    fn as_str(self) -> &'static str {
        match self {
            AddressKind::Payment => "payment",
            AddressKind::Meta => "meta",
        }
    }
}

/// A locally verified address. It is valid *text*, not proof of a well-formed key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedAddress {
    /// The address as supplied (unchanged; no normalisation is accepted).
    pub text: String,
    /// Payment or meta.
    pub kind: AddressKind,
    /// The network name this address belongs to.
    pub network: String,
    /// The format version digit.
    pub version: u8,
    /// Bytes the payload decoded to.
    pub payload_bytes: usize,
}

/// `payment`, `meta`, or `None` -- by prefix only; validates nothing.
pub fn address_kind(text: &str) -> Option<AddressKind> {
    for (_, prefix) in META_PREFIXES {
        if text.starts_with(&format!("{prefix}{SEPARATOR}")) {
            return Some(AddressKind::Meta);
        }
    }
    for (_, prefix) in NETWORK_PREFIXES {
        if text.starts_with(&format!("{prefix}{SEPARATOR}")) {
            return Some(AddressKind::Payment);
        }
    }
    None
}

/// Whether `text` claims to be a meta-address (prefix test only).
pub fn is_meta_address(text: &str) -> bool {
    address_kind(text) == Some(AddressKind::Meta)
}

/// Characters in the unpadded base64url encoding of `byte_length` bytes.
pub const fn canonical_chars(byte_length: usize) -> usize {
    (byte_length * 4).div_ceil(3)
}

/// The exact length an address of `kind` on `network` must have.
pub fn expected_length(kind: AddressKind, network: &str) -> Result<usize, RadixError> {
    let prefixes = match kind {
        AddressKind::Payment => NETWORK_PREFIXES,
        AddressKind::Meta => META_PREFIXES,
    };
    let (_, prefix) = prefixes
        .iter()
        .find(|(name, _)| *name == network)
        .ok_or_else(|| unknown_network(network, kind))?;
    let payload = match kind {
        AddressKind::Payment => PAYLOAD_BYTES,
        AddressKind::Meta => META_PAYLOAD_BYTES,
    };
    Ok(prefix.chars().count() + 1 + 1 + canonical_chars(payload) + CHECKSUM_CHARS)
}

fn unknown_network(network: &str, kind: AddressKind) -> RadixError {
    let prefixes = match kind {
        AddressKind::Payment => NETWORK_PREFIXES,
        AddressKind::Meta => META_PREFIXES,
    };
    let known = prefixes
        .iter()
        .map(|(name, prefix)| format!("{name} ({prefix})"))
        .collect::<Vec<_>>()
        .join(", ");
    RadixError::local(
        ErrorKind::Address,
        format!("unknown network {network:?}; known networks are {known}"),
    )
}

fn checksum_text(domain: &[u8], token: &str, version: u8, payload_text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update([0u8]);
    hasher.update(token.as_bytes());
    hasher.update([0u8]);
    hasher.update([version]);
    hasher.update(payload_text.as_bytes());
    let digest = hasher.finalize();
    URL_SAFE_NO_PAD.encode(&digest[..CHECKSUM_BYTES])
}

fn address_error(message: impl Into<String>) -> RadixError {
    RadixError::local(ErrorKind::Address, message)
}

/// Verify `text` as a payment address or meta-address of `network`.
///
/// Checks the closed network set, exact length, version digit, 72-bit checksum,
/// and canonical unpadded base64url payload. It does not decode the lattice keys
/// (the crate does not depend on the proof implementation); the node does that.
pub fn verify_address_on(text: &str, network: &str) -> Result<ValidatedAddress, RadixError> {
    if !text.is_ascii() {
        return Err(address_error("an address must be ASCII"));
    }
    if text.is_empty() {
        return Err(address_error("an address must not be empty"));
    }
    let kind = address_kind(text).ok_or_else(|| {
        address_error(
            "not a wallet address: it has no '<network>1' prefix; expected one of \
             \"grmd1\", \"grmdm1\", \"grmn1\", \"grmnm1\", \"grms1\", \"grmsm1\", \"gram1\", \"gramm1\"",
        )
    })?;
    let partitions = match kind {
        AddressKind::Payment => NETWORK_PREFIXES,
        AddressKind::Meta => META_PREFIXES,
    };
    let domain = match kind {
        AddressKind::Payment => PLAIN_DOMAIN,
        AddressKind::Meta => META_DOMAIN,
    };
    let payload_bytes = match kind {
        AddressKind::Payment => PAYLOAD_BYTES,
        AddressKind::Meta => META_PAYLOAD_BYTES,
    };

    let separator_at = text.find(SEPARATOR).unwrap_or(0);
    let token = &text[..separator_at];
    let address_network = partitions
        .iter()
        .find(|(_, prefix)| *prefix == token)
        .map(|(name, _)| *name)
        .ok_or_else(|| {
            address_error(format!(
                "unknown network prefix {:?}",
                format!("{token}{SEPARATOR}")
            ))
        })?;
    if address_network != network {
        return Err(address_error(format!(
            "this is a {address_network} address; this node is on {network}. An address from \
             another network cannot receive funds here"
        )));
    }

    let expected = expected_length(kind, network)?;
    if text.len() != expected {
        return Err(address_error(format!(
            "a {} address of {network} is exactly {expected} characters, but this one is {}. \
             It is not truncated, padded or upgraded silently; a longer or shorter address is a \
             different format or a copy error.",
            kind.as_str(),
            text.len()
        )));
    }

    let rest = &text[separator_at + 1..];
    let version_text = &rest[..1];
    let version: u8 = version_text
        .parse()
        .map_err(|_| address_error("an address's version must be one decimal digit"))?;
    if version != ADDRESS_VERSION {
        return Err(address_error(format!(
            "unsupported address version {version}; this SDK reads version {ADDRESS_VERSION}"
        )));
    }

    let payload_chars = canonical_chars(payload_bytes);
    let payload_text = &rest[1..1 + payload_chars];
    let supplied_checksum = &rest[1 + payload_chars..];
    let expected_checksum = checksum_text(domain, token, version, payload_text);
    if supplied_checksum != expected_checksum {
        return Err(address_error(
            "address checksum mismatch: a character was mistyped or the address is corrupted, \
             so it cannot be used. Ask the recipient to send it again",
        ));
    }

    let blob = URL_SAFE_NO_PAD.decode(payload_text).map_err(|_| {
        address_error("an address payload is not valid canonical unpadded base64url")
    })?;
    if URL_SAFE_NO_PAD.encode(&blob) != payload_text {
        return Err(address_error(
            "an address payload is not canonical base64url",
        ));
    }
    if blob.len() != payload_bytes {
        return Err(address_error(format!(
            "an address payload must be {payload_bytes} bytes, not {}",
            blob.len()
        )));
    }
    Ok(ValidatedAddress {
        text: text.to_string(),
        kind,
        network: network.to_string(),
        version,
        payload_bytes: blob.len(),
    })
}

/// Verify `text` as an address of the testnet (the network this node serves).
pub fn verify_address(text: &str) -> Result<ValidatedAddress, RadixError> {
    verify_address_on(text, "testnet")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_classes_are_distinct() {
        assert_eq!(address_kind("gramm1abc"), Some(AddressKind::Meta));
        assert_eq!(address_kind("gram1abc"), Some(AddressKind::Payment));
        assert_eq!(address_kind("gram1"), Some(AddressKind::Payment));
        assert_eq!(address_kind("nope"), None);
        assert_eq!(address_kind(""), None);
        assert!(is_meta_address("gramm1abc"));
        assert!(!is_meta_address("gram1abc"));
    }

    #[test]
    fn lengths_are_the_documented_ones() {
        assert_eq!(
            expected_length(AddressKind::Payment, "testnet").unwrap(),
            2749
        );
        assert_eq!(expected_length(AddressKind::Meta, "testnet").unwrap(), 5011);
        assert_eq!(canonical_chars(PAYLOAD_BYTES), 2731);
        assert_eq!(canonical_chars(META_PAYLOAD_BYTES), 4992);
    }

    #[test]
    fn a_short_id_is_refused_with_the_length_reason() {
        let error = verify_address("gram18e69fc339405fbe3").unwrap_err();
        assert_eq!(error.kind, ErrorKind::Address);
        assert!(error.message.contains("2749"), "{}", error.message);
    }

    #[test]
    fn another_network_is_named_by_the_error() {
        let error = verify_address("grmd1AAAA").unwrap_err();
        assert_eq!(error.kind, ErrorKind::Address);
        assert!(error.message.contains("devnet"), "{}", error.message);
    }
}
