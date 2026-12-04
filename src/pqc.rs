//! Post-quantum ML-DSA (NIST FIPS 204) transaction (`0x70`) and precompile (`0x...0300`) helpers.
//!
//! Matches the canonical protocol definitions in `diesis-core`, `diesis-js`, `diesis-py`, and `diesis-go`.

use alloy::primitives::{Address, B256, Bytes, U256, address, keccak256};

/// Optional local NIST FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) signers
/// (enabled via the `pqc-signer` Cargo feature).
#[cfg(feature = "pqc-signer")]
#[path = "pqc_signer.rs"]
pub mod signer;

/// Canonical address of the stateless SLH-DSA (NIST FIPS 205) verification precompile (`0x...0301`).
pub const SLH_DSA_PRECOMPILE_ADDRESS: Address =
    address!("0000000000000000000000000000000000000301");

/// Supported NIST FIPS 205 SLH-DSA parameter sets exposed by precompile `0x...0301`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SlhDsaParamSet {
    /// `SLH-DSA-SHA2-128s` (selector `0x01`, 32 B pubkey, 7,856 B signature).
    Sha2_128s,
    /// `SLH-DSA-SHA2-128f` (selector `0x02`, 32 B pubkey, 17,088 B signature).
    Sha2_128f,
    /// `SLH-DSA-SHAKE-128s` (selector `0x03`, 32 B pubkey, 7,856 B signature).
    Shake128s,
    /// `SLH-DSA-SHAKE-128f` (selector `0x04`, 32 B pubkey, 17,088 B signature).
    Shake128f,
    /// `SLH-DSA-SHA2-192s` (selector `0x05`, 48 B pubkey, 16,224 B signature).
    Sha2_192s,
    /// `SLH-DSA-SHAKE-192s` (selector `0x06`, 48 B pubkey, 16,224 B signature).
    Shake192s,
    /// `SLH-DSA-SHA2-256s` (selector `0x07`, 64 B pubkey, 29,792 B signature).
    Sha2_256s,
    /// `SLH-DSA-SHAKE-256s` (selector `0x08`, 64 B pubkey, 29,792 B signature).
    Shake256s,
}

impl SlhDsaParamSet {
    /// 1-byte selector prefix for precompile `0x...0301`.
    pub const fn verify_selector(self) -> u8 {
        match self {
            Self::Sha2_128s => 0x01,
            Self::Sha2_128f => 0x02,
            Self::Shake128s => 0x03,
            Self::Shake128f => 0x04,
            Self::Sha2_192s => 0x05,
            Self::Shake192s => 0x06,
            Self::Sha2_256s => 0x07,
            Self::Shake256s => 0x08,
        }
    }

    /// Expected raw FIPS 205 public key length in bytes.
    pub const fn pubkey_len(self) -> usize {
        match self {
            Self::Sha2_128s | Self::Sha2_128f | Self::Shake128s | Self::Shake128f => 32,
            Self::Sha2_192s | Self::Shake192s => 48,
            Self::Sha2_256s | Self::Shake256s => 64,
        }
    }

    /// Expected raw FIPS 205 signature length in bytes.
    pub const fn signature_len(self) -> usize {
        match self {
            Self::Sha2_128s | Self::Shake128s => 7_856,
            Self::Sha2_128f | Self::Shake128f => 17_088,
            Self::Sha2_192s | Self::Shake192s => 16_224,
            Self::Sha2_256s | Self::Shake256s => 29_792,
        }
    }

    /// Precompile signature verification gas cost.
    pub const fn verify_gas(self) -> u64 {
        match self {
            Self::Sha2_128s => 95_000,
            Self::Sha2_128f => 295_000,
            Self::Shake128s => 135_000,
            Self::Shake128f => 380_000,
            Self::Sha2_192s => 140_000,
            Self::Shake192s => 200_000,
            Self::Sha2_256s => 215_000,
            Self::Shake256s => 275_000,
        }
    }
}

/// Encode raw calldata for the stateless SLH-DSA verification precompile (`0x...0301`):
/// `selector[1] || message_hash[32] || signature[sig_len] || public_key[pk_len]`.
pub fn encode_slh_dsa_verify_calldata(
    param_set: SlhDsaParamSet,
    message_hash: B256,
    signature: &[u8],
    public_key: &[u8],
) -> Result<Bytes, PqcError> {
    if signature.len() != param_set.signature_len() {
        return Err(PqcError::InvalidAbiPayload(
            "invalid SLH-DSA signature length",
        ));
    }
    if public_key.len() != param_set.pubkey_len() {
        return Err(PqcError::InvalidAbiPayload(
            "invalid SLH-DSA public key length",
        ));
    }
    let mut out = Vec::with_capacity(1 + 32 + param_set.signature_len() + param_set.pubkey_len());
    out.push(param_set.verify_selector());
    out.extend_from_slice(message_hash.as_slice());
    out.extend_from_slice(signature);
    out.extend_from_slice(public_key);
    Ok(Bytes::from(out))
}

/// Strictly decode the 32-byte ABI `uint256` boolean (`0` or `1`) returned by precompile `0x...0301`.
pub fn decode_slh_dsa_verify_result(data: &[u8]) -> Result<bool, PqcError> {
    decode_bool_result(data)
}

/// Pluggable NIST FIPS 204 ML-DSA signer interface compatible with local keys,
/// hardware security modules, and remote signing enclaves.
pub trait MlDsaSigner {
    /// Security level (`44`, `65`, or `87`).
    fn level(&self) -> MlDsaLevel;
    /// Raw FIPS 204 public key bytes.
    fn public_key(&self) -> &[u8];
    /// Sign a 32-byte digest under the empty FIPS 204 context string.
    fn sign_digest(&self, digest: B256) -> Result<Vec<u8>, PqcError>;
}

/// Populate `sender`, `ml_dsa_level`, optional inline `pubkey`, and `ml_dsa_signature`
/// on `tx` using `signer`, returning `(encoded_eip2718_bytes, signing_hash)`.
pub fn sign_tx_ml_dsa<S: MlDsaSigner>(
    tx: &mut TxMlDsa,
    signer: &S,
    include_pubkey: bool,
) -> Result<(Bytes, B256), PqcError> {
    let level = signer.level();
    let pk = signer.public_key();
    tx.sender = derive_ml_dsa_address(level, pk)?;
    tx.ml_dsa_level = level;
    tx.pubkey = if include_pubkey {
        Bytes::copy_from_slice(pk)
    } else {
        Bytes::new()
    };
    let sig_hash = tx.signing_hash()?;
    let sig = signer.sign_digest(sig_hash)?;
    tx.ml_dsa_signature = Bytes::from(sig);
    let encoded = tx.encode_signed()?;
    Ok((encoded, sig_hash))
}

/// Compute and sign the Proof-of-Possession digest for `bindHybridKey` (`0x07`),
/// returning `(digest, signature, precompile_calldata)`.
pub fn sign_hybrid_key_bind<S: MlDsaSigner>(
    chain_id: u64,
    caller: Address,
    signer: &S,
) -> Result<(B256, Bytes, Bytes), PqcError> {
    let digest = hybrid_key_bind_digest(chain_id, caller);
    let sig = signer.sign_digest(digest)?;
    let calldata = encode_bind_hybrid_key_calldata(signer.level(), signer.public_key(), &sig)?;
    Ok((digest, Bytes::from(sig), calldata))
}

/// Compute and co-sign the rotation digest for `rotateHybridKey` (`0x09`) with
/// both the bound signer (`approval`) and replacement signer (`new_signature`),
/// returning `(digest, new_signature, approval, precompile_calldata)`.
pub fn sign_hybrid_key_rotation<S1: MlDsaSigner, S2: MlDsaSigner>(
    chain_id: u64,
    caller: Address,
    rotations: u64,
    current_signer: &S1,
    new_signer: &S2,
) -> Result<(B256, Bytes, Bytes, Bytes), PqcError> {
    let rotation = HybridKeyRotation {
        chain_id,
        caller,
        rotations,
        current_level: current_signer.level(),
        current_public_key: current_signer.public_key(),
        new_level: new_signer.level(),
        new_public_key: new_signer.public_key(),
    };
    let digest = rotation.digest()?;
    let approval = current_signer.sign_digest(digest)?;
    let new_signature = new_signer.sign_digest(digest)?;
    let calldata = rotation.calldata(&new_signature, &approval)?;
    Ok((
        digest,
        Bytes::from(new_signature),
        Bytes::from(approval),
        calldata,
    ))
}

/// EIP-2718 transaction type byte for ML-DSA post-quantum transactions.
pub const ML_DSA_TX_TYPE_ID: u8 = 0x70;

/// Canonical address of the stateful ML-DSA verification & public-key registry precompile.
pub const ML_DSA_PRECOMPILE_ADDRESS: Address = crate::addresses::ML_DSA;

/// ML-DSA-44 raw public key length in bytes.
pub const ML_DSA_44_PUBKEY_LEN: usize = 1312;
/// ML-DSA-65 raw public key length in bytes.
pub const ML_DSA_65_PUBKEY_LEN: usize = 1952;
/// ML-DSA-87 raw public key length in bytes.
pub const ML_DSA_87_PUBKEY_LEN: usize = 2592;

/// ML-DSA-44 raw signature length in bytes.
pub const ML_DSA_44_SIGNATURE_LEN: usize = 2420;
/// ML-DSA-65 raw signature length in bytes.
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;
/// ML-DSA-87 raw signature length in bytes.
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4627;

/// Precompile 1-byte selector: verify ML-DSA-44 signature.
pub const ML_DSA_SEL_VERIFY_44: u8 = 0x01;
/// Precompile 1-byte selector: verify ML-DSA-65 signature.
pub const ML_DSA_SEL_VERIFY_65: u8 = 0x02;
/// Precompile 1-byte selector: verify ML-DSA-87 signature.
pub const ML_DSA_SEL_VERIFY_87: u8 = 0x03;
/// Precompile 1-byte selector: register ML-DSA public key (slot 0).
pub const ML_DSA_SEL_REGISTER_KEY: u8 = 0x04;
/// Precompile 1-byte selector: get registered ML-DSA public key (slot 0).
pub const ML_DSA_SEL_GET_KEY: u8 = 0x05;
/// Precompile 1-byte selector: check whether an account has a registered key (slot 0).
pub const ML_DSA_SEL_HAS_KEY: u8 = 0x06;
/// Precompile 1-byte selector: bind a hybrid ML-DSA public key to an ECDSA account (slot 1).
pub const ML_DSA_SEL_BIND_HYBRID_KEY: u8 = 0x07;
/// Precompile 1-byte selector: get bound hybrid ML-DSA public key (slot 1).
pub const ML_DSA_SEL_GET_HYBRID_KEY: u8 = 0x08;
/// Precompile 1-byte selector: replace a bound key with the bound key's approval.
pub const ML_DSA_SEL_ROTATE_HYBRID_KEY: u8 = 0x09;
/// Precompile 1-byte selector: get an account's bound-key rotation count.
pub const ML_DSA_SEL_GET_HYBRID_KEY_ROTATIONS: u8 = 0x0a;

/// 25-byte ASCII domain separation prefix for `bindHybridKey` (`0x07`) Proof-of-Possession digests.
pub const ML_DSA_HYBRID_KEY_BIND_DOMAIN: &[u8] = b"DIESIS_HYBRID_KEY_BIND_V1";

/// 24-byte ASCII domain separation prefix for `rotateHybridKey` (`0x09`) digests.
pub const ML_DSA_HYBRID_KEY_ROTATE_DOMAIN: &[u8] = b"DIESIS_HYBRID_KEY_ROTATE";

/// Fixed gas cost for ML-DSA-44 verification.
pub const ML_DSA_GAS_VERIFY_44: u64 = 3_000;
/// Fixed gas cost for ML-DSA-65 verification.
pub const ML_DSA_GAS_VERIFY_65: u64 = 4_500;
/// Fixed gas cost for ML-DSA-87 verification.
pub const ML_DSA_GAS_VERIFY_87: u64 = 6_500;

/// Supported NIST FIPS 204 ML-DSA security levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MlDsaLevel {
    /// NIST security level 2 (1,312-byte pubkey, 2,420-byte signature).
    MlDsa44 = 44,
    /// NIST security level 3 (1,952-byte pubkey, 3,309-byte signature).
    MlDsa65 = 65,
    /// NIST security level 5 (2,592-byte pubkey, 4,627-byte signature).
    MlDsa87 = 87,
}

impl MlDsaLevel {
    /// Parse a wire security level byte (`44`, `65`, or `87`).
    pub const fn from_u8(value: u8) -> Result<Self, PqcError> {
        match value {
            44 => Ok(Self::MlDsa44),
            65 => Ok(Self::MlDsa65),
            87 => Ok(Self::MlDsa87),
            other => Err(PqcError::UnsupportedLevel(other)),
        }
    }

    /// Numeric security level (`44`, `65`, or `87`).
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Expected raw FIPS 204 public key length in bytes.
    pub const fn pubkey_len(self) -> usize {
        match self {
            Self::MlDsa44 => ML_DSA_44_PUBKEY_LEN,
            Self::MlDsa65 => ML_DSA_65_PUBKEY_LEN,
            Self::MlDsa87 => ML_DSA_87_PUBKEY_LEN,
        }
    }

    /// Expected raw FIPS 204 signature length in bytes.
    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => ML_DSA_44_SIGNATURE_LEN,
            Self::MlDsa65 => ML_DSA_65_SIGNATURE_LEN,
            Self::MlDsa87 => ML_DSA_87_SIGNATURE_LEN,
        }
    }

    /// 1-byte precompile verification selector (`0x01`, `0x02`, or `0x03`).
    pub const fn verify_selector(self) -> u8 {
        match self {
            Self::MlDsa44 => ML_DSA_SEL_VERIFY_44,
            Self::MlDsa65 => ML_DSA_SEL_VERIFY_65,
            Self::MlDsa87 => ML_DSA_SEL_VERIFY_87,
        }
    }

    /// Precompile signature verification gas cost.
    pub const fn verify_gas(self) -> u64 {
        match self {
            Self::MlDsa44 => ML_DSA_GAS_VERIFY_44,
            Self::MlDsa65 => ML_DSA_GAS_VERIFY_65,
            Self::MlDsa87 => ML_DSA_GAS_VERIFY_87,
        }
    }
}

/// Errors produced when validating or decoding ML-DSA precompile inputs and outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PqcError {
    /// Unsupported ML-DSA security level byte.
    UnsupportedLevel(u8),
    /// Public key length did not match the declared security level.
    InvalidPubkeyLength {
        /// Security level.
        level: MlDsaLevel,
        /// Expected byte length.
        expected: usize,
        /// Actual byte length.
        actual: usize,
    },
    /// Signature length did not match the declared security level.
    InvalidSignatureLength {
        /// Security level.
        level: MlDsaLevel,
        /// Expected byte length.
        expected: usize,
        /// Actual byte length.
        actual: usize,
    },
    /// Malformed ABI payload returned by the ML-DSA precompile.
    InvalidAbiPayload(&'static str),
}

impl std::fmt::Display for PqcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedLevel(lvl) => {
                write!(
                    f,
                    "unsupported ML-DSA security level {lvl} (expected 44, 65, or 87)"
                )
            }
            Self::InvalidPubkeyLength {
                level,
                expected,
                actual,
            } => write!(
                f,
                "invalid ML-DSA-{} public key length: expected {expected}, got {actual}",
                level.as_u8()
            ),
            Self::InvalidSignatureLength {
                level,
                expected,
                actual,
            } => write!(
                f,
                "invalid ML-DSA-{} signature length: expected {expected}, got {actual}",
                level.as_u8()
            ),
            Self::InvalidAbiPayload(msg) => write!(f, "invalid ML-DSA ABI payload: {msg}"),
        }
    }
}

impl std::error::Error for PqcError {}

/// Derive the canonical 20-byte Diesis address from a raw FIPS 204 ML-DSA public key:
/// `keccak256(public_key)[12..]`.
pub fn derive_ml_dsa_address(level: MlDsaLevel, public_key: &[u8]) -> Result<Address, PqcError> {
    if public_key.len() != level.pubkey_len() {
        return Err(PqcError::InvalidPubkeyLength {
            level,
            expected: level.pubkey_len(),
            actual: public_key.len(),
        });
    }
    let hash = keccak256(public_key);
    Ok(Address::from_slice(&hash[12..]))
}

/// Compute the Proof-of-Possession digest signed by an ML-DSA key in `bindHybridKey` (`0x07`):
/// `keccak256("DIESIS_HYBRID_KEY_BIND_V1" || uint64_be(chain_id) || caller[20])`.
pub fn hybrid_key_bind_digest(chain_id: u64, caller: Address) -> B256 {
    let mut preimage = Vec::with_capacity(ML_DSA_HYBRID_KEY_BIND_DOMAIN.len() + 8 + 20);
    preimage.extend_from_slice(ML_DSA_HYBRID_KEY_BIND_DOMAIN);
    preimage.extend_from_slice(&chain_id.to_be_bytes());
    preimage.extend_from_slice(caller.as_slice());
    keccak256(preimage)
}

/// Encode raw calldata for verification selectors `0x01`/`0x02`/`0x03`:
/// `selector[1] || message_hash[32] || signature[sigLen] || public_key[pkLen]`.
pub fn encode_verify_calldata(
    level: MlDsaLevel,
    message_hash: B256,
    signature: &[u8],
    public_key: &[u8],
) -> Result<Bytes, PqcError> {
    if signature.len() != level.signature_len() {
        return Err(PqcError::InvalidSignatureLength {
            level,
            expected: level.signature_len(),
            actual: signature.len(),
        });
    }
    if public_key.len() != level.pubkey_len() {
        return Err(PqcError::InvalidPubkeyLength {
            level,
            expected: level.pubkey_len(),
            actual: public_key.len(),
        });
    }
    let mut out = Vec::with_capacity(1 + 32 + signature.len() + public_key.len());
    out.push(level.verify_selector());
    out.extend_from_slice(message_hash.as_slice());
    out.extend_from_slice(signature);
    out.extend_from_slice(public_key);
    Ok(Bytes::from(out))
}

/// Encode raw calldata for `registerKey` (`0x04`): `0x04 || level[1] || public_key[pkLen]`.
pub fn encode_register_key_calldata(
    level: MlDsaLevel,
    public_key: &[u8],
) -> Result<Bytes, PqcError> {
    if public_key.len() != level.pubkey_len() {
        return Err(PqcError::InvalidPubkeyLength {
            level,
            expected: level.pubkey_len(),
            actual: public_key.len(),
        });
    }
    let mut out = Vec::with_capacity(2 + public_key.len());
    out.push(ML_DSA_SEL_REGISTER_KEY);
    out.push(level.as_u8());
    out.extend_from_slice(public_key);
    Ok(Bytes::from(out))
}

/// Encode raw calldata for `getKey` (`0x05`): `0x05 || account[20]`.
pub fn encode_get_key_calldata(account: Address) -> Bytes {
    let mut out = Vec::with_capacity(21);
    out.push(ML_DSA_SEL_GET_KEY);
    out.extend_from_slice(account.as_slice());
    Bytes::from(out)
}

/// Encode raw calldata for `hasKey` (`0x06`): `0x06 || account[20]`.
pub fn encode_has_key_calldata(account: Address) -> Bytes {
    let mut out = Vec::with_capacity(21);
    out.push(ML_DSA_SEL_HAS_KEY);
    out.extend_from_slice(account.as_slice());
    Bytes::from(out)
}

/// Encode raw calldata for `bindHybridKey` (`0x07`), which works once per account; after that
/// only `rotateHybridKey` changes the key:
/// `0x07 || level[1] || public_key[pkLen] || signature[sigLen]`.
pub fn encode_bind_hybrid_key_calldata(
    level: MlDsaLevel,
    public_key: &[u8],
    signature: &[u8],
) -> Result<Bytes, PqcError> {
    if public_key.len() != level.pubkey_len() {
        return Err(PqcError::InvalidPubkeyLength {
            level,
            expected: level.pubkey_len(),
            actual: public_key.len(),
        });
    }
    if signature.len() != level.signature_len() {
        return Err(PqcError::InvalidSignatureLength {
            level,
            expected: level.signature_len(),
            actual: signature.len(),
        });
    }
    let mut out = Vec::with_capacity(2 + public_key.len() + signature.len());
    out.push(ML_DSA_SEL_BIND_HYBRID_KEY);
    out.push(level.as_u8());
    out.extend_from_slice(public_key);
    out.extend_from_slice(signature);
    Ok(Bytes::from(out))
}

/// Encode raw calldata for `getHybridKey` (`0x08`): `0x08 || account[20]`.
pub fn encode_get_hybrid_key_calldata(account: Address) -> Bytes {
    let mut out = Vec::with_capacity(21);
    out.push(ML_DSA_SEL_GET_HYBRID_KEY);
    out.extend_from_slice(account.as_slice());
    Bytes::from(out)
}

/// The key change that the bound key and the new key both sign in `rotateHybridKey` (`0x09`).
#[derive(Debug, Clone, Copy)]
pub struct HybridKeyRotation<'a> {
    /// EIP-155 chain identifier.
    pub chain_id: u64,
    /// Account whose bound key changes; it must send the call.
    pub caller: Address,
    /// The account's count from `getHybridKeyRotations` (`0x0a`) before this rotation.
    pub rotations: u64,
    /// Level of the key bound now.
    pub current_level: MlDsaLevel,
    /// The key bound now, as `getHybridKey` (`0x08`) returns it.
    pub current_public_key: &'a [u8],
    /// Level of the new key.
    pub new_level: MlDsaLevel,
    /// The new raw public key.
    pub new_public_key: &'a [u8],
}

impl HybridKeyRotation<'_> {
    /// Compute `keccak256("DIESIS_HYBRID_KEY_ROTATE" || uint64_be(chain_id) || caller[20] ||
    /// uint64_be(rotations) || keccak256(current_public_key) || new_level[1] ||
    /// keccak256(new_public_key))`.
    pub fn digest(&self) -> Result<B256, PqcError> {
        for (level, key) in [
            (self.current_level, self.current_public_key),
            (self.new_level, self.new_public_key),
        ] {
            if key.len() != level.pubkey_len() {
                return Err(PqcError::InvalidPubkeyLength {
                    level,
                    expected: level.pubkey_len(),
                    actual: key.len(),
                });
            }
        }
        let mut preimage = ML_DSA_HYBRID_KEY_ROTATE_DOMAIN.to_vec();
        preimage.extend_from_slice(&self.chain_id.to_be_bytes());
        preimage.extend_from_slice(self.caller.as_slice());
        preimage.extend_from_slice(&self.rotations.to_be_bytes());
        preimage.extend_from_slice(keccak256(self.current_public_key).as_slice());
        preimage.push(self.new_level.as_u8());
        preimage.extend_from_slice(keccak256(self.new_public_key).as_slice());
        Ok(keccak256(preimage))
    }

    /// Encode raw calldata for `rotateHybridKey` (`0x09`):
    /// `0x09 || new_level[1] || new_public_key || new_signature || approval`.
    ///
    /// Both signatures cover [`Self::digest`]; `approval` is the bound key's.
    pub fn calldata(&self, new_signature: &[u8], approval: &[u8]) -> Result<Bytes, PqcError> {
        if approval.len() != self.current_level.signature_len() {
            return Err(PqcError::InvalidSignatureLength {
                level: self.current_level,
                expected: self.current_level.signature_len(),
                actual: approval.len(),
            });
        }
        let mut out =
            encode_bind_hybrid_key_calldata(self.new_level, self.new_public_key, new_signature)?
                .to_vec();
        out[0] = ML_DSA_SEL_ROTATE_HYBRID_KEY;
        out.extend_from_slice(approval);
        Ok(out.into())
    }
}

/// Encode raw calldata for `getHybridKeyRotations` (`0x0a`): `0x0a || account[20]`.
///
/// The call returns the count as a `uint256`.
pub fn encode_get_hybrid_key_rotations_calldata(account: Address) -> Bytes {
    let mut out = Vec::with_capacity(21);
    out.push(ML_DSA_SEL_GET_HYBRID_KEY_ROTATIONS);
    out.extend_from_slice(account.as_slice());
    Bytes::from(out)
}

/// Decoded return value of `getKey` (`0x05`) or `getHybridKey` (`0x08`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GetKeyResult {
    /// Account has no key registered in this slot.
    Unregistered,
    /// Account has a registered key at `level`.
    Registered {
        /// Registered ML-DSA security level.
        level: MlDsaLevel,
        /// Raw FIPS 204 public key bytes.
        public_key: Bytes,
    },
}

/// Strictly decode the ABI-encoded `(uint8 level, bytes pubkey)` return payload
/// from `getKey` (`0x05`) or `getHybridKey` (`0x08`).
pub fn decode_get_key_result(data: &[u8]) -> Result<GetKeyResult, PqcError> {
    if data.len() < 96 || !data.len().is_multiple_of(32) {
        return Err(PqcError::InvalidAbiPayload(
            "expected 32-byte aligned payload of at least 96 bytes",
        ));
    }
    let level_word = U256::from_be_slice(&data[0..32]);
    let offset_word = U256::from_be_slice(&data[32..64]);
    let length_word = U256::from_be_slice(&data[64..96]);
    if offset_word != U256::from(64u64) {
        return Err(PqcError::InvalidAbiPayload("bytes offset must be 64"));
    }
    if level_word.is_zero() {
        if !length_word.is_zero() || data.len() != 96 {
            return Err(PqcError::InvalidAbiPayload(
                "unregistered key must have zero length and 96-byte payload",
            ));
        }
        return Ok(GetKeyResult::Unregistered);
    }
    let level_u8 =
        u8::try_from(level_word).map_err(|_| PqcError::InvalidAbiPayload("level > u8"))?;
    let level = MlDsaLevel::from_u8(level_u8)?;
    let expected_len = level.pubkey_len();
    if length_word != U256::from(expected_len) {
        return Err(PqcError::InvalidAbiPayload(
            "public key length does not match security level",
        ));
    }
    let padded_len = expected_len.div_ceil(32) * 32;
    if data.len() != 96 + padded_len {
        return Err(PqcError::InvalidAbiPayload(
            "payload byte length does not match padded public key",
        ));
    }
    if data[96 + expected_len..].iter().any(|&b| b != 0) {
        return Err(PqcError::InvalidAbiPayload(
            "non-zero trailing padding bytes",
        ));
    }
    Ok(GetKeyResult::Registered {
        level,
        public_key: Bytes::copy_from_slice(&data[96..96 + expected_len]),
    })
}

/// Strictly decode a 32-byte ABI-encoded `uint256` boolean (`0` or `1`)
/// returned by `verify` (`0x01`–`0x03`) or `hasKey` (`0x06`).
pub fn decode_bool_result(data: &[u8]) -> Result<bool, PqcError> {
    if data.len() != 32 {
        return Err(PqcError::InvalidAbiPayload(
            "boolean result must be exactly 32 bytes",
        ));
    }
    if data[..31].iter().any(|&b| b != 0) {
        return Err(PqcError::InvalidAbiPayload(
            "boolean result upper bytes must be zero",
        ));
    }
    match data[31] {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(PqcError::InvalidAbiPayload("boolean result must be 0 or 1")),
    }
}

/// One EIP-2930 access-list entry included in a [`TxMlDsa`] transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessListItem {
    /// Accessed account address.
    pub address: Address,
    /// Accessed storage slot keys.
    pub storage_keys: Vec<B256>,
}

/// Diesis EIP-2718 type `0x70` post-quantum ML-DSA transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxMlDsa {
    /// EIP-155 chain ID.
    pub chain_id: u64,
    /// Sender nonce.
    pub nonce: u64,
    /// EIP-1559 max priority fee per gas (wei).
    pub max_priority_fee_per_gas: u128,
    /// EIP-1559 max fee per gas (wei).
    pub max_fee_per_gas: u128,
    /// Gas limit.
    pub gas_limit: u64,
    /// Recipient address, or `None` for contract creation.
    pub to: Option<Address>,
    /// Native value transferred in wei.
    pub value: U256,
    /// Calldata or deployment bytecode.
    pub input: Bytes,
    /// EIP-2930 access list.
    pub access_list: Vec<AccessListItem>,
    /// Canonical ML-DSA sender address (`keccak256(pubkey)[12..]`).
    pub sender: Address,
    /// NIST FIPS 204 ML-DSA security level (`44`, `65`, or `87`).
    pub ml_dsa_level: MlDsaLevel,
    /// Full ML-DSA public key (first transaction) or empty (cached-key mode).
    pub pubkey: Bytes,
    /// Raw FIPS 204 ML-DSA signature over [`Self::signing_hash`].
    pub ml_dsa_signature: Bytes,
}

impl TxMlDsa {
    fn validate_base(&self) -> Result<(), PqcError> {
        if self.sender == Address::ZERO {
            return Err(PqcError::InvalidAbiPayload(
                "TxMlDsa sender must be non-zero",
            ));
        }
        if !self.pubkey.is_empty() {
            let derived = derive_ml_dsa_address(self.ml_dsa_level, &self.pubkey)?;
            if derived != self.sender {
                return Err(PqcError::InvalidAbiPayload(
                    "TxMlDsa sender does not match derived pubkey address",
                ));
            }
        }
        Ok(())
    }

    fn encode_base_fields(&self, out: &mut Vec<u8>) {
        rlp_encode_u64(self.chain_id, out);
        rlp_encode_u64(self.nonce, out);
        rlp_encode_u128(self.max_priority_fee_per_gas, out);
        rlp_encode_u128(self.max_fee_per_gas, out);
        rlp_encode_u64(self.gas_limit, out);
        match self.to {
            Some(addr) => rlp_encode_bytes(addr.as_slice(), out),
            None => rlp_encode_bytes(&[], out),
        }
        rlp_encode_u256(self.value, out);
        rlp_encode_bytes(&self.input, out);
        rlp_encode_access_list(&self.access_list, out);
        rlp_encode_bytes(self.sender.as_slice(), out);
        rlp_encode_u64(u64::from(self.ml_dsa_level.as_u8()), out);
        rlp_encode_bytes(&self.pubkey, out);
    }

    /// Encode the EIP-2718 signing payload: `0x70 || rlp([12 fields])`.
    pub fn signing_payload(&self) -> Result<Bytes, PqcError> {
        self.validate_base()?;
        let mut fields = Vec::with_capacity(256 + self.input.len() + self.pubkey.len());
        self.encode_base_fields(&mut fields);
        let mut out = Vec::with_capacity(1 + 9 + fields.len());
        out.push(ML_DSA_TX_TYPE_ID);
        rlp_wrap_list(&fields, &mut out);
        Ok(Bytes::from(out))
    }

    /// Compute the signing digest: `keccak256(0x70 || rlp([12 fields]))`.
    pub fn signing_hash(&self) -> Result<B256, PqcError> {
        Ok(keccak256(self.signing_payload()?))
    }

    /// Encode the full signed EIP-2718 transaction envelope: `0x70 || rlp([13 fields])`.
    pub fn encode_signed(&self) -> Result<Bytes, PqcError> {
        self.validate_base()?;
        let expected_sig = self.ml_dsa_level.signature_len();
        if self.ml_dsa_signature.len() != expected_sig {
            return Err(PqcError::InvalidSignatureLength {
                level: self.ml_dsa_level,
                expected: expected_sig,
                actual: self.ml_dsa_signature.len(),
            });
        }
        let mut fields = Vec::with_capacity(
            256 + self.input.len() + self.pubkey.len() + self.ml_dsa_signature.len(),
        );
        self.encode_base_fields(&mut fields);
        rlp_encode_bytes(&self.ml_dsa_signature, &mut fields);
        let mut out = Vec::with_capacity(1 + 9 + fields.len());
        out.push(ML_DSA_TX_TYPE_ID);
        rlp_wrap_list(&fields, &mut out);
        Ok(Bytes::from(out))
    }
}

fn rlp_encode_len(len: usize, offset: u8, out: &mut Vec<u8>) {
    if len < 56 {
        out.push(offset + (len as u8));
    } else {
        let be = (len as u64).to_be_bytes();
        let first_nz = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
        let len_bytes = &be[first_nz..];
        out.push(offset + 55 + (len_bytes.len() as u8));
        out.extend_from_slice(len_bytes);
    }
}

fn rlp_encode_bytes(data: &[u8], out: &mut Vec<u8>) {
    if data.len() == 1 && data[0] < 0x80 {
        out.push(data[0]);
    } else {
        rlp_encode_len(data.len(), 0x80, out);
        out.extend_from_slice(data);
    }
}

fn rlp_wrap_list(payload: &[u8], out: &mut Vec<u8>) {
    rlp_encode_len(payload.len(), 0xc0, out);
    out.extend_from_slice(payload);
}

fn rlp_encode_be_trimmed(bytes: &[u8], out: &mut Vec<u8>) {
    match bytes.iter().position(|&b| b != 0) {
        Some(idx) => rlp_encode_bytes(&bytes[idx..], out),
        None => out.push(0x80),
    }
}

fn rlp_encode_u64(value: u64, out: &mut Vec<u8>) {
    rlp_encode_be_trimmed(&value.to_be_bytes(), out);
}

fn rlp_encode_u128(value: u128, out: &mut Vec<u8>) {
    rlp_encode_be_trimmed(&value.to_be_bytes(), out);
}

fn rlp_encode_u256(value: U256, out: &mut Vec<u8>) {
    rlp_encode_be_trimmed(&value.to_be_bytes::<32>(), out);
}

fn rlp_encode_access_list(list: &[AccessListItem], out: &mut Vec<u8>) {
    let mut items = Vec::new();
    for entry in list {
        let mut keys = Vec::with_capacity(entry.storage_keys.len() * 33);
        for key in &entry.storage_keys {
            rlp_encode_bytes(key.as_slice(), &mut keys);
        }
        let mut tuple = Vec::with_capacity(22 + 9 + keys.len());
        rlp_encode_bytes(entry.address.as_slice(), &mut tuple);
        rlp_wrap_list(&keys, &mut tuple);
        rlp_wrap_list(&tuple, &mut items);
    }
    rlp_wrap_list(&items, out);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_derivation_and_hybrid_bind_digest_match_spec() {
        let pk65 = vec![0x42u8; ML_DSA_65_PUBKEY_LEN];
        let derived = derive_ml_dsa_address(MlDsaLevel::MlDsa65, &pk65).expect("valid pk65");
        assert_eq!(derived, Address::from_slice(&keccak256(&pk65)[12..]));
        assert!(derive_ml_dsa_address(MlDsaLevel::MlDsa65, &pk65[..100]).is_err());

        let caller = Address::repeat_byte(0x11);
        let digest = hybrid_key_bind_digest(1980, caller);
        let mut preimage = Vec::new();
        preimage.extend_from_slice(b"DIESIS_HYBRID_KEY_BIND_V1");
        preimage.extend_from_slice(&1980u64.to_be_bytes());
        preimage.extend_from_slice(caller.as_slice());
        assert_eq!(digest, keccak256(preimage));
    }

    #[test]
    fn hybrid_key_rotation_matches_the_node() {
        let current = vec![0xaa; ML_DSA_65_PUBKEY_LEN];
        let new = vec![0xbb; ML_DSA_87_PUBKEY_LEN];
        let rotation = HybridKeyRotation {
            chain_id: 1980,
            caller: Address::repeat_byte(0x11),
            rotations: 2,
            current_level: MlDsaLevel::MlDsa65,
            current_public_key: &current,
            new_level: MlDsaLevel::MlDsa87,
            new_public_key: &new,
        };
        assert_eq!(
            rotation.digest().expect("digest").to_string(),
            "0xe37a32966f5e0472d74cbe324e5ca7ffa7b5732731e70a5e7bcf538fd63c9aa2"
        );
        let signature = vec![0; MlDsaLevel::MlDsa87.signature_len()];
        let approval = vec![0; MlDsaLevel::MlDsa65.signature_len()];
        let calldata = rotation.calldata(&signature, &approval).expect("calldata");
        assert_eq!(calldata[..2], [0x09, 87]);
        assert_eq!(
            calldata.len(),
            2 + new.len() + signature.len() + approval.len()
        );
        assert!(rotation.calldata(&signature, &signature).is_err());
        assert!(
            HybridKeyRotation {
                current_public_key: &current[1..],
                ..rotation
            }
            .digest()
            .is_err()
        );
        let count = encode_get_hybrid_key_rotations_calldata(rotation.caller);
        assert_eq!(count[0], 0x0a);
        assert_eq!(&count[1..], rotation.caller.as_slice());
    }

    #[test]
    fn precompile_calldata_and_strict_decoding_roundtrip() {
        let pk44 = vec![0x11u8; ML_DSA_44_PUBKEY_LEN];
        let sig44 = vec![0x22u8; ML_DSA_44_SIGNATURE_LEN];
        let msg = B256::repeat_byte(0xaa);

        let verify =
            encode_verify_calldata(MlDsaLevel::MlDsa44, msg, &sig44, &pk44).expect("verify");
        assert_eq!(verify[0], ML_DSA_SEL_VERIFY_44);
        assert_eq!(
            verify.len(),
            1 + 32 + ML_DSA_44_SIGNATURE_LEN + ML_DSA_44_PUBKEY_LEN
        );

        let reg = encode_register_key_calldata(MlDsaLevel::MlDsa44, &pk44).expect("register");
        assert_eq!(reg[0], ML_DSA_SEL_REGISTER_KEY);
        assert_eq!(reg[1], 44);
        assert_eq!(reg.len(), 2 + ML_DSA_44_PUBKEY_LEN);

        let bind =
            encode_bind_hybrid_key_calldata(MlDsaLevel::MlDsa44, &pk44, &sig44).expect("bind");
        assert_eq!(bind[0], ML_DSA_SEL_BIND_HYBRID_KEY);
        assert_eq!(
            bind.len(),
            2 + ML_DSA_44_PUBKEY_LEN + ML_DSA_44_SIGNATURE_LEN
        );

        let mut resp = vec![0u8; 96 + ML_DSA_44_PUBKEY_LEN];
        resp[31] = 44;
        resp[63] = 64;
        resp[88..96].copy_from_slice(&(ML_DSA_44_PUBKEY_LEN as u64).to_be_bytes());
        resp[96..].copy_from_slice(&pk44);
        assert_eq!(
            decode_get_key_result(&resp).expect("decode registered"),
            GetKeyResult::Registered {
                level: MlDsaLevel::MlDsa44,
                public_key: Bytes::from(pk44),
            }
        );

        let mut empty = vec![0u8; 96];
        empty[63] = 64;
        assert_eq!(
            decode_get_key_result(&empty).expect("decode empty"),
            GetKeyResult::Unregistered
        );

        let mut one = [0u8; 32];
        one[31] = 1;
        assert_eq!(decode_bool_result(&one), Ok(true));
        let mut two = [0u8; 32];
        two[31] = 2;
        assert!(decode_bool_result(&two).is_err());
    }

    #[test]
    fn tx_ml_dsa_signing_and_envelope_encoding() {
        let pk65 = vec![0x33u8; ML_DSA_65_PUBKEY_LEN];
        let sig65 = vec![0x44u8; ML_DSA_65_SIGNATURE_LEN];
        let sender = derive_ml_dsa_address(MlDsaLevel::MlDsa65, &pk65).expect("sender");

        let mut tx = TxMlDsa {
            chain_id: 1980,
            nonce: 7,
            max_priority_fee_per_gas: 1_000_000_000,
            max_fee_per_gas: 2_000_000_000,
            gas_limit: 50_000,
            to: Some(Address::repeat_byte(0xab)),
            value: U256::from(1000u64),
            input: Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
            access_list: vec![AccessListItem {
                address: Address::repeat_byte(0xcd),
                storage_keys: vec![B256::repeat_byte(0x01)],
            }],
            sender,
            ml_dsa_level: MlDsaLevel::MlDsa65,
            pubkey: Bytes::from(pk65.clone()),
            ml_dsa_signature: Bytes::from(sig65.clone()),
        };

        let payload = tx.signing_payload().expect("signing payload");
        assert_eq!(payload[0], ML_DSA_TX_TYPE_ID);
        assert_eq!(tx.signing_hash().expect("hash"), keccak256(&payload));

        let signed = tx.encode_signed().expect("signed envelope");
        assert_eq!(signed[0], ML_DSA_TX_TYPE_ID);
        assert!(signed.len() > payload.len() + ML_DSA_65_SIGNATURE_LEN);

        // Cached-key mode (empty pubkey) is valid and produces a distinct smaller payload.
        tx.pubkey = Bytes::new();
        let cached = tx.signing_payload().expect("cached payload");
        assert!(cached.len() + ML_DSA_65_PUBKEY_LEN <= payload.len() + 4);

        // Mismatched sender and pubkey must fail.
        tx.pubkey = Bytes::from(pk65);
        tx.sender = Address::repeat_byte(0xff);
        assert!(tx.signing_payload().is_err());

        // Wrong signature length must fail.
        tx.sender = sender;
        tx.ml_dsa_signature = Bytes::from(vec![0u8; 10]);
        assert!(tx.encode_signed().is_err());
    }

    #[test]
    fn slh_dsa_calldata_and_result_decoding() {
        let msg = B256::repeat_byte(0x42);
        for param_set in [
            SlhDsaParamSet::Sha2_128s,
            SlhDsaParamSet::Sha2_128f,
            SlhDsaParamSet::Shake128s,
            SlhDsaParamSet::Shake128f,
            SlhDsaParamSet::Sha2_192s,
            SlhDsaParamSet::Shake192s,
            SlhDsaParamSet::Sha2_256s,
            SlhDsaParamSet::Shake256s,
        ] {
            let sig = vec![0xaa; param_set.signature_len()];
            let pk = vec![0xbb; param_set.pubkey_len()];
            let cd = encode_slh_dsa_verify_calldata(param_set, msg, &sig, &pk).expect("calldata");
            assert_eq!(cd[0], param_set.verify_selector());
            assert_eq!(
                cd.len(),
                1 + 32 + param_set.signature_len() + param_set.pubkey_len()
            );
            assert!(param_set.verify_gas() > 0);
        }
        let mut one = [0u8; 32];
        one[31] = 1;
        assert_eq!(decode_slh_dsa_verify_result(&one), Ok(true));
    }
}
