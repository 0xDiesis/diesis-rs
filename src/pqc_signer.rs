//! Local in-memory NIST FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) signers.
//!
//! Enabled via the `pqc-signer` Cargo feature.

use alloy::primitives::{Address, B256};
use fips205::{
    slh_dsa_sha2_128f, slh_dsa_sha2_128s, slh_dsa_sha2_192s, slh_dsa_sha2_256s, slh_dsa_shake_128f,
    slh_dsa_shake_128s, slh_dsa_shake_192s, slh_dsa_shake_256s,
    traits::{KeyGen, SerDes, Signer as SlhSigner, Verifier as SlhVerifier},
};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, KeyInit, MlDsa44, MlDsa65, MlDsa87, Signature,
    SigningKey, VerifyingKey,
    signature::{Keypair, Signer as MlSigner, Verifier as MlVerifier},
};
use rand_core::{CryptoRng, RngCore};

use super::{MlDsaLevel, MlDsaSigner, PqcError, SlhDsaParamSet, derive_ml_dsa_address};

/// Deterministic ChaCha-free counter DRBG for seeded FIPS 205 keygen/signing.
struct SeedRng {
    state: [u8; 32],
    counter: u64,
}

impl SeedRng {
    fn new(seed: [u8; 32]) -> Self {
        Self {
            state: seed,
            counter: 0,
        }
    }

    fn next_block(&mut self) -> [u8; 32] {
        let mut preimage = [0u8; 40];
        preimage[..32].copy_from_slice(&self.state);
        preimage[32..].copy_from_slice(&self.counter.to_be_bytes());
        self.counter = self.counter.wrapping_add(1);
        *alloy::primitives::keccak256(preimage)
    }
}

impl RngCore for SeedRng {
    fn next_u32(&mut self) -> u32 {
        let block = self.next_block();
        u32::from_le_bytes([block[0], block[1], block[2], block[3]])
    }

    fn next_u64(&mut self) -> u64 {
        let block = self.next_block();
        u64::from_le_bytes([
            block[0], block[1], block[2], block[3], block[4], block[5], block[6], block[7],
        ])
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(32) {
            let block = self.next_block();
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for SeedRng {}

enum MlDsaInner {
    Dsa44(Box<SigningKey<MlDsa44>>),
    Dsa65(Box<SigningKey<MlDsa65>>),
    Dsa87(Box<SigningKey<MlDsa87>>),
}

/// Local in-memory NIST FIPS 204 ML-DSA signer.
pub struct LocalMlDsaSigner {
    level: MlDsaLevel,
    public_key: Vec<u8>,
    address: Address,
    inner: MlDsaInner,
}

impl LocalMlDsaSigner {
    /// Deterministically derive a FIPS 204 ML-DSA signing keypair from a 32-byte seed.
    pub fn from_seed(level: MlDsaLevel, seed: [u8; 32]) -> Result<Self, PqcError> {
        let (inner, public_key) = match level {
            MlDsaLevel::MlDsa44 => {
                let sk = SigningKey::<MlDsa44>::new(&seed.into());
                let pk = sk.verifying_key().encode().as_slice().to_vec();
                (MlDsaInner::Dsa44(Box::new(sk)), pk)
            }
            MlDsaLevel::MlDsa65 => {
                let sk = SigningKey::<MlDsa65>::new(&seed.into());
                let pk = sk.verifying_key().encode().as_slice().to_vec();
                (MlDsaInner::Dsa65(Box::new(sk)), pk)
            }
            MlDsaLevel::MlDsa87 => {
                let sk = SigningKey::<MlDsa87>::new(&seed.into());
                let pk = sk.verifying_key().encode().as_slice().to_vec();
                (MlDsaInner::Dsa87(Box::new(sk)), pk)
            }
        };
        let address = derive_ml_dsa_address(level, &public_key)?;
        Ok(Self {
            level,
            public_key,
            address,
            inner,
        })
    }

    /// Canonical 20-byte Diesis address derived from this signer's public key.
    pub fn address(&self) -> Address {
        self.address
    }

    /// Verify a signature produced by this signer over `digest`.
    pub fn verify_digest(&self, digest: B256, signature: &[u8]) -> Result<bool, PqcError> {
        verify_ml_dsa_signature(self.level, &self.public_key, digest, signature)
    }
}

impl MlDsaSigner for LocalMlDsaSigner {
    fn level(&self) -> MlDsaLevel {
        self.level
    }

    fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    fn sign_digest(&self, digest: B256) -> Result<Vec<u8>, PqcError> {
        let sig = match &self.inner {
            MlDsaInner::Dsa44(sk) => sk.sign(digest.as_slice()).encode().as_slice().to_vec(),
            MlDsaInner::Dsa65(sk) => sk.sign(digest.as_slice()).encode().as_slice().to_vec(),
            MlDsaInner::Dsa87(sk) => sk.sign(digest.as_slice()).encode().as_slice().to_vec(),
        };
        Ok(sig)
    }
}

fn verify_ml_dsa_typed<P: ml_dsa::MlDsaParams>(
    public_key: &[u8],
    digest: B256,
    signature: &[u8],
) -> bool {
    let Ok(pk_enc) = EncodedVerifyingKey::<P>::try_from(public_key) else {
        return false;
    };
    let vk = VerifyingKey::<P>::decode(&pk_enc);
    let Ok(sig_enc) = EncodedSignature::<P>::try_from(signature) else {
        return false;
    };
    let Some(sig) = Signature::<P>::decode(&sig_enc) else {
        return false;
    };
    vk.verify(digest.as_slice(), &sig).is_ok()
}

/// Verify a raw FIPS 204 ML-DSA signature over a 32-byte digest under the empty context.
pub fn verify_ml_dsa_signature(
    level: MlDsaLevel,
    public_key: &[u8],
    digest: B256,
    signature: &[u8],
) -> Result<bool, PqcError> {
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
    Ok(match level {
        MlDsaLevel::MlDsa44 => verify_ml_dsa_typed::<MlDsa44>(public_key, digest, signature),
        MlDsaLevel::MlDsa65 => verify_ml_dsa_typed::<MlDsa65>(public_key, digest, signature),
        MlDsaLevel::MlDsa87 => verify_ml_dsa_typed::<MlDsa87>(public_key, digest, signature),
    })
}

/// Local NIST FIPS 205 SLH-DSA signer supporting all 8 parameter sets of precompile `0x...0301`.
pub struct LocalSlhDsaSigner {
    param_set: SlhDsaParamSet,
    public_key: Vec<u8>,
    secret_key: Vec<u8>,
}

impl LocalSlhDsaSigner {
    /// Deterministically generate an SLH-DSA keypair from a 32-byte seed.
    pub fn from_seed(param_set: SlhDsaParamSet, seed: [u8; 32]) -> Result<Self, PqcError> {
        let mut rng = SeedRng::new(seed);
        let (public_key, secret_key) = match param_set {
            SlhDsaParamSet::Sha2_128s => {
                let (pk, sk) = slh_dsa_sha2_128s::KG::try_keygen_with_rng(&mut rng)
                    .map_err(|_| PqcError::InvalidAbiPayload("SLH-DSA keygen failed"))?;
                (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
            }
            SlhDsaParamSet::Sha2_128f => {
                let (pk, sk) = slh_dsa_sha2_128f::KG::try_keygen_with_rng(&mut rng)
                    .map_err(|_| PqcError::InvalidAbiPayload("SLH-DSA keygen failed"))?;
                (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
            }
            SlhDsaParamSet::Shake128s => {
                let (pk, sk) = slh_dsa_shake_128s::KG::try_keygen_with_rng(&mut rng)
                    .map_err(|_| PqcError::InvalidAbiPayload("SLH-DSA keygen failed"))?;
                (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
            }
            SlhDsaParamSet::Shake128f => {
                let (pk, sk) = slh_dsa_shake_128f::KG::try_keygen_with_rng(&mut rng)
                    .map_err(|_| PqcError::InvalidAbiPayload("SLH-DSA keygen failed"))?;
                (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
            }
            SlhDsaParamSet::Sha2_192s => {
                let (pk, sk) = slh_dsa_sha2_192s::KG::try_keygen_with_rng(&mut rng)
                    .map_err(|_| PqcError::InvalidAbiPayload("SLH-DSA keygen failed"))?;
                (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
            }
            SlhDsaParamSet::Shake192s => {
                let (pk, sk) = slh_dsa_shake_192s::KG::try_keygen_with_rng(&mut rng)
                    .map_err(|_| PqcError::InvalidAbiPayload("SLH-DSA keygen failed"))?;
                (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
            }
            SlhDsaParamSet::Sha2_256s => {
                let (pk, sk) = slh_dsa_sha2_256s::KG::try_keygen_with_rng(&mut rng)
                    .map_err(|_| PqcError::InvalidAbiPayload("SLH-DSA keygen failed"))?;
                (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
            }
            SlhDsaParamSet::Shake256s => {
                let (pk, sk) = slh_dsa_shake_256s::KG::try_keygen_with_rng(&mut rng)
                    .map_err(|_| PqcError::InvalidAbiPayload("SLH-DSA keygen failed"))?;
                (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
            }
        };
        Ok(Self {
            param_set,
            public_key,
            secret_key,
        })
    }

    /// Parameter set of this SLH-DSA keypair.
    pub fn param_set(&self) -> SlhDsaParamSet {
        self.param_set
    }

    /// Raw FIPS 205 public key bytes.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Deterministically sign a 32-byte digest under the empty FIPS 205 context.
    pub fn sign_digest(&self, digest: B256) -> Result<Vec<u8>, PqcError> {
        let mut rng = SeedRng::new(*digest);
        sign_slh_typed(
            self.param_set,
            &self.secret_key,
            digest.as_slice(),
            &mut rng,
        )
    }

    /// Verify an SLH-DSA signature over `digest` against this signer's public key.
    pub fn verify_digest(&self, digest: B256, signature: &[u8]) -> Result<bool, PqcError> {
        verify_slh_dsa_signature(self.param_set, &self.public_key, digest, signature)
    }
}

fn sign_slh_typed(
    param_set: SlhDsaParamSet,
    sk_bytes: &[u8],
    msg: &[u8],
    rng: &mut SeedRng,
) -> Result<Vec<u8>, PqcError> {
    macro_rules! do_sign {
        ($mod_name:ident) => {{
            let arr: [u8; $mod_name::SK_LEN] = sk_bytes
                .try_into()
                .map_err(|_| PqcError::InvalidAbiPayload("SLH-DSA secret key length mismatch"))?;
            let sk = $mod_name::PrivateKey::try_from_bytes(arr)
                .map_err(|_| PqcError::InvalidAbiPayload("SLH-DSA secret key decode failed"))?;
            let sig = sk
                .try_sign_with_rng(rng, msg, &[], false)
                .map_err(|_| PqcError::InvalidAbiPayload("SLH-DSA signing failed"))?;
            Ok(sig.to_vec())
        }};
    }
    match param_set {
        SlhDsaParamSet::Sha2_128s => do_sign!(slh_dsa_sha2_128s),
        SlhDsaParamSet::Sha2_128f => do_sign!(slh_dsa_sha2_128f),
        SlhDsaParamSet::Shake128s => do_sign!(slh_dsa_shake_128s),
        SlhDsaParamSet::Shake128f => do_sign!(slh_dsa_shake_128f),
        SlhDsaParamSet::Sha2_192s => do_sign!(slh_dsa_sha2_192s),
        SlhDsaParamSet::Shake192s => do_sign!(slh_dsa_shake_192s),
        SlhDsaParamSet::Sha2_256s => do_sign!(slh_dsa_sha2_256s),
        SlhDsaParamSet::Shake256s => do_sign!(slh_dsa_shake_256s),
    }
}

/// Verify a raw FIPS 205 SLH-DSA signature over a 32-byte digest under the empty context.
pub fn verify_slh_dsa_signature(
    param_set: SlhDsaParamSet,
    public_key: &[u8],
    digest: B256,
    signature: &[u8],
) -> Result<bool, PqcError> {
    macro_rules! do_verify {
        ($mod_name:ident) => {{
            let pk_arr: [u8; $mod_name::PK_LEN] = public_key
                .try_into()
                .map_err(|_| PqcError::InvalidAbiPayload("SLH-DSA public key length mismatch"))?;
            let sig_arr: [u8; $mod_name::SIG_LEN] = signature
                .try_into()
                .map_err(|_| PqcError::InvalidAbiPayload("SLH-DSA signature length mismatch"))?;
            let Ok(pk) = $mod_name::PublicKey::try_from_bytes(pk_arr) else {
                return Ok(false);
            };
            Ok(pk.verify(digest.as_slice(), &sig_arr, &[]))
        }};
    }
    match param_set {
        SlhDsaParamSet::Sha2_128s => do_verify!(slh_dsa_sha2_128s),
        SlhDsaParamSet::Sha2_128f => do_verify!(slh_dsa_sha2_128f),
        SlhDsaParamSet::Shake128s => do_verify!(slh_dsa_shake_128s),
        SlhDsaParamSet::Shake128f => do_verify!(slh_dsa_shake_128f),
        SlhDsaParamSet::Sha2_192s => do_verify!(slh_dsa_sha2_192s),
        SlhDsaParamSet::Shake192s => do_verify!(slh_dsa_shake_192s),
        SlhDsaParamSet::Sha2_256s => do_verify!(slh_dsa_sha2_256s),
        SlhDsaParamSet::Shake256s => do_verify!(slh_dsa_shake_256s),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pqc::{
        TxMlDsa, encode_slh_dsa_verify_calldata, sign_hybrid_key_bind, sign_hybrid_key_rotation,
        sign_tx_ml_dsa,
    };
    use alloy::primitives::{Bytes, U256, keccak256};

    #[test]
    fn local_ml_dsa_signer_roundtrip_all_levels() {
        for level in [
            MlDsaLevel::MlDsa44,
            MlDsaLevel::MlDsa65,
            MlDsaLevel::MlDsa87,
        ] {
            let signer = LocalMlDsaSigner::from_seed(level, [level.as_u8(); 32]).expect("keygen");
            let digest = keccak256(b"diesis-rs-ml-dsa");
            let sig = signer.sign_digest(digest).expect("sign");
            assert!(signer.verify_digest(digest, &sig).expect("verify"));
            assert!(
                !signer
                    .verify_digest(keccak256(b"wrong"), &sig)
                    .expect("tampered")
            );

            let mut tx = TxMlDsa {
                chain_id: 1980,
                nonce: 0,
                max_priority_fee_per_gas: 1_000_000_000,
                max_fee_per_gas: 2_000_000_000,
                gas_limit: 100_000,
                to: Some(Address::repeat_byte(0x22)),
                value: U256::from(1u64),
                input: Bytes::new(),
                access_list: Vec::new(),
                sender: Address::ZERO,
                ml_dsa_level: level,
                pubkey: Bytes::new(),
                ml_dsa_signature: Bytes::new(),
            };
            let (raw, sig_hash) = sign_tx_ml_dsa(&mut tx, &signer, true).expect("sign tx");
            assert_eq!(raw[0], crate::pqc::ML_DSA_TX_TYPE_ID);
            assert!(
                signer
                    .verify_digest(sig_hash, &tx.ml_dsa_signature)
                    .expect("tx verify")
            );
        }
    }

    #[test]
    fn hybrid_bind_and_rotate_signing_helpers() {
        let current = LocalMlDsaSigner::from_seed(MlDsaLevel::MlDsa65, [0x11; 32]).expect("k1");
        let next = LocalMlDsaSigner::from_seed(MlDsaLevel::MlDsa87, [0x22; 32]).expect("k2");
        let caller = Address::repeat_byte(0x11);

        let (digest, sig, calldata) = sign_hybrid_key_bind(1980, caller, &current).expect("bind");
        assert_eq!(calldata[0], crate::pqc::ML_DSA_SEL_BIND_HYBRID_KEY);
        assert!(current.verify_digest(digest, &sig).expect("verify bind"));

        let (rot_digest, new_sig, approval, rot_cd) =
            sign_hybrid_key_rotation(1980, caller, 0, &current, &next).expect("rotate");
        assert_eq!(rot_cd[0], crate::pqc::ML_DSA_SEL_ROTATE_HYBRID_KEY);
        assert!(
            current
                .verify_digest(rot_digest, &approval)
                .expect("verify approval")
        );
        assert!(
            next.verify_digest(rot_digest, &new_sig)
                .expect("verify new sig")
        );
    }

    #[test]
    fn local_slh_dsa_signer_and_calldata_roundtrip() {
        for param_set in [SlhDsaParamSet::Sha2_128f, SlhDsaParamSet::Shake128f] {
            let signer = LocalSlhDsaSigner::from_seed(param_set, [param_set.verify_selector(); 32])
                .expect("keygen");
            let digest = keccak256(b"diesis-rs-slh-dsa");
            let sig = signer.sign_digest(digest).expect("sign");
            assert!(signer.verify_digest(digest, &sig).expect("verify"));
            assert!(
                !signer
                    .verify_digest(keccak256(b"wrong"), &sig)
                    .expect("tampered")
            );

            let cd = encode_slh_dsa_verify_calldata(param_set, digest, &sig, signer.public_key())
                .expect("calldata");
            assert_eq!(cd[0], param_set.verify_selector());
            assert_eq!(
                cd.len(),
                1 + 32 + param_set.signature_len() + param_set.pubkey_len()
            );
        }
    }
}
