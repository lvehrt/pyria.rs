//! Software-side PCR and policy-digest math.
//!
//! This module lets build-time tooling (e.g. `pyria pcr sign`) *predict* the
//! PCR values a future boot will produce and pre-compute the TPM2 policy
//! digests those values yield, without ever touching a TPM. The math here is
//! defined by the TPM 2.0 spec (Part 3) and is deliberately hardware-free so
//! it can run inside a nix bootloader-install hook.
//!
//! Only the SHA-256 PCR bank is supported; it is the bank `pyria` enrolls
//! against everywhere else.

use sha2::{Digest, Sha256};

/// `TPM_ALG_SHA256`
pub const TPM_ALG_SHA256: u16 = 0x000B;
/// `TPM_CC_PolicyPCR`
pub const TPM_CC_POLICY_PCR: u32 = 0x0000_017F;
/// `TPM_CC_PolicyAuthorize`
pub const TPM_CC_POLICY_AUTHORIZE: u32 = 0x0000_016A;

/// A single SHA-256 PCR (or policy digest) value.
pub type PcrValue = [u8; 32];
/// The reset value of a PCR: all zeroes.
pub const PCR_INITIAL: PcrValue = [0u8; 32];

/// One PCR extend step: `new = SHA256(old || measurement_digest)`.
pub fn extend(pcr: &PcrValue, measurement_digest: &[u8; 32]) -> PcrValue {
  let mut hasher = Sha256::new();
  hasher.update(pcr);
  hasher.update(measurement_digest);
  hasher.finalize().into()
}

/// Measure a blob into a PCR the way measured-boot components do:
/// `extend(pcr, SHA256(data))`.
pub fn measure(pcr: &PcrValue, data: &[u8]) -> PcrValue {
  let digest: [u8; 32] = Sha256::digest(data).into();
  extend(pcr, &digest)
}

/// Predict a PCR from its reset value across an ordered sequence of measured
/// blobs. For PCR 11 of a UKI generation this is the stub-measured PE
/// sections in measurement order, followed by the boot-phase strings (e.g.
/// `"enter-initrd"`) that have been extended by the time the value is
/// checked.
pub fn predict<I, B>(measurements: I) -> PcrValue
where
  I: IntoIterator<Item = B>,
  B: AsRef<[u8]>,
{
  let mut pcr = PCR_INITIAL;
  for m in measurements {
    pcr = measure(&pcr, m.as_ref());
  }
  pcr
}

/// The `pcrDigest` used by `TPM2_PolicyPCR`: the SHA-256 of the selected PCR
/// values concatenated in ascending slot order. Callers must pass `values`
/// in ascending slot order to match.
pub fn composite_digest(values: &[PcrValue]) -> [u8; 32] {
  let mut hasher = Sha256::new();
  for value in values {
    hasher.update(value);
  }
  hasher.finalize().into()
}

/// Marshal a `TPML_PCR_SELECTION` holding a single SHA-256 bank selection of
/// `slots` (PCR indices 0..=23), as hashed into policy digests.
pub fn marshal_sha256_selection(slots: &[u8]) -> Vec<u8> {
  let mut bitmap = [0u8; 3];
  for slot in slots {
    debug_assert!(*slot < 24, "pcr slot out of range");
    bitmap[usize::from(*slot) / 8] |= 1 << (*slot % 8);
  }
  let mut out = Vec::with_capacity(4 + 2 + 1 + 3);
  out.extend_from_slice(&1u32.to_be_bytes()); // count
  out.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes()); // hash alg
  out.push(3); // sizeofSelect
  out.extend_from_slice(&bitmap);
  out
}

/// The digest update performed by `TPM2_PolicyPCR`:
/// `new = SHA256(old || TPM_CC_PolicyPCR || TPML_PCR_SELECTION || pcrDigest)`.
///
/// `slots` may be in any order; `pcr_composite` must be [composite_digest]
/// over the same slots' values in ascending slot order.
pub fn policy_pcr(policy: &[u8; 32], slots: &[u8], pcr_composite: &[u8; 32]) -> [u8; 32] {
  let mut sorted = slots.to_vec();
  sorted.sort_unstable();
  let mut hasher = Sha256::new();
  hasher.update(policy);
  hasher.update(TPM_CC_POLICY_PCR.to_be_bytes());
  hasher.update(marshal_sha256_selection(&sorted));
  hasher.update(pcr_composite);
  hasher.finalize().into()
}

/// The digest produced by `TPM2_PolicyAuthorize`. It *replaces* (not extends)
/// the session digest after the TPM verifies the signature over the approved
/// policy: `new = SHA256(0..0 || TPM_CC_PolicyAuthorize || keyName || policyRef)`.
///
/// `key_name` is the TPM name of the loaded verification key; `policy_ref`
/// is usually empty.
pub fn policy_authorize(key_name: &[u8], policy_ref: &[u8]) -> [u8; 32] {
  let mut hasher = Sha256::new();
  hasher.update(PCR_INITIAL);
  hasher.update(TPM_CC_POLICY_AUTHORIZE.to_be_bytes());
  hasher.update(key_name);
  hasher.update(policy_ref);
  hasher.finalize().into()
}
