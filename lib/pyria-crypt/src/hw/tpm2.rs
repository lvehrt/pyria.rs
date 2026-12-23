//! TPM2-backed [HwHmac] and [HwSeal] implementations.
//!
//! Follows the flow described in `docs/crypto/hybrid-enrollment.md`:
//! a deterministic primary key is recreated from a pyria-unique template on
//! every use, and a permanent HMAC key is created under it, bound via its
//! auth policy to the selected PCRs. The HMAC key never leaves the chip; the
//! key blob stored on the boot partition only lets the TPM reconstruct it.
//! HMAC and unseal operations only succeed while the PCRs satisfy the policy.

use std::sync::Mutex;

use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use tss_esapi::{
  Context, TctiNameConf,
  attributes::{ObjectAttributesBuilder, SessionAttributesBuilder},
  constants::SessionType,
  handles::{KeyHandle, SessionHandle},
  interface_types::{
    algorithm::{HashingAlgorithm, PublicAlgorithm},
    ecc::EccCurve,
    resource_handles::Hierarchy,
    session_handles::{AuthSession, PolicySession},
  },
  structures::{
    Digest, EccParameter, EccPoint, KeyedHashScheme, MaxBuffer, PcrSelectionList,
    PcrSelectionListBuilder, PcrSlot, Private, Public, PublicBuilder, PublicEccParametersBuilder,
    PublicKeyedHashParameters, SensitiveData, SymmetricDefinition, SymmetricDefinitionObject,
  },
  traits::{Marshall, UnMarshall},
};

use super::crypto::{HwHmac, HwSeal};
use crate::error::PyriaCryptError;

/// Seeds the deterministic primary key template. Fixed constant; changing it
/// changes every derived key, so it must remain consistent across versions.
pub const TPM2_PRIMARY_UNIQUE: &str = "pyria:tpm2:primary:v1";
/// The constant HMAC'd to derive pyria's hardware-backed salt.
pub const TPM2_SALT_CONSTANT: &str = "pyria:tpm2:salt:v1";
/// Default PCR selection: secure boot state (7) and the UKI measurement (11).
pub const DEFAULT_PCR_SLOTS: &[u8] = &[7, 11];

/// Everything the TPM needs handed back to reconstruct the enrolled HMAC key.
/// Not secret (the private part is TPM-encrypted), but integrity matters:
/// store it on the boot partition alongside the LUKS header.
#[derive(Serialize, Deserialize, Clone)]
pub struct Tpm2KeyBlob {
  pub version: u32,
  pub public: Vec<u8>,
  pub private: Vec<u8>,
  pub policy_digest: Vec<u8>,
  pub pcr_slots: Vec<u8>,
  /// TPM name of the storage primary the key was created under. Checked on
  /// every use so a bus interposer can't substitute its own primary and
  /// read the salted session's secrets. `None` only for blobs written before
  /// this field existed; those skip the check.
  #[serde(default)]
  pub primary_name: Option<Vec<u8>>,
}

/// A sealed-data blob produced by [HwSeal::seal].
#[derive(Serialize, Deserialize)]
struct Tpm2SealedBlob {
  version: u32,
  public: Vec<u8>,
  private: Vec<u8>,
}

pub struct Tpm2Crypt {
  context: Mutex<Context>,
  key: KeyHandle,
  pcr_selection: PcrSelectionList,
  policy_digest: Digest,
  primary_name: Option<Vec<u8>>,
}

fn hw_err(reason: String) -> anyhow::Error {
  anyhow!(PyriaCryptError::HardwareFailed { reason })
}

fn open_context() -> Result<Context> {
  let tcti = match TctiNameConf::from_environment_variable() {
    Ok(tcti) => tcti,
    // prefer the kernel's resource manager, like systemd does: /dev/tpm0 is
    // exclusive, so talking to it directly fights every other TPM user
    Err(_) if std::path::Path::new("/dev/tpmrm0").exists() => TctiNameConf::Device(
      "/dev/tpmrm0"
        .parse()
        .map_err(|e| hw_err(format!("TPM2 tcti: {e}")))?,
    ),
    Err(_) => TctiNameConf::Device(Default::default()),
  };
  Context::new(tcti).map_err(|e| hw_err(format!("TPM2 context: {e}")))
}

fn pcr_slot(slot: u8) -> Result<PcrSlot> {
  use PcrSlot::*;
  Ok(match slot {
    0 => Slot0,
    1 => Slot1,
    2 => Slot2,
    3 => Slot3,
    4 => Slot4,
    5 => Slot5,
    6 => Slot6,
    7 => Slot7,
    8 => Slot8,
    9 => Slot9,
    10 => Slot10,
    11 => Slot11,
    12 => Slot12,
    13 => Slot13,
    14 => Slot14,
    15 => Slot15,
    16 => Slot16,
    17 => Slot17,
    18 => Slot18,
    19 => Slot19,
    20 => Slot20,
    21 => Slot21,
    22 => Slot22,
    23 => Slot23,
    other => return Err(hw_err(format!("PCR slot {other} out of range"))),
  })
}

fn pcr_selection(slots: &[u8]) -> Result<PcrSelectionList> {
  let mut sorted = slots.to_vec();
  sorted.sort_unstable();
  sorted.dedup();
  let slots = sorted
    .iter()
    .map(|s| pcr_slot(*s))
    .collect::<Result<Vec<_>>>()?;
  PcrSelectionListBuilder::new()
    .with_selection(HashingAlgorithm::Sha256, &slots)
    .build()
    .map_err(|e| hw_err(format!("PCR selection: {e}")))
}

/// Recreate pyria's deterministic ECC storage primary in the owner hierarchy.
fn create_primary(ctx: &mut Context) -> Result<KeyHandle> {
  let unique: [u8; 32] = Sha256::digest(TPM2_PRIMARY_UNIQUE.as_bytes()).into();
  let attributes = ObjectAttributesBuilder::new()
    .with_fixed_tpm(true)
    .with_fixed_parent(true)
    .with_sensitive_data_origin(true)
    .with_user_with_auth(true)
    .with_restricted(true)
    .with_decrypt(true)
    .build()?;
  let public = PublicBuilder::new()
    .with_public_algorithm(PublicAlgorithm::Ecc)
    .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
    .with_object_attributes(attributes)
    .with_ecc_parameters(
      PublicEccParametersBuilder::new_restricted_decryption_key(
        SymmetricDefinitionObject::AES_128_CFB,
        EccCurve::NistP256,
      )
      .build()?,
    )
    .with_ecc_unique_identifier(EccPoint::new(
      EccParameter::try_from(unique.as_slice())?,
      EccParameter::default(),
    ))
    .build()?;
  let primary = ctx
    .execute_with_nullauth_session(|ctx| {
      ctx.create_primary(Hierarchy::Owner, public, None, None, None, None)
    })
    .map_err(|e| hw_err(format!("TPM2 create_primary: {e}")))?;
  Ok(primary.key_handle)
}

fn object_name(ctx: &mut Context, handle: KeyHandle) -> Result<Vec<u8>> {
  ctx
    .tr_get_name(handle.into())
    .map(|name| name.value().to_vec())
    .map_err(|e| hw_err(format!("TPM2 tr_get_name: {e}")))
}

/// Recreate the primary and, when a name was pinned at enrollment, refuse to
/// continue if the TPM handed back a different key.
fn checked_primary(ctx: &mut Context, expected: Option<&[u8]>) -> Result<KeyHandle> {
  let primary = create_primary(ctx)?;
  if let Some(expected) = expected {
    let actual = object_name(ctx, primary)?;
    if actual != expected {
      let _ = ctx.flush_context(primary.into());
      return Err(hw_err(String::from(
        "TPM2 storage primary does not match the enrolled one (different TPM, cleared owner hierarchy, or an interposer)",
      )));
    }
  }
  Ok(primary)
}

/// SHA256 of the current values of the selected PCRs, ascending slot order;
/// the `pcrDigest` input of `TPM2_PolicyPCR`.
/// The current values of `slots` (sorted, deduplicated), in ascending order.
fn read_pcr_values(ctx: &mut Context, slots: &[u8]) -> Result<Vec<(u8, [u8; 32])>> {
  let mut sorted = slots.to_vec();
  sorted.sort_unstable();
  sorted.dedup();
  let selection = pcr_selection(&sorted)?;
  let (_, read, digests) = ctx
    .pcr_read(selection.clone())
    .map_err(|e| hw_err(format!("TPM2 pcr_read: {e}")))?;
  // the TPM may return fewer PCRs than asked for (unallocated bank, or the
  // per-call limit); a short read would silently bind to the wrong set
  if read != selection || digests.value().len() != sorted.len() {
    return Err(hw_err(String::from(
      "TPM2 pcr_read returned a different selection than requested",
    )));
  }
  sorted
    .iter()
    .zip(digests.value())
    .map(|(slot, digest)| {
      let value: [u8; 32] = digest
        .as_slice()
        .try_into()
        .map_err(|_| hw_err(format!("PCR {slot} is not a SHA-256 value")))?;
      Ok((*slot, value))
    })
    .collect()
}

/// Start a session salted with `salt_key` (pyria's storage primary). The
/// salt is encrypted to that key, so someone sniffing the TPM bus can't
/// derive the session key, and the parameter encryption the session turns
/// on actually hides the secrets crossing the bus. An unsalted, unbound
/// session derives its key from the nonces alone, which are sent in clear.
fn start_salted_session(
  ctx: &mut Context,
  session_type: SessionType,
  salt_key: KeyHandle,
) -> Result<AuthSession> {
  let session = ctx
    .start_auth_session(
      Some(salt_key),
      None,
      None,
      session_type,
      SymmetricDefinition::AES_128_CFB,
      HashingAlgorithm::Sha256,
    )
    .map_err(|e| hw_err(format!("TPM2 session: {e}")))?
    .ok_or_else(|| hw_err(String::from("TPM2 returned no session")))?;
  let (decrypt, response) = SessionAttributesBuilder::new()
    .with_decrypt(true)
    .with_encrypt(true)
    .build();
  ctx
    .tr_sess_set_attributes(session, decrypt, response)
    .map_err(|e| hw_err(format!("TPM2 session attributes: {e}")))?;
  Ok(session)
}

/// Trial sessions only compute a digest; nothing secret crosses the bus.
fn start_trial_session(ctx: &mut Context) -> Result<AuthSession> {
  ctx
    .start_auth_session(
      None,
      None,
      None,
      SessionType::Trial,
      SymmetricDefinition::Null,
      HashingAlgorithm::Sha256,
    )
    .map_err(|e| hw_err(format!("TPM2 session: {e}")))?
    .ok_or_else(|| hw_err(String::from("TPM2 returned no session")))
}

/// Run `TPM2_PolicyPCR` against a session. An empty `pcr_digest` tells the
/// TPM to use the *current* PCR values (the unlock path); an explicit digest
/// pins the policy to specific values (the enrollment path).
fn apply_policy_pcr(
  ctx: &mut Context,
  session: AuthSession,
  pcr_digest: Digest,
  selection: PcrSelectionList,
) -> Result<()> {
  let policy_session =
    PolicySession::try_from(session).map_err(|e| hw_err(format!("TPM2 policy session: {e}")))?;
  ctx
    .policy_pcr(policy_session, pcr_digest, selection)
    .map_err(|e| hw_err(format!("TPM2 policy_pcr: {e}")))
}

fn flush_session(ctx: &mut Context, session: AuthSession) {
  let _ = ctx.flush_context(SessionHandle::from(session).into());
}

impl Tpm2Crypt {
  /// Whether a TPM2 device is reachable at all.
  pub fn is_available() -> bool {
    open_context().is_ok()
  }

  /// Enroll a new permanent HMAC key bound to the *current* values of
  /// `pcr_slots`, and return it alongside the blob that must be persisted to
  /// reopen it on later boots.
  pub fn enroll(pcr_slots: &[u8]) -> Result<(Self, Tpm2KeyBlob)> {
    Self::enroll_expecting(pcr_slots, &[])
  }

  /// Like [Tpm2Crypt::enroll], but binds some slots to an *expected* value
  /// instead of their current one. The main use is PCR 15 = all zeroes:
  /// with `tpm2-measure-pcr=yes`, systemd-cryptsetup extends PCR 15 as soon
  /// as any volume is unlocked, so a key that requires PCR 15 to still be
  /// zero can't be used after an attacker-controlled volume was unlocked
  /// first. Enrollment usually runs after boot, when PCR 15 is no longer
  /// zero, hence the override. Every slot in `expected` must also be in
  /// `pcr_slots`.
  pub fn enroll_expecting(
    pcr_slots: &[u8],
    expected: &[(u8, [u8; 32])],
  ) -> Result<(Self, Tpm2KeyBlob)> {
    Self::enroll_inner(pcr_slots, expected, None)
  }

  /// Enroll an HMAC key that pyria generates (instead of the TPM), so the
  /// enrolling process can compute the HMAC once in software without
  /// satisfying the policy. That's what makes binding to *future* PCR
  /// values usable: after boot, PCR 15 is no longer zero, so a TPM-generated
  /// key bound to PCR 15 = 0 couldn't be used to compute the keyslot key at
  /// enrollment time. The software copy is zeroized on drop; afterwards
  /// only the TPM (under the policy) can compute the HMAC.
  pub fn enroll_imported(
    pcr_slots: &[u8],
    expected: &[(u8, [u8; 32])],
  ) -> Result<(SoftwareHmac, Tpm2KeyBlob)> {
    let mut key = Zeroizing::new([0u8; 32]);
    {
      use std::io::Read;
      std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(key.as_mut_slice()))
        .map_err(|e| hw_err(format!("reading /dev/urandom: {e}")))?;
    }
    let (_, blob) = Self::enroll_inner(pcr_slots, expected, Some(&key))?;
    Ok((SoftwareHmac { key }, blob))
  }

  fn enroll_inner(
    pcr_slots: &[u8],
    expected: &[(u8, [u8; 32])],
    imported: Option<&[u8; 32]>,
  ) -> Result<(Self, Tpm2KeyBlob)> {
    if let Some((slot, _)) = expected.iter().find(|(slot, _)| !pcr_slots.contains(slot)) {
      return Err(hw_err(format!(
        "expected value given for PCR {slot}, which isn't selected"
      )));
    }
    let mut ctx = open_context()?;
    let selection = pcr_selection(pcr_slots)?;

    // trial session: compute the policy digest the bound PCR values produce
    let values: Vec<[u8; 32]> = read_pcr_values(&mut ctx, pcr_slots)?
      .into_iter()
      .map(|(slot, current)| {
        expected
          .iter()
          .find(|(s, _)| *s == slot)
          .map(|(_, v)| *v)
          .unwrap_or(current)
      })
      .collect();
    let pcr_digest = Digest::try_from(crate::pcr::composite_digest(&values).to_vec())
      .map_err(|e| hw_err(format!("PCR composite: {e}")))?;
    let trial = start_trial_session(&mut ctx)?;
    apply_policy_pcr(&mut ctx, trial, pcr_digest, selection.clone())?;
    let policy_digest = {
      let policy_session =
        PolicySession::try_from(trial).map_err(|e| hw_err(format!("TPM2 policy session: {e}")))?;
      let digest = ctx
        .policy_get_digest(policy_session)
        .map_err(|e| hw_err(format!("TPM2 policy_get_digest: {e}")));
      flush_session(&mut ctx, trial);
      digest?
    };

    // the permanent HMAC key: policy-gated (no password auth), unable to
    // leave the TPM, usable only for signing/HMAC
    let attributes = ObjectAttributesBuilder::new()
      .with_fixed_tpm(true)
      .with_fixed_parent(true)
      .with_sensitive_data_origin(imported.is_none())
      .with_user_with_auth(false)
      .with_sign_encrypt(true)
      .build()?;
    let public = PublicBuilder::new()
      .with_public_algorithm(PublicAlgorithm::KeyedHash)
      .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
      .with_object_attributes(attributes)
      .with_auth_policy(policy_digest.clone())
      .with_keyed_hash_parameters(PublicKeyedHashParameters::new(
        KeyedHashScheme::HMAC_SHA_256,
      ))
      .with_keyed_hash_unique_identifier(Digest::default())
      .build()?;

    let primary = create_primary(&mut ctx)?;
    let primary_name = object_name(&mut ctx, primary)?;
    let created = match imported {
      None => ctx
        .execute_with_nullauth_session(|ctx| ctx.create(primary, public, None, None, None, None))
        .map_err(|e| hw_err(format!("TPM2 create: {e}"))),
      Some(key) => {
        let sensitive = SensitiveData::try_from(key.to_vec())
          .map_err(|e| hw_err(format!("TPM2 import key: {e}")))?;
        // salted session, so the key is encrypted on its way to the chip
        start_salted_session(&mut ctx, SessionType::Hmac, primary).and_then(|session| {
          let created = ctx
            .execute_with_session(Some(session), |ctx| {
              ctx.create(primary, public, None, Some(sensitive), None, None)
            })
            .map_err(|e| hw_err(format!("TPM2 create: {e}")));
          flush_session(&mut ctx, session);
          created
        })
      }
    };
    let created = match created {
      Ok(created) => created,
      Err(e) => {
        let _ = ctx.flush_context(primary.into());
        return Err(e);
      }
    };
    let key = ctx
      .execute_with_nullauth_session(|ctx| {
        ctx.load(
          primary,
          created.out_private.clone(),
          created.out_public.clone(),
        )
      })
      .map_err(|e| hw_err(format!("TPM2 load: {e}")))?;
    let _ = ctx.flush_context(primary.into());

    let blob = Tpm2KeyBlob {
      version: 1,
      public: created
        .out_public
        .marshall()
        .map_err(|e| hw_err(format!("TPM2 marshall: {e}")))?,
      private: created.out_private.to_vec(),
      policy_digest: policy_digest.to_vec(),
      pcr_slots: pcr_slots.to_vec(),
      primary_name: Some(primary_name.clone()),
    };
    Ok((
      Self {
        context: Mutex::new(ctx),
        key,
        pcr_selection: selection,
        policy_digest,
        primary_name: Some(primary_name),
      },
      blob,
    ))
  }

  /// Reopen a previously enrolled HMAC key from its persisted blob.
  pub fn open(blob: &Tpm2KeyBlob) -> Result<Self> {
    if blob.version != 1 {
      return Err(hw_err(format!(
        "unsupported TPM2 key blob version {}",
        blob.version
      )));
    }
    let mut ctx = open_context()?;
    let selection = pcr_selection(&blob.pcr_slots)?;
    let public =
      Public::unmarshall(&blob.public).map_err(|e| hw_err(format!("TPM2 unmarshall: {e}")))?;
    let private = Private::try_from(blob.private.clone())
      .map_err(|e| hw_err(format!("TPM2 private blob: {e}")))?;
    let policy_digest = Digest::try_from(blob.policy_digest.clone())
      .map_err(|e| hw_err(format!("TPM2 policy digest: {e}")))?;

    let primary = checked_primary(&mut ctx, blob.primary_name.as_deref())?;
    let key = ctx
      .execute_with_nullauth_session(|ctx| ctx.load(primary, private, public))
      .map_err(|e| hw_err(format!("TPM2 load: {e}")));
    let _ = ctx.flush_context(primary.into());
    let key = key?;

    Ok(Self {
      context: Mutex::new(ctx),
      key,
      pcr_selection: selection,
      policy_digest,
      primary_name: blob.primary_name.clone(),
    })
  }

  /// Whether the PCRs satisfy the enrolled policy *right now*, checked
  /// without using the key: the TPM computes `PolicyPCR` over its current
  /// PCR values in a throwaway policy session, and the resulting digest is
  /// compared with the one the key was created under. Lets callers pick a
  /// usable slot (or skip straight to another factor) before asking anyone
  /// for a passphrase. Nothing secret crosses the bus, so the session is
  /// unsalted.
  pub fn policy_satisfied(&self) -> Result<bool> {
    let mut ctx = self.lock();
    let session = ctx
      .start_auth_session(
        None,
        None,
        None,
        SessionType::Policy,
        SymmetricDefinition::Null,
        HashingAlgorithm::Sha256,
      )
      .map_err(|e| hw_err(format!("TPM2 session: {e}")))?
      .ok_or_else(|| hw_err(String::from("TPM2 returned no session")))?;
    let digest = apply_policy_pcr(
      &mut ctx,
      session,
      Digest::default(),
      self.pcr_selection.clone(),
    )
    .and_then(|_| {
      let policy_session = PolicySession::try_from(session)
        .map_err(|e| hw_err(format!("TPM2 policy session: {e}")))?;
      ctx
        .policy_get_digest(policy_session)
        .map_err(|e| hw_err(format!("TPM2 policy_get_digest: {e}")))
    });
    flush_session(&mut ctx, session);
    Ok(digest?.as_slice() == self.policy_digest.as_slice())
  }

  /// Derive pyria's hardware-backed salt: `HMAC(key, TPM2_SALT_CONSTANT)`.
  /// Only succeeds while the PCRs satisfy the enrolled policy.
  pub fn salt(&self) -> Result<Zeroizing<[u8; 32]>> {
    self.hmac(Zeroizing::new(TPM2_SALT_CONSTANT.as_bytes().to_vec()))
  }

  fn lock(&self) -> std::sync::MutexGuard<'_, Context> {
    match self.context.lock() {
      Ok(guard) => guard,
      Err(poisoned) => poisoned.into_inner(),
    }
  }
}

/// A software HMAC-SHA256 holding the key that [Tpm2Crypt::enroll_imported]
/// put into the TPM. Produces the same output as the TPM would. Exists only
/// for the duration of an enrollment.
pub struct SoftwareHmac {
  key: Zeroizing<[u8; 32]>,
}

impl HwHmac for SoftwareHmac {
  fn hmac(&self, data: Zeroizing<Vec<u8>>) -> Result<Zeroizing<[u8; 32]>> {
    use hmac::{KeyInit, Mac};
    let mut mac = hmac::Hmac::<Sha256>::new_from_slice(self.key.as_slice())
      .map_err(|e| anyhow!("hmac key: {e}"))?;
    mac.update(&data);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&mac.finalize().into_bytes());
    Ok(out)
  }
}

impl HwHmac for Tpm2Crypt {
  fn hmac(&self, data: Zeroizing<Vec<u8>>) -> Result<Zeroizing<[u8; 32]>> {
    let mut ctx = self.lock();
    let buffer =
      MaxBuffer::try_from(data.to_vec()).map_err(|e| hw_err(format!("TPM2 HMAC input: {e}")))?;

    let primary = checked_primary(&mut ctx, self.primary_name.as_deref())?;
    let session = start_salted_session(&mut ctx, SessionType::Policy, primary);
    let _ = ctx.flush_context(primary.into());
    let session = session?;
    // empty digest: satisfy the policy with whatever the PCRs hold right now
    let result = apply_policy_pcr(
      &mut ctx,
      session,
      Digest::default(),
      self.pcr_selection.clone(),
    )
    .and_then(|_| {
      ctx
        .execute_with_session(Some(session), |ctx| {
          ctx.hmac(self.key.into(), buffer, HashingAlgorithm::Sha256)
        })
        .map_err(|e| hw_err(format!("TPM2 hmac: {e}")))
    });
    flush_session(&mut ctx, session);

    let digest = result?;
    if digest.len() != 32 {
      return Err(hw_err(format!(
        "TPM2 HMAC returned {} bytes, expected 32",
        digest.len()
      )));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(digest.as_slice());
    Ok(out)
  }
}

impl HwSeal for Tpm2Crypt {
  /// Seal up to 128 bytes under the same PCR policy as the HMAC key. The
  /// returned blob is TPM-bound: it can only be unsealed by this TPM while
  /// the PCRs satisfy the policy.
  fn seal(&self, data: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>> {
    let mut ctx = self.lock();
    let sensitive = SensitiveData::try_from(data.to_vec())
      .map_err(|e| hw_err(format!("TPM2 seal input: {e}")))?;

    let attributes = ObjectAttributesBuilder::new()
      .with_fixed_tpm(true)
      .with_fixed_parent(true)
      .with_user_with_auth(false)
      .build()?;
    let public = PublicBuilder::new()
      .with_public_algorithm(PublicAlgorithm::KeyedHash)
      .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
      .with_object_attributes(attributes)
      .with_auth_policy(self.policy_digest.clone())
      .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
      .with_keyed_hash_unique_identifier(Digest::default())
      .build()?;

    let primary = checked_primary(&mut ctx, self.primary_name.as_deref())?;
    // salted hmac session: TPM2_Create's first parameter (the sensitive
    // data) is encrypted on its way to the chip
    let created = start_salted_session(&mut ctx, SessionType::Hmac, primary).and_then(|session| {
      let created = ctx
        .execute_with_session(Some(session), |ctx| {
          ctx.create(primary, public, None, Some(sensitive), None, None)
        })
        .map_err(|e| hw_err(format!("TPM2 seal: {e}")));
      flush_session(&mut ctx, session);
      created
    });
    let _ = ctx.flush_context(primary.into());
    let created = created?;

    let blob = Tpm2SealedBlob {
      version: 1,
      public: created
        .out_public
        .marshall()
        .map_err(|e| hw_err(format!("TPM2 marshall: {e}")))?,
      private: created.out_private.to_vec(),
    };
    Ok(Zeroizing::new(serde_json::to_vec(&blob)?))
  }

  fn unseal(&self, data: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>> {
    let blob: Tpm2SealedBlob = serde_json::from_slice(&data)?;
    if blob.version != 1 {
      return Err(hw_err(format!(
        "unsupported TPM2 sealed blob version {}",
        blob.version
      )));
    }
    let mut ctx = self.lock();
    let public =
      Public::unmarshall(&blob.public).map_err(|e| hw_err(format!("TPM2 unmarshall: {e}")))?;
    let private = Private::try_from(blob.private.clone())
      .map_err(|e| hw_err(format!("TPM2 private blob: {e}")))?;

    let primary = checked_primary(&mut ctx, self.primary_name.as_deref())?;
    let object = ctx
      .execute_with_nullauth_session(|ctx| ctx.load(primary, private, public))
      .map_err(|e| hw_err(format!("TPM2 load: {e}")));
    let object = match object {
      Ok(object) => object,
      Err(e) => {
        let _ = ctx.flush_context(primary.into());
        return Err(e);
      }
    };

    let session = start_salted_session(&mut ctx, SessionType::Policy, primary);
    let _ = ctx.flush_context(primary.into());
    let session = match session {
      Ok(session) => session,
      Err(e) => {
        let _ = ctx.flush_context(object.into());
        return Err(e);
      }
    };
    let result = apply_policy_pcr(
      &mut ctx,
      session,
      Digest::default(),
      self.pcr_selection.clone(),
    )
    .and_then(|_| {
      ctx
        .execute_with_session(Some(session), |ctx| ctx.unseal(object.into()))
        .map_err(|e| hw_err(format!("TPM2 unseal: {e}")))
    });
    flush_session(&mut ctx, session);
    let _ = ctx.flush_context(object.into());

    Ok(Zeroizing::new(result?.to_vec()))
  }
}
