//! Deriving and checking a pyria keyslot key in-process, without the token
//! plugin. This is what `pyria luks key-file` builds on: `systemd-cryptsetup`
//! disables token plugins whenever `tpm2-measure-pcr=yes` is set (it can't
//! measure a volume key a plugin produced), so the key is derived here and
//! handed over as a key file instead.
//!
//! The caller drives the conversation (which slot, when to ask for what);
//! this module only answers "is this slot usable right now?" and "does this
//! passphrase + hardware open it?".

use std::{path::Path, sync::Arc};

use libcryptsetup_rs::consts::flags::CryptActivate;
use pyria_crypt::hw::{
  crypto::HwHmac,
  fido2::{Fido2Credential, Fido2Failure},
  tpm2::{Tpm2Crypt, Tpm2KeyBlob},
};
use zeroize::Zeroizing;

use crate::{
  enroll::{Slot, device},
  recipe::{KEY_LEN, derive_keyslot_key},
  token::FactorKind,
};

/// Why a derivation failed, so callers can tell "ask again" from "try the
/// next factor" from "give up".
#[derive(Debug, thiserror::Error)]
pub enum DeriveError {
  #[error("the passphrase does not open the pyria keyslot")]
  WrongPassphrase,
  #[error("the TPM2 factor is unavailable or its policy is not satisfied: {0:#}")]
  Hardware(anyhow::Error),
  #[error("{0}")]
  Fido2(Fido2Failure),
  #[error(transparent)]
  Other(#[from] anyhow::Error),
}

/// Open the TPM2 key of `slot` and check, without using it, that the PCRs
/// satisfy its policy right now. `Err(Hardware)` means this slot can't open
/// on this boot (no TPM, a different or cleared TPM, or a changed boot
/// state): move on to another factor without asking for the passphrase.
pub fn open_tpm2(slot: &Slot) -> Result<Tpm2Crypt, DeriveError> {
  let factor = slot
    .token
    .tpm2
    .as_ref()
    .ok_or_else(|| anyhow::anyhow!("token {} has no TPM2 factor", slot.token_id))?;
  let tpm = Tpm2Crypt::open(&Tpm2KeyBlob::from(factor)).map_err(DeriveError::Hardware)?;
  if !tpm.policy_satisfied().map_err(DeriveError::Hardware)? {
    return Err(DeriveError::Hardware(anyhow::anyhow!(
      "PCRs {:?} no longer match the values the slot was enrolled against",
      factor.pcrs
    )));
  }
  Ok(tpm)
}

/// The FIDO2 credential of `slot`, if it has one.
pub fn fido2_credential(slot: &Slot) -> Option<Fido2Credential> {
  slot.token.fido2.as_ref().map(Fido2Credential::from)
}

/// Derive the key for `slot` from `passphrase` and its hardware (`hw`:
/// `None` exactly for a passphrase-only slot), and check that it opens the
/// keyslot before returning it.
pub fn derive_verified(
  data: &Path,
  header: Option<&Path>,
  slot: &Slot,
  passphrase: &[u8],
  hw: Option<Arc<dyn HwHmac>>,
) -> Result<Zeroizing<[u8; KEY_LEN]>, DeriveError> {
  let kind = slot.token.factor();
  let key = derive_keyslot_key(&slot.token, passphrase, hw).map_err(|e| {
    match e.downcast::<Fido2Failure>() {
      Ok(f) => DeriveError::Fido2(f),
      // with valid inputs, the TPM refusing its policy is what's left
      Err(e) if kind == FactorKind::Tpm2 => DeriveError::Hardware(e),
      Err(e) => DeriveError::Other(e),
    }
  })?;
  device(data, header)?
    .activate_handle()
    .activate_by_passphrase(
      None,
      Some(slot.keyslot),
      key.as_slice(),
      CryptActivate::empty(),
    )
    .map_err(|_| DeriveError::WrongPassphrase)?;
  Ok(key)
}
