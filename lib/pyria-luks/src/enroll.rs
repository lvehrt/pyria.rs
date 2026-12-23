//! Enrollment, listing and removal of pyria keyslots on a real LUKS2
//! header. Unlocking lives in [crate::unlock].

use std::{io::Read, path::Path, sync::Arc};

use libcryptsetup_rs::{
  CryptDevice, CryptInit, CryptPbkdfType, Either, LibcryptErr,
  consts::{
    flags::{CryptActivate, CryptPbkdf},
    vals::{CryptKdf, EncryptionFormat},
  },
};
use pyria_crypt::hw::{
  crypto::HwHmac,
  fido2::{self, Fido2Crypt, Fido2Device},
  tpm2::Tpm2Crypt,
};
use zeroize::Zeroizing;

use crate::{
  recipe::derive_keyslot_key,
  token::{Argon2Params, Fido2Factor, PyriaToken, TOKEN_TYPE, Tpm2Factor},
};

/// A FIDO2 factor to enroll instead of TPM2.
#[derive(Clone)]
pub struct Fido2Enroll {
  /// hidraw path of the security key; `None` picks the only one plugged in
  pub device: Option<String>,
  /// the key's client PIN; `None` enrolls touch-only
  pub pin: Zeroizing<Option<String>>,
  pub rp_id: String,
}

impl std::fmt::Debug for Fido2Enroll {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("Fido2Enroll")
      .field("device", &self.device)
      .field("pin", &self.pin.as_ref().map(|_| "<redacted>"))
      .field("rp_id", &self.rp_id)
      .finish()
  }
}

/// Open the security key at `path`, or the only hmac-secret capable one
/// plugged in.
pub fn pick_fido2_device(path: Option<&str>) -> anyhow::Result<Fido2Device> {
  if let Some(path) = path {
    return Fido2Device::open(path);
  }
  let mut found: Vec<Fido2Device> = fido2::devices()
    .into_iter()
    .filter(|d| d.supports_hmac_secret())
    .collect();
  match found.len() {
    0 => anyhow::bail!("no FIDO2 security key with hmac-secret support is plugged in"),
    1 => Ok(found.remove(0)),
    _ => anyhow::bail!(
      "several FIDO2 security keys are plugged in ({}); pick one",
      found
        .iter()
        .map(|d| format!("{} {}", d.path(), d.product()))
        .collect::<Vec<_>>()
        .join(", ")
    ),
  }
}

/// What to enroll.
#[derive(Clone, Debug)]
pub struct EnrollOptions {
  /// PCRs to bind the TPM2 factor to; `None` enrolls without a TPM: with
  /// [EnrollOptions::fido2] set, that's a FIDO2 slot, otherwise it's only
  /// useful for testing (no stronger than a plain keyslot).
  pub tpm2_pcrs: Option<Vec<u8>>,
  /// If PCR 15 is selected, require it to be all zeroes at unlock (see
  /// [Tpm2Crypt::enroll_expecting]). Needs `tpm2-measure-pcr=yes` on every
  /// volume unlocked before this one.
  pub pcr15_must_be_zero: bool,
  /// Enroll a FIDO2 factor; needs `tpm2_pcrs: None`.
  pub fido2: Option<Fido2Enroll>,
  pub argon2: Argon2Params,
  /// Allow argon2 costs below [Argon2Params::MINIMUM] (tests only).
  pub allow_weak_argon2: bool,
}

impl Default for EnrollOptions {
  fn default() -> Self {
    Self {
      // secure boot state + "no volume unlocked yet"; PCR 11 is left out
      // because it changes with every kernel/initrd (see the report)
      tpm2_pcrs: Some(vec![7, 15]),
      pcr15_must_be_zero: true,
      fido2: None,
      argon2: Argon2Params::DEFAULT,
      allow_weak_argon2: false,
    }
  }
}

pub(crate) fn device(data: &Path, header: Option<&Path>) -> anyhow::Result<CryptDevice> {
  let mut dev = match header {
    Some(h) => CryptInit::init_with_data_device(Either::Right((h, data)))?,
    None => CryptInit::init(data)?,
  };
  dev
    .context_handle()
    .load::<()>(Some(EncryptionFormat::Luks2), None)
    .map_err(|e| anyhow::anyhow!("not a LUKS2 header: {e}"))?;
  Ok(dev)
}

fn random(len: usize) -> anyhow::Result<Vec<u8>> {
  let mut buf = vec![0u8; len];
  std::fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
  Ok(buf)
}

/// Add a pyria keyslot + token to an existing LUKS2 volume, authorizing with
/// an existing passphrase (e.g. the recovery passphrase). Returns
/// `(keyslot, token)`. The new keyslot is test-opened before returning.
///
/// A FIDO2 enrollment asks for two touches: one to create the credential,
/// one to compute the key.
pub fn enroll(
  data: &Path,
  header: Option<&Path>,
  existing_passphrase: &[u8],
  new_passphrase: &[u8],
  opts: &EnrollOptions,
) -> anyhow::Result<(u32, u32)> {
  anyhow::ensure!(
    opts.allow_weak_argon2 || opts.argon2.is_at_least_minimum(),
    "argon2 costs are below the minimum ({:?})",
    Argon2Params::MINIMUM
  );
  anyhow::ensure!(
    !new_passphrase.is_empty(),
    "the pyria passphrase must not be empty"
  );

  anyhow::ensure!(
    opts.tpm2_pcrs.is_none() || opts.fido2.is_none(),
    "a pyria keyslot has one hardware factor: TPM2 or FIDO2, not both"
  );
  // check the authorizing passphrase before asking the hardware for
  // anything (a FIDO2 enrollment would otherwise cost two touches first)
  device(data, header)?
    .activate_handle()
    .activate_by_passphrase(None, None, existing_passphrase, CryptActivate::empty())
    .map_err(|_| anyhow::anyhow!("the existing passphrase opens no keyslot"))?;

  let tpm = match &opts.tpm2_pcrs {
    Some(pcrs) => {
      let expected: Vec<(u8, [u8; 32])> = if opts.pcr15_must_be_zero && pcrs.contains(&15) {
        vec![(15, [0u8; 32])]
      } else {
        vec![]
      };
      // imported key: lets us compute the HMAC now even though the policy
      // (e.g. PCR 15 = 0) can only be satisfied on the next boot
      Some(Tpm2Crypt::enroll_imported(pcrs, &expected)?)
    }
    None => None,
  };
  let fido = match &opts.fido2 {
    Some(f) => {
      let device = pick_fido2_device(f.device.as_deref())?;
      Some(Fido2Crypt::enroll(device, f.pin.clone(), &f.rp_id)?)
    }
    None => None,
  };

  let mut token = PyriaToken {
    type_: TOKEN_TYPE.into(),
    keyslots: vec![],
    version: PyriaToken::VERSION,
    argon2_salt: random(32)?,
    argon2: opts.argon2,
    tpm2: tpm.as_ref().map(|(_, blob)| Tpm2Factor::from(blob)),
    fido2: fido.as_ref().map(|(_, cred)| Fido2Factor::from(cred)),
  };
  // placeholder so validate() passes before the slot exists
  token.keyslots = vec!["0".into()];
  // HwHmac isn't required to be thread-safe and nothing here is threaded;
  // a libfido2 handle is neither Send nor Sync
  #[allow(clippy::arc_with_non_send_sync)]
  let hw: Option<Arc<dyn HwHmac>> = match (tpm, fido) {
    (Some((soft, _)), None) => Some(Arc::new(soft)),
    (None, Some((crypt, _))) => Some(Arc::new(crypt)),
    _ => None,
  };
  let key = derive_keyslot_key(&token, new_passphrase, hw)?;

  let mut dev = device(data, header)?;
  // the input is a 64-byte uniformly random key: a slow KDF on top adds
  // nothing but boot time, so use the minimum, like systemd-cryptenroll
  dev.settings_handle().set_pbkdf_type(&CryptPbkdfType {
    type_: CryptKdf::Pbkdf2,
    hash: "sha512".into(),
    time_ms: 0,
    iterations: 1000,
    max_memory_kb: 0,
    parallel_threads: 0,
    flags: CryptPbkdf::NO_BENCHMARK,
  })?;
  let keyslot =
    dev
      .keyslot_handle()
      .add_by_passphrase(None, existing_passphrase, key.as_slice())?;

  token.keyslots = vec![keyslot.to_string()];
  let json = token.to_json()?;
  let token_id = match dev
    .token_handle()
    .json_set(libcryptsetup_rs::TokenInput::AddToken(&json))
  {
    Ok(id) => id,
    Err(e) => {
      let _ = dev.keyslot_handle().destroy(keyslot);
      return Err(anyhow::anyhow!(
        "writing the {TOKEN_TYPE} token failed: {e}"
      ));
    }
  };

  // prove the slot opens with exactly what we stored
  dev
    .activate_handle()
    .activate_by_passphrase(None, Some(keyslot), key.as_slice(), CryptActivate::empty())
    .map_err(|e| anyhow::anyhow!("enrolled keyslot {keyslot} does not open: {e}"))?;
  Ok((keyslot, token_id))
}

/// Activate `name` from the pyria token, going through libcryptsetup's
/// token-plugin loader exactly like systemd-cryptsetup does. Needs
/// `libcryptsetup-token-pyria-hybrid.so` on the library search path.
pub fn open_with_token(
  data: &Path,
  header: Option<&Path>,
  name: Option<&str>,
  passphrase: &[u8],
) -> anyhow::Result<u32> {
  let mut dev = device(data, header)?;
  let flags = CryptActivate::empty();
  dev
    .token_handle()
    .activate_by_token_pin::<()>(name, Some(TOKEN_TYPE), None, passphrase, None, flags)
    .map_err(|e: LibcryptErr| anyhow::anyhow!("token unlock failed: {e}"))
}

/// A pyria keyslot on a device: its token and the keyslot it opens.
#[derive(Clone, Debug)]
pub struct Slot {
  pub token_id: u32,
  pub keyslot: u32,
  pub token: PyriaToken,
}

/// Every LUKS2 token on a device that claims to be a pyria token.
#[derive(Debug, Default)]
pub struct SlotScan {
  /// valid pyria tokens, by token id
  pub slots: Vec<Slot>,
  /// `pyria-hybrid` tokens that don't parse or validate: `(token id, why)`
  pub invalid: Vec<(u32, String)>,
  /// every active keyslot, pyria or not
  pub active_keyslots: Vec<u32>,
}

impl SlotScan {
  /// Active keyslots no pyria token points at (plain passphrases,
  /// systemd-cryptenroll slots, …).
  pub fn other_keyslots(&self) -> Vec<u32> {
    self
      .active_keyslots
      .iter()
      .copied()
      .filter(|k| !self.slots.iter().any(|s| s.keyslot == *k))
      .collect()
  }
}

pub(crate) fn scan_device(dev: &mut CryptDevice) -> SlotScan {
  use libcryptsetup_rs::consts::vals::KeyslotInfo;
  let mut scan = SlotScan::default();
  // LUKS2 has at most 32 keyslots and 32 token slots
  for id in 0..32 {
    if matches!(
      dev.keyslot_handle().status(id),
      Ok(KeyslotInfo::Active | KeyslotInfo::ActiveLast)
    ) {
      scan.active_keyslots.push(id);
    }
    let Ok(json) = dev.token_handle().json_get(id) else {
      continue;
    };
    if json.get("type").and_then(|t| t.as_str()) != Some(TOKEN_TYPE) {
      continue;
    }
    let parsed = PyriaToken::from_json(&json).and_then(|token| {
      let keyslot = token.keyslots[0]
        .parse()
        .map_err(|e| anyhow::anyhow!("bad keyslot in token: {e}"))?;
      Ok(Slot {
        token_id: id,
        keyslot,
        token,
      })
    });
    match parsed {
      Ok(slot) => scan.slots.push(slot),
      Err(e) => scan.invalid.push((id, format!("{e:#}"))),
    }
  }
  scan
}

/// List the pyria keyslots (and every other active keyslot) on a device.
pub fn scan(data: &Path, header: Option<&Path>) -> anyhow::Result<SlotScan> {
  let mut dev = device(data, header)?;
  Ok(scan_device(&mut dev))
}

/// Remove a pyria keyslot and its token. Refuses to remove the last active
/// keyslot, which would make the volume unopenable. Returns the keyslot
/// that was destroyed.
pub fn remove(data: &Path, header: Option<&Path>, token_id: u32) -> anyhow::Result<u32> {
  let mut dev = device(data, header)?;
  let scan = scan_device(&mut dev);
  let slot = scan
    .slots
    .iter()
    .find(|s| s.token_id == token_id)
    .ok_or_else(|| anyhow::anyhow!("token {token_id} is not a valid {TOKEN_TYPE} token"))?;
  anyhow::ensure!(
    scan.active_keyslots.iter().any(|k| *k != slot.keyslot),
    "keyslot {} is the last active keyslot; removing it would lock the volume for good",
    slot.keyslot
  );
  // the token first: libcryptsetup unassigns tokens from a destroyed
  // keyslot, which would leave a pyria token that no longer validates
  dev
    .token_handle()
    .json_set(libcryptsetup_rs::TokenInput::RemoveToken(token_id))
    .map_err(|e| anyhow::anyhow!("removing token {token_id}: {e}"))?;
  dev
    .keyslot_handle()
    .destroy(slot.keyslot)
    .map_err(|e| anyhow::anyhow!("destroying keyslot {}: {e}", slot.keyslot))?;
  Ok(slot.keyslot)
}
