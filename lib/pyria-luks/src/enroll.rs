//! Enrollment and token-based unlock against a real LUKS2 header.

use std::{io::Read, path::Path, sync::Arc};

use libcryptsetup_rs::{
  CryptDevice, CryptInit, CryptPbkdfType, Either, LibcryptErr,
  consts::{
    flags::{CryptActivate, CryptPbkdf},
    vals::{CryptKdf, EncryptionFormat},
  },
};
use pyria_crypt::hw::tpm2::Tpm2Crypt;

use crate::{
  recipe::derive_keyslot_key,
  token::{Argon2Params, PyriaToken, TOKEN_TYPE, Tpm2Factor},
};

/// What to enroll.
#[derive(Clone, Debug)]
pub struct EnrollOptions {
  /// PCRs to bind the TPM2 factor to; `None` enrolls without a TPM, which
  /// is only useful for testing (it's no stronger than a plain keyslot).
  pub tpm2_pcrs: Option<Vec<u8>>,
  /// If PCR 15 is selected, require it to be all zeroes at unlock (see
  /// [Tpm2Crypt::enroll_expecting]). Needs `tpm2-measure-pcr=yes` on every
  /// volume unlocked before this one.
  pub pcr15_must_be_zero: bool,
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
      argon2: Argon2Params::DEFAULT,
      allow_weak_argon2: false,
    }
  }
}

fn device(data: &Path, header: Option<&Path>) -> anyhow::Result<CryptDevice> {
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

  let mut token = PyriaToken {
    type_: TOKEN_TYPE.into(),
    keyslots: vec![],
    version: PyriaToken::VERSION,
    argon2_salt: random(32)?,
    argon2: opts.argon2,
    tpm2: tpm.as_ref().map(|(_, blob)| Tpm2Factor::from(blob)),
  };
  // placeholder so validate() passes before the slot exists
  token.keyslots = vec!["0".into()];
  let hw = tpm.map(|(soft, _)| Arc::new(soft) as Arc<dyn pyria_crypt::hw::crypto::HwHmac>);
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

/// Find the first `pyria-hybrid` token on the device: `(token id, token)`.
fn find_token(dev: &mut CryptDevice) -> anyhow::Result<(u32, PyriaToken)> {
  // LUKS2 has at most 32 token slots
  for id in 0..32 {
    let Ok(json) = dev.token_handle().json_get(id) else {
      continue;
    };
    if json.get("type").and_then(|t| t.as_str()) == Some(TOKEN_TYPE) {
      return Ok((id, PyriaToken::from_json(&json)?));
    }
  }
  anyhow::bail!("no {TOKEN_TYPE} token on this device")
}

/// Why [derive_verified_key] failed, so callers can tell "ask again" from
/// "fall back to the recovery passphrase".
#[derive(Debug, thiserror::Error)]
pub enum DeriveError {
  #[error("the passphrase does not open the pyria keyslot")]
  WrongPassphrase,
  #[error("the TPM2 factor is unavailable or its policy is not satisfied: {0}")]
  Hardware(anyhow::Error),
  #[error(transparent)]
  Other(#[from] anyhow::Error),
}

/// Derive the keyslot key for `data` in-process (no token plugin), and
/// check it really opens the pyria keyslot before returning it. This is the
/// path for `systemd-cryptsetup` with `tpm2-measure-pcr=yes`: systemd
/// disables token plugins whenever it has to measure the volume key, so the
/// key is handed over as a key file instead.
pub fn derive_verified_key(
  data: &Path,
  header: Option<&Path>,
  passphrase: &[u8],
) -> Result<(u32, zeroize::Zeroizing<[u8; crate::recipe::KEY_LEN]>), DeriveError> {
  let mut dev = device(data, header)?;
  let (_, token) = find_token(&mut dev)?;
  let keyslot: u32 = token.keyslots[0]
    .parse()
    .map_err(|e| anyhow::anyhow!("bad keyslot in token: {e}"))?;
  let tpm: Option<Arc<dyn pyria_crypt::hw::crypto::HwHmac>> = match &token.tpm2 {
    Some(factor) => {
      let blob = pyria_crypt::hw::tpm2::Tpm2KeyBlob::from(factor);
      Some(Arc::new(
        Tpm2Crypt::open(&blob).map_err(DeriveError::Hardware)?,
      ))
    }
    None => None,
  };
  // with valid inputs, derivation only fails when the TPM refuses the policy
  let key = derive_keyslot_key(&token, passphrase, tpm).map_err(DeriveError::Hardware)?;
  dev
    .activate_handle()
    .activate_by_passphrase(None, Some(keyslot), key.as_slice(), CryptActivate::empty())
    .map_err(|_| DeriveError::WrongPassphrase)?;
  Ok((keyslot, key))
}
