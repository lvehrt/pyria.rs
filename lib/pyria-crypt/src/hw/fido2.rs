//! FIDO2 `hmac-secret` as an [HwHmac].
//!
//! A pyria FIDO2 factor is a *non-resident* credential: nothing is stored
//! on the security key, the credential id lives in the LUKS2 token, and the
//! key derives `HMAC-SHA256(CredRandom, salt)` for it. Every use requires a
//! touch and, when enrolled that way, the key's client PIN.
//!
//! User verification is done the way systemd-cryptenroll does it: the PIN
//! is handed to libfido2 (which turns it into a pinUvAuthParam) and the
//! `uv` option is only sent to keys with built-in UV (biometrics). The
//! returned authenticator-data flags are then checked, so a key that skips
//! the PIN or the touch is refused rather than trusted. This matters for
//! more than policy: hmac-secret uses a different `CredRandom` with and
//! without UV, so a slot enrolled with the PIN only ever opens with it.

use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use fido2_rs::{
  assertion::AssertRequest,
  credentials::{CoseType, Credential, Extensions, Opt},
  device::{Device, DeviceList},
  error::Error as FidoLibError,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::crypto::HwHmac;

/// Relying-party id pyria's LUKS credentials are created under.
pub const DEFAULT_RP_ID: &str = "io.pyria.luks";

/// Domain separator for the hmac-secret salt, so the same credential used
/// by another tool (or another pyria purpose) never yields the same output.
pub const FIDO2_HMAC_SALT_DOMAIN: &[u8] = b"pyria:fido2:hmac-salt:v1\0";

/// Client data for every request. No signature is ever verified, so its
/// value doesn't matter for security; it's fixed so requests are stable.
const CLIENT_DATA: &[u8] = b"pyria:fido2:client-data:v1";

/// authenticator data flags (WebAuthn §6.1)
const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;

/// libfido2 error codes (`fido/err.h`)
mod code {
  pub const NO_CREDENTIALS: i32 = 0x2e;
  pub const USER_ACTION_TIMEOUT: i32 = 0x2f;
  pub const PIN_INVALID: i32 = 0x31;
  pub const PIN_BLOCKED: i32 = 0x32;
  pub const PIN_AUTH_BLOCKED: i32 = 0x34;
  pub const PIN_NOT_SET: i32 = 0x35;
  pub const PIN_REQUIRED: i32 = 0x36;
  pub const ACTION_TIMEOUT: i32 = 0x3a;
  pub const UV_BLOCKED: i32 = 0x3c;
  pub const UNSUPPORTED_OPTION: i32 = 0x2b;
  pub const INVALID_OPTION: i32 = 0x2c;
}

/// The FIDO2 outcomes a caller has to tell apart. Returned inside the
/// [anyhow::Error] of [HwHmac::hmac] and friends; get at it with
/// `err.downcast_ref::<Fido2Failure>()`.
#[derive(Debug, thiserror::Error)]
pub enum Fido2Failure {
  #[error("wrong security key PIN{}", retries.map(|r| format!(" ({r} tries left)")).unwrap_or_default())]
  WrongPin { retries: Option<i32> },
  #[error("the security key's PIN is blocked; reset the key or use another way in")]
  PinBlocked,
  #[error("the security key has no PIN set (set one first, e.g. `fido2-token -S <device>`)")]
  PinNotSet,
  #[error("this security key does not hold the enrolled credential")]
  NoCredential,
  #[error("timed out waiting for the security key to be touched")]
  Timeout,
  #[error("the security key did not confirm {0}")]
  Unverified(&'static str),
  #[error("the security key does not support the hmac-secret extension")]
  NoHmacSecret,
  #[error("FIDO2: {0}")]
  Other(String),
}

fn classify(err: FidoLibError, retries: impl FnOnce() -> Option<i32>) -> Fido2Failure {
  match err {
    FidoLibError::Fido(e) => match e.code {
      code::PIN_INVALID => Fido2Failure::WrongPin { retries: retries() },
      code::PIN_BLOCKED | code::PIN_AUTH_BLOCKED | code::UV_BLOCKED => Fido2Failure::PinBlocked,
      code::PIN_NOT_SET => Fido2Failure::PinNotSet,
      code::NO_CREDENTIALS => Fido2Failure::NoCredential,
      code::ACTION_TIMEOUT | code::USER_ACTION_TIMEOUT => Fido2Failure::Timeout,
      _ => Fido2Failure::Other(e.to_string()),
    },
    other => Fido2Failure::Other(other.to_string()),
  }
}

/// What the LUKS2 token records about a FIDO2 factor. Not secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fido2Credential {
  pub rp_id: String,
  pub credential_id: Vec<u8>,
  /// the key's client PIN is required on every use
  pub client_pin: bool,
  /// a touch is required on every use
  pub user_presence: bool,
}

/// An opened FIDO2 security key.
pub struct Fido2Device {
  device: Device,
  path: String,
  product: String,
}

impl Fido2Device {
  /// Open the key at a hidraw path, e.g. `/dev/hidraw3`.
  pub fn open(path: &str) -> Result<Self> {
    let device = Device::open(path).map_err(|e| anyhow!("opening {path}: {e}"))?;
    Ok(Self {
      device,
      path: path.to_string(),
      product: String::new(),
    })
  }

  pub fn path(&self) -> &str {
    &self.path
  }

  /// Manufacturer and product as the key reports them (may be empty).
  pub fn product(&self) -> &str {
    &self.product
  }

  pub fn supports_hmac_secret(&self) -> bool {
    self
      .device
      .info()
      .map(|info| info.extensions().contains(&"hmac-secret"))
      .unwrap_or(false)
  }

  pub fn has_pin(&self) -> bool {
    self.device.has_pin()
  }

  /// Remaining client-PIN attempts, if the key reports them.
  pub fn pin_retries(&self) -> Option<i32> {
    self.device.get_retry_count().ok()
  }

  /// Whether the key holds `cred`, asked silently: no touch, no PIN. Keys
  /// that refuse silent requests are reported as "maybe" (`true`), so the
  /// real request decides.
  pub fn has_credential(&self, cred: &Fido2Credential) -> Result<bool> {
    let mut request = AssertRequest::new();
    request.set_rp(&cred.rp_id)?;
    request.set_client_data(CLIENT_DATA)?;
    request.set_allow_credential(&cred.credential_id)?;
    request.set_up(Opt::False)?;
    match self.device.get_assertion(request, None) {
      Ok(_) => Ok(true),
      Err(FidoLibError::Fido(e)) => match e.code {
        code::NO_CREDENTIALS => Ok(false),
        // probing isn't allowed without UV on this key, or it doesn't do
        // up=false: we can't tell, so let the real request find out
        code::PIN_REQUIRED | code::UNSUPPORTED_OPTION | code::INVALID_OPTION => Ok(true),
        _ => Err(anyhow!(Fido2Failure::Other(e.to_string()))),
      },
      Err(e) => Err(anyhow!(Fido2Failure::Other(e.to_string()))),
    }
  }

  /// Whether the key has built-in user verification (fingerprint etc.).
  fn has_builtin_uv(&self) -> bool {
    self.device.has_uv()
  }
}

/// Every FIDO2 key currently plugged in (USB HID only).
pub fn devices() -> Vec<Fido2Device> {
  DeviceList::list_devices(16)
    .filter_map(|info| {
      let path = info.path.to_str().ok()?.to_string();
      let device = info.open().ok()?;
      if !device.is_fido2() {
        return None;
      }
      let product = format!(
        "{} {}",
        info.manufacturer.to_string_lossy(),
        info.product.to_string_lossy()
      )
      .trim()
      .to_string();
      Some(Fido2Device {
        device,
        path,
        product,
      })
    })
    .collect()
}

/// Wait up to `timeout` for at least one FIDO2 key to show up. Returns an
/// empty list on timeout.
pub fn wait_for_devices(timeout: Duration) -> Vec<Fido2Device> {
  let deadline = Instant::now() + timeout;
  loop {
    let found = devices();
    if !found.is_empty() || Instant::now() >= deadline {
      return found;
    }
    std::thread::sleep(Duration::from_millis(250));
  }
}

/// The 32-byte hmac-secret salt for `data`. The authenticator computes
/// `HMAC-SHA256(CredRandom, salt)`, so this is what makes the output depend
/// on the input at all.
pub fn hmac_salt(data: &[u8]) -> [u8; 32] {
  let mut digest = Sha256::new();
  digest.update(FIDO2_HMAC_SALT_DOMAIN);
  digest.update(data);
  digest.finalize().into()
}

pub struct Fido2Crypt {
  device: Fido2Device,
  pin: Zeroizing<Option<String>>,
  credential: Fido2Credential,
}

impl Fido2Crypt {
  /// Create a new non-resident hmac-secret credential on `device`. With a
  /// PIN, the credential requires it (and a touch) on every use. The key
  /// asks for a touch.
  pub fn enroll(
    device: Fido2Device,
    pin: Zeroizing<Option<String>>,
    rp_id: &str,
  ) -> Result<(Self, Fido2Credential)> {
    if !device.supports_hmac_secret() {
      return Err(anyhow!(Fido2Failure::NoHmacSecret));
    }
    if pin.is_some() && !device.has_pin() {
      return Err(anyhow!(Fido2Failure::PinNotSet));
    }
    let mut user_id = [0u8; 32];
    {
      use std::io::Read;
      std::fs::File::open("/dev/urandom")?.read_exact(&mut user_id)?;
    }
    let mut cred = Credential::new();
    cred.set_cose_type(CoseType::ES256)?;
    cred.set_client_data(CLIENT_DATA)?;
    cred.set_rp(rp_id, "pyria LUKS")?;
    cred.set_user(user_id, "pyria", Some("pyria LUKS keyslot"), None)?;
    cred.set_extension(Extensions::HMAC_SECRET)?;
    cred.set_rk(Opt::False)?;
    if device.has_builtin_uv() {
      cred.set_uv(Opt::True)?;
    }
    device
      .device
      .make_credential(&mut cred, pin.as_deref())
      .map_err(|e| anyhow!(classify(e, || device.pin_retries())))?;
    let flags = cred.flags();
    if flags & FLAG_UP == 0 {
      return Err(anyhow!(Fido2Failure::Unverified("user presence")));
    }
    if pin.is_some() && flags & FLAG_UV == 0 {
      return Err(anyhow!(Fido2Failure::Unverified("the PIN")));
    }
    let credential = Fido2Credential {
      rp_id: rp_id.to_string(),
      credential_id: cred.id().to_vec(),
      client_pin: pin.is_some(),
      user_presence: true,
    };
    if credential.credential_id.is_empty() {
      return Err(anyhow!(Fido2Failure::Other(
        "the key returned an empty credential id".into()
      )));
    }
    Ok((
      Self {
        device,
        pin,
        credential: credential.clone(),
      },
      credential,
    ))
  }

  /// Use an enrolled credential. `pin` must be present exactly when the
  /// credential requires it.
  pub fn open(
    device: Fido2Device,
    pin: Zeroizing<Option<String>>,
    credential: Fido2Credential,
  ) -> Result<Self> {
    if credential.client_pin != pin.is_some() {
      return Err(anyhow!(Fido2Failure::Other(if credential.client_pin {
        "this credential needs the security key's PIN".into()
      } else {
        "this credential was enrolled without a PIN".into()
      })));
    }
    Ok(Self {
      device,
      pin,
      credential,
    })
  }

  pub fn device(&self) -> &Fido2Device {
    &self.device
  }

  /// Hand the device back, e.g. to retry with another PIN.
  pub fn into_device(self) -> Fido2Device {
    self.device
  }
}

impl HwHmac for Fido2Crypt {
  fn hmac(&self, data: Zeroizing<Vec<u8>>) -> Result<Zeroizing<[u8; 32]>> {
    let cred = &self.credential;
    let mut request = AssertRequest::new();
    request.set_rp(&cred.rp_id)?;
    request.set_client_data(CLIENT_DATA)?;
    request.set_allow_credential(&cred.credential_id)?;
    request.set_extensions(Extensions::HMAC_SECRET)?;
    request.set_up(if cred.user_presence {
      Opt::True
    } else {
      Opt::False
    })?;
    if cred.client_pin && self.device.has_builtin_uv() {
      request.set_uv(Opt::True)?;
    }
    let salt = Zeroizing::new(hmac_salt(&data));
    request.set_hmac_salt(salt.as_slice())?;

    let assertions = self
      .device
      .device
      .get_assertion(request, self.pin.as_deref())
      .map_err(|e| anyhow!(classify(e, || self.device.pin_retries())))?;
    // one credential allowed: exactly one assertion back
    let assertion = assertions
      .iter()
      .next()
      .ok_or_else(|| anyhow!(Fido2Failure::Other("no assertion returned".into())))?;
    let flags = assertion.flags();
    if cred.user_presence && flags & FLAG_UP == 0 {
      return Err(anyhow!(Fido2Failure::Unverified("user presence")));
    }
    if cred.client_pin && flags & FLAG_UV == 0 {
      return Err(anyhow!(Fido2Failure::Unverified("the PIN")));
    }
    let secret = assertion.hmac_secret();
    if secret.len() != 32 {
      return Err(anyhow!(Fido2Failure::NoHmacSecret));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(secret);
    Ok(out)
  }
}
