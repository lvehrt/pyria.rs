//! The LUKS2 token pyria stores next to its keyslot. Nothing in it is
//! secret: the TPM2 private blob is encrypted to the TPM's storage key, and
//! a FIDO2 credential id is useless without the security key.
//!
//! Versions:
//! - 1: passphrase AND (optionally) TPM2.
//! - 2: passphrase AND at most one of TPM2 or FIDO2. A v2 token with a TPM2
//!   factor derives exactly the same key as a v1 token with the same fields.

use pyria_crypt::hw::{fido2::Fido2Credential, tpm2::Tpm2KeyBlob};
use serde::{Deserialize, Serialize};

use crate::hex::serde_hex;

/// LUKS2 token type; libcryptsetup loads `libcryptsetup-token-<type>.so`
/// to handle it.
pub const TOKEN_TYPE: &str = "pyria-hybrid";

/// Argon2id cost for the passphrase stage.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Params {
  /// memory in KiB
  pub m_cost: u32,
  pub t_cost: u32,
  pub p_cost: u32,
}

impl Argon2Params {
  /// RFC 9106's second recommended option (64 MiB, 3 passes, 4 lanes) is
  /// the floor; the default spends 256 MiB, which every pyria target has
  /// in the initrd.
  pub const MINIMUM: Self = Self {
    m_cost: 64 * 1024,
    t_cost: 3,
    p_cost: 4,
  };
  pub const DEFAULT: Self = Self {
    m_cost: 256 * 1024,
    t_cost: 3,
    p_cost: 4,
  };

  pub fn is_at_least_minimum(&self) -> bool {
    self.m_cost >= Self::MINIMUM.m_cost && self.t_cost >= Self::MINIMUM.t_cost
  }
}

impl Default for Argon2Params {
  fn default() -> Self {
    Self::DEFAULT
  }
}

/// TPM2 factor, as stored in the token.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Tpm2Factor {
  #[serde(with = "serde_hex")]
  pub public: Vec<u8>,
  #[serde(with = "serde_hex")]
  pub private: Vec<u8>,
  #[serde(rename = "policy-digest", with = "serde_hex")]
  pub policy_digest: Vec<u8>,
  pub pcrs: Vec<u8>,
  #[serde(rename = "primary-name", with = "serde_hex")]
  pub primary_name: Vec<u8>,
}

impl From<&Tpm2KeyBlob> for Tpm2Factor {
  fn from(blob: &Tpm2KeyBlob) -> Self {
    Self {
      public: blob.public.clone(),
      private: blob.private.clone(),
      policy_digest: blob.policy_digest.clone(),
      pcrs: blob.pcr_slots.clone(),
      primary_name: blob.primary_name.clone().unwrap_or_default(),
    }
  }
}

impl From<&Tpm2Factor> for Tpm2KeyBlob {
  fn from(f: &Tpm2Factor) -> Self {
    Self {
      version: 1,
      public: f.public.clone(),
      private: f.private.clone(),
      policy_digest: f.policy_digest.clone(),
      pcr_slots: f.pcrs.clone(),
      // an empty name only comes from hand-edited tokens; refuse to skip
      // the primary check for them by passing the empty name through
      primary_name: Some(f.primary_name.clone()),
    }
  }
}

/// FIDO2 factor, as stored in the token: a non-resident hmac-secret
/// credential.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Fido2Factor {
  #[serde(rename = "rp-id")]
  pub rp_id: String,
  #[serde(rename = "credential-id", with = "serde_hex")]
  pub credential_id: Vec<u8>,
  /// the security key's client PIN is required
  #[serde(rename = "client-pin")]
  pub client_pin: bool,
  /// a touch is required
  #[serde(rename = "user-presence")]
  pub user_presence: bool,
}

impl From<&Fido2Credential> for Fido2Factor {
  fn from(c: &Fido2Credential) -> Self {
    Self {
      rp_id: c.rp_id.clone(),
      credential_id: c.credential_id.clone(),
      client_pin: c.client_pin,
      user_presence: c.user_presence,
    }
  }
}

impl From<&Fido2Factor> for Fido2Credential {
  fn from(f: &Fido2Factor) -> Self {
    Self {
      rp_id: f.rp_id.clone(),
      credential_id: f.credential_id.clone(),
      client_pin: f.client_pin,
      user_presence: f.user_presence,
    }
  }
}

/// Which hardware factor a token combines with the passphrase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FactorKind {
  /// passphrase only: testing, no stronger than a plain keyslot
  None,
  Tpm2,
  Fido2,
}

impl std::fmt::Display for FactorKind {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str(match self {
      Self::None => "passphrase only",
      Self::Tpm2 => "passphrase + TPM2",
      Self::Fido2 => "passphrase + FIDO2",
    })
  }
}

/// The JSON object stored as a LUKS2 token.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PyriaToken {
  /// always [TOKEN_TYPE]
  #[serde(rename = "type")]
  pub type_: String,
  /// LUKS2 requires this; the single keyslot the derived key opens
  pub keyslots: Vec<String>,
  #[serde(rename = "pyria-version")]
  pub version: u32,
  #[serde(rename = "argon2-salt", with = "serde_hex")]
  pub argon2_salt: Vec<u8>,
  pub argon2: Argon2Params,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub tpm2: Option<Tpm2Factor>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub fido2: Option<Fido2Factor>,
}

impl PyriaToken {
  /// The version new tokens are written with.
  pub const VERSION: u32 = 2;
  /// Oldest version still read.
  pub const MIN_VERSION: u32 = 1;

  pub fn factor(&self) -> FactorKind {
    match (&self.tpm2, &self.fido2) {
      (Some(_), _) => FactorKind::Tpm2,
      (None, Some(_)) => FactorKind::Fido2,
      (None, None) => FactorKind::None,
    }
  }

  pub fn from_json(value: &serde_json::Value) -> anyhow::Result<Self> {
    let token: Self = serde_json::from_value(value.clone())?;
    token.validate()?;
    Ok(token)
  }

  pub fn to_json(&self) -> anyhow::Result<serde_json::Value> {
    Ok(serde_json::to_value(self)?)
  }

  /// Structural checks shared by enrollment, the token plugin's
  /// `cryptsetup_token_validate`, and unlock.
  pub fn validate(&self) -> anyhow::Result<()> {
    anyhow::ensure!(self.type_ == TOKEN_TYPE, "not a {TOKEN_TYPE} token");
    anyhow::ensure!(
      (Self::MIN_VERSION..=Self::VERSION).contains(&self.version),
      "unsupported pyria token version {}",
      self.version
    );
    anyhow::ensure!(
      self.fido2.is_none() || self.version >= 2,
      "a FIDO2 factor needs token version 2"
    );
    anyhow::ensure!(
      self.tpm2.is_none() || self.fido2.is_none(),
      "a pyria token has at most one hardware factor"
    );
    anyhow::ensure!(
      self.keyslots.len() == 1,
      "a pyria token must name exactly one keyslot"
    );
    anyhow::ensure!(
      self.argon2_salt.len() >= 16,
      "argon2 salt must be at least 16 bytes"
    );
    anyhow::ensure!(
      self.argon2.p_cost >= 1 && self.argon2.t_cost >= 1,
      "argon2 costs must be non-zero"
    );
    if let Some(tpm2) = &self.tpm2 {
      anyhow::ensure!(
        !tpm2.primary_name.is_empty(),
        "tpm2 factor is missing the primary's name"
      );
      anyhow::ensure!(!tpm2.pcrs.is_empty(), "tpm2 factor binds no PCRs");
    }
    if let Some(fido2) = &self.fido2 {
      anyhow::ensure!(!fido2.rp_id.is_empty(), "fido2 factor has no rp id");
      anyhow::ensure!(
        !fido2.credential_id.is_empty(),
        "fido2 factor has no credential id"
      );
    }
    Ok(())
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn sample() -> PyriaToken {
    PyriaToken {
      type_: TOKEN_TYPE.into(),
      keyslots: vec!["1".into()],
      version: PyriaToken::VERSION,
      argon2_salt: vec![7; 32],
      argon2: Argon2Params::DEFAULT,
      tpm2: Some(Tpm2Factor {
        public: vec![1, 2],
        private: vec![3, 4],
        policy_digest: vec![5; 32],
        pcrs: vec![7, 15],
        primary_name: vec![0, 0x0b, 9, 9],
      }),
      fido2: None,
    }
  }

  fn fido2_sample() -> PyriaToken {
    PyriaToken {
      tpm2: None,
      fido2: Some(Fido2Factor {
        rp_id: "io.pyria.luks".into(),
        credential_id: vec![0xc0, 0xff, 0xee],
        client_pin: true,
        user_presence: true,
      }),
      ..sample()
    }
  }

  #[test]
  fn fido2_json_roundtrip_and_shape() {
    let token = fido2_sample();
    let json = token.to_json().unwrap();
    assert_eq!(json["pyria-version"], 2);
    assert_eq!(json["fido2"]["credential-id"], "c0ffee");
    assert_eq!(json["fido2"]["client-pin"], true);
    assert!(json.get("tpm2").is_none());
    assert_eq!(PyriaToken::from_json(&json).unwrap(), token);
    assert_eq!(token.factor(), FactorKind::Fido2);
  }

  #[test]
  fn version_1_tokens_still_read() {
    let mut json = sample().to_json().unwrap();
    json["pyria-version"] = 1.into();
    let token = PyriaToken::from_json(&json).unwrap();
    assert_eq!(token.version, 1);
    assert_eq!(token.factor(), FactorKind::Tpm2);
  }

  #[test]
  fn factor_rules() {
    let mut both = sample();
    both.fido2 = fido2_sample().fido2;
    assert!(both.validate().is_err(), "two factors in one token");
    let mut v1_fido = fido2_sample();
    v1_fido.version = 1;
    assert!(v1_fido.validate().is_err(), "fido2 needs v2");
    let mut empty_cred = fido2_sample();
    empty_cred.fido2.as_mut().unwrap().credential_id.clear();
    assert!(empty_cred.validate().is_err());
    let mut future = sample();
    future.version = 3;
    assert!(future.validate().is_err());
  }

  #[test]
  fn json_roundtrip_and_shape() {
    let token = sample();
    let json = token.to_json().unwrap();
    assert_eq!(json["type"], "pyria-hybrid");
    assert_eq!(json["keyslots"][0], "1");
    assert_eq!(json["tpm2"]["pcrs"][1], 15);
    assert_eq!(PyriaToken::from_json(&json).unwrap(), token);
  }

  #[test]
  fn validation_rejects_bad_tokens() {
    let mut t = sample();
    t.type_ = "systemd-tpm2".into();
    assert!(t.validate().is_err());
    let mut t = sample();
    t.keyslots = vec![];
    assert!(t.validate().is_err());
    let mut t = sample();
    t.argon2_salt = vec![1; 8];
    assert!(t.validate().is_err());
    let mut t = sample();
    t.tpm2.as_mut().unwrap().primary_name.clear();
    assert!(t.validate().is_err());
  }
}
