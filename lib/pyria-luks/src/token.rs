//! The LUKS2 token pyria stores next to its keyslot. Nothing in it is
//! secret: the TPM2 private blob is encrypted to the TPM's storage key.

use pyria_crypt::hw::tpm2::Tpm2KeyBlob;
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
}

impl PyriaToken {
  pub const VERSION: u32 = 1;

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
      self.version == Self::VERSION,
      "unsupported pyria token version {}",
      self.version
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
    }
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
