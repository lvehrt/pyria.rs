//! The one fixed derivation pyria keyslots use. Callers never assemble a
//! [pyria_crypt::key::Key] program for keyslots themselves: the stack
//! machine is untyped, so a swapped push (salt where the passphrase should
//! be) still "works" and silently produces a different key. Keeping the
//! program here, in one place, with known-answer tests, removes that.

use std::sync::Arc;

use pyria_crypt::hw::{crypto::HwHmac, tpm2::TPM2_SALT_CONSTANT};
use pyria_crypt::key::Key;
use zeroize::Zeroizing;

use crate::token::PyriaToken;

/// Length of the derived keyslot passphrase.
pub const KEY_LEN: usize = 64;

/// Derive the keyslot passphrase:
///
/// ```text
/// k1   = Argon2id(passphrase, argon2-salt)            32 bytes
/// with TPM2:
///   S    = HMAC_tpm("pyria:tpm2:salt:v1")             hardware-bound salt
///   k2   = HMAC_tpm(k1)
///   key  = HKDF-SHA512(salt = S, ikm = k2)            64 bytes
/// without (testing only):
///   key  = HKDF-SHA512(salt = argon2-salt, ikm = k1)  64 bytes
/// ```
///
/// `tpm` must be present exactly when the token has a TPM2 factor.
pub fn derive_keyslot_key(
  token: &PyriaToken,
  passphrase: &[u8],
  tpm: Option<Arc<dyn HwHmac>>,
) -> anyhow::Result<Zeroizing<[u8; KEY_LEN]>> {
  token.validate()?;
  let a = token.argon2;
  let salt = Zeroizing::new(token.argon2_salt.clone());
  let pass = Zeroizing::new(passphrase.to_vec());

  let key = match (&token.tpm2, tpm) {
    (Some(_), Some(tpm)) => Key::builder()
      .with_data(Zeroizing::new(TPM2_SALT_CONSTANT.as_bytes().to_vec()))
      .then_hmac_using(Some(tpm.clone())) // [S]
      .with_data(salt)
      .with_data(pass)
      .then_argon2id(a.m_cost, a.t_cost, a.p_cost, Some(32))? // [S, k1]
      .then_hmac_using(Some(tpm)) // [S, k2]
      .then_expand(KEY_LEN) // [key]
      .build(),
    (None, None) => Key::builder()
      .with_data(salt.clone())
      .with_data(salt)
      .with_data(pass)
      .then_argon2id(a.m_cost, a.t_cost, a.p_cost, Some(32))? // [salt, k1]
      .then_expand(KEY_LEN) // [key]
      .build(),
    (Some(_), None) => anyhow::bail!("token has a TPM2 factor but no TPM was supplied"),
    (None, Some(_)) => anyhow::bail!("a TPM was supplied for a token without a TPM2 factor"),
  };
  key.derive_sized::<KEY_LEN>()
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::token::{Argon2Params, Tpm2Factor};
  use sha2::{Digest, Sha256};

  struct MockTpm;
  impl HwHmac for MockTpm {
    fn hmac(&self, data: Zeroizing<Vec<u8>>) -> anyhow::Result<Zeroizing<[u8; 32]>> {
      let mut h = Sha256::new();
      h.update(b"mock-tpm-key");
      h.update(&*data);
      Ok(Zeroizing::new(h.finalize().into()))
    }
  }

  const CHEAP: Argon2Params = Argon2Params {
    m_cost: 64,
    t_cost: 1,
    p_cost: 1,
  };

  fn token(tpm: bool) -> PyriaToken {
    PyriaToken {
      type_: crate::TOKEN_TYPE.into(),
      keyslots: vec!["1".into()],
      version: PyriaToken::VERSION,
      argon2_salt: vec![0x11; 32],
      argon2: CHEAP,
      tpm2: tpm.then(|| Tpm2Factor {
        public: vec![1],
        private: vec![2],
        policy_digest: vec![3],
        pcrs: vec![7],
        primary_name: vec![4],
      }),
    }
  }

  #[test]
  fn deterministic_and_passphrase_sensitive() {
    let t = token(true);
    let a = derive_keyslot_key(&t, b"pass", Some(Arc::new(MockTpm))).unwrap();
    let b = derive_keyslot_key(&t, b"pass", Some(Arc::new(MockTpm))).unwrap();
    let c = derive_keyslot_key(&t, b"pasS", Some(Arc::new(MockTpm))).unwrap();
    assert_eq!(a, b);
    assert_ne!(a, c);
  }

  #[test]
  fn tpm_factor_changes_the_key() {
    let with = derive_keyslot_key(&token(true), b"pass", Some(Arc::new(MockTpm))).unwrap();
    let without = derive_keyslot_key(&token(false), b"pass", None).unwrap();
    assert_ne!(with, without);
  }

  #[test]
  fn factor_mismatch_is_an_error() {
    assert!(derive_keyslot_key(&token(true), b"pass", None).is_err());
    assert!(derive_keyslot_key(&token(false), b"pass", Some(Arc::new(MockTpm))).is_err());
  }

  /// Pins the recipe: changing the program (order, sizes, constants) would
  /// make every enrolled keyslot unopenable, so it must be deliberate.
  #[test]
  fn known_answer() {
    let key = derive_keyslot_key(&token(true), b"correct horse", Some(Arc::new(MockTpm))).unwrap();
    assert_eq!(crate::hex::encode(&key[..16]), KAT_PREFIX);
  }
  const KAT_PREFIX: &str = "14f17ae50ed890c320742eb309e44e55";
}
