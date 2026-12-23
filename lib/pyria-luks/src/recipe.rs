//! The one fixed derivation pyria keyslots use. Callers never assemble a
//! [pyria_crypt::key::Key] program for keyslots themselves: the stack
//! machine is untyped, so a swapped push (salt where the passphrase should
//! be) still "works" and silently produces a different key. Keeping the
//! program here, in one place, with known-answer tests, removes that.

use std::sync::Arc;

use pyria_crypt::hw::{crypto::HwHmac, tpm2::TPM2_SALT_CONSTANT};
use pyria_crypt::key::Key;
use zeroize::Zeroizing;

use crate::token::{FactorKind, PyriaToken};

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
/// with FIDO2 (one touch):
///   k2   = hmac-secret(SHA256("pyria:fido2:hmac-salt:v1\0" || k1))
///   key  = HKDF-SHA512(salt = argon2-salt, ikm = k2)  64 bytes
/// without (testing only):
///   key  = HKDF-SHA512(salt = argon2-salt, ikm = k1)  64 bytes
/// ```
///
/// Every guess at the passphrase needs the hardware: k1 is what it's asked
/// about, so a captured hardware answer is only good for one passphrase.
///
/// `hw` must be present exactly when the token has a hardware factor, and
/// be the TPM or the security key that factor describes.
pub fn derive_keyslot_key(
  token: &PyriaToken,
  passphrase: &[u8],
  hw: Option<Arc<dyn HwHmac>>,
) -> anyhow::Result<Zeroizing<[u8; KEY_LEN]>> {
  token.validate()?;
  let a = token.argon2;
  let salt = Zeroizing::new(token.argon2_salt.clone());
  let pass = Zeroizing::new(passphrase.to_vec());

  let key = match (token.factor(), hw) {
    (FactorKind::Tpm2, Some(tpm)) => Key::builder()
      .with_data(Zeroizing::new(TPM2_SALT_CONSTANT.as_bytes().to_vec()))
      .then_hmac_using(Some(tpm.clone())) // [S]
      .with_data(salt)
      .with_data(pass)
      .then_argon2id(a.m_cost, a.t_cost, a.p_cost, Some(32))? // [S, k1]
      .then_hmac_using(Some(tpm)) // [S, k2]
      .then_expand(KEY_LEN) // [key]
      .build(),
    (FactorKind::Fido2, Some(fido)) => Key::builder()
      .with_data(salt.clone())
      .with_data(salt)
      .with_data(pass)
      .then_argon2id(a.m_cost, a.t_cost, a.p_cost, Some(32))? // [salt, k1]
      .then_hmac_using(Some(fido)) // [salt, k2]
      .then_expand(KEY_LEN) // [key]
      .build(),
    (FactorKind::None, None) => Key::builder()
      .with_data(salt.clone())
      .with_data(salt)
      .with_data(pass)
      .then_argon2id(a.m_cost, a.t_cost, a.p_cost, Some(32))? // [salt, k1]
      .then_expand(KEY_LEN) // [key]
      .build(),
    (FactorKind::None, Some(_)) => {
      anyhow::bail!("a hardware factor was supplied for a passphrase-only token")
    }
    (kind, None) => anyhow::bail!("token is {kind}, but no hardware was supplied"),
  };
  key.derive_sized::<KEY_LEN>()
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::token::{Argon2Params, Fido2Factor, Tpm2Factor};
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

  /// Counts calls, so the one-touch property is tested.
  #[derive(Default)]
  struct MockFido(std::sync::atomic::AtomicUsize);
  impl HwHmac for MockFido {
    fn hmac(&self, data: Zeroizing<Vec<u8>>) -> anyhow::Result<Zeroizing<[u8; 32]>> {
      self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
      let mut h = Sha256::new();
      h.update(b"mock-fido-cred-random");
      h.update(pyria_crypt::hw::fido2::hmac_salt(&data));
      Ok(Zeroizing::new(h.finalize().into()))
    }
  }

  fn fido_token() -> PyriaToken {
    PyriaToken {
      tpm2: None,
      fido2: Some(Fido2Factor {
        rp_id: "io.pyria.luks".into(),
        credential_id: vec![9; 16],
        client_pin: true,
        user_presence: true,
      }),
      ..token(false)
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
      fido2: None,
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

  #[test]
  fn fido2_is_one_touch_and_passphrase_sensitive() {
    let fido = Arc::new(MockFido::default());
    let t = fido_token();
    let a = derive_keyslot_key(&t, b"pass", Some(fido.clone())).unwrap();
    assert_eq!(fido.0.load(std::sync::atomic::Ordering::SeqCst), 1);
    let b = derive_keyslot_key(&t, b"pasS", Some(fido.clone())).unwrap();
    assert_ne!(a, b);
    let tpm = derive_keyslot_key(&token(true), b"pass", Some(Arc::new(MockTpm))).unwrap();
    let none = derive_keyslot_key(&token(false), b"pass", None).unwrap();
    assert_ne!(a, tpm);
    assert_ne!(a, none);
    assert!(derive_keyslot_key(&t, b"pass", None).is_err());
  }

  /// A v2 token with a TPM2 factor must derive what v1 did.
  #[test]
  fn v1_and_v2_tpm_tokens_agree() {
    let mut v1 = token(true);
    v1.version = 1;
    let v2 = token(true);
    assert_eq!(
      derive_keyslot_key(&v1, b"pass", Some(Arc::new(MockTpm))).unwrap(),
      derive_keyslot_key(&v2, b"pass", Some(Arc::new(MockTpm))).unwrap()
    );
  }

  #[test]
  fn fido2_known_answer() {
    let key = derive_keyslot_key(
      &fido_token(),
      b"correct horse",
      Some(Arc::new(MockFido::default())),
    )
    .unwrap();
    assert_eq!(crate::hex::encode(&key[..16]), FIDO2_KAT_PREFIX);
  }
  // cross-checked against an independent Python implementation of the
  // documented formula (argon2-cffi + hashlib)
  const FIDO2_KAT_PREFIX: &str = "d284e1cdd152b86120bfcdcc760b4059";

  /// Pins the recipe: changing the program (order, sizes, constants) would
  /// make every enrolled keyslot unopenable, so it must be deliberate.
  #[test]
  fn known_answer() {
    let key = derive_keyslot_key(&token(true), b"correct horse", Some(Arc::new(MockTpm))).unwrap();
    assert_eq!(crate::hex::encode(&key[..16]), KAT_PREFIX);
  }
  const KAT_PREFIX: &str = "14f17ae50ed890c320742eb309e44e55";
}
