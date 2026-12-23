use std::sync::Arc;

use anyhow::Result;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::hw::crypto::HwHmac;
use crate::key::Key;
use crate::pcr;

fn z(data: &[u8]) -> Zeroizing<Vec<u8>> {
  Zeroizing::new(data.to_vec())
}

/// Known-answer tests for the software PCR / policy digest math. Expected
/// values were generated with a python implementation of the TPM 2.0 spec
/// formulas
mod pcr_math {
  use super::*;

  const MEASURE_PYRIA: [u8; 32] = [
    0x75, 0xF6, 0x0F, 0x90, 0xFA, 0xB2, 0x34, 0x57, 0x8B, 0x0B, 0x93, 0xC2, 0xB5, 0x17, 0xDC, 0xFC,
    0x9E, 0xD7, 0x84, 0x7A, 0xE4, 0x79, 0x60, 0xB2, 0xBA, 0xAC, 0xEE, 0x79, 0xDC, 0x8C, 0xB8, 0xB1,
  ];
  const PREDICT_ABC: [u8; 32] = [
    0x20, 0x2B, 0xAA, 0xB0, 0xD9, 0xEF, 0x58, 0x20, 0xD6, 0xD9, 0xC8, 0xD8, 0x2F, 0xB5, 0xC7, 0xA1,
    0x8B, 0xB9, 0xFA, 0x43, 0x6D, 0x42, 0xBC, 0x09, 0x61, 0xED, 0x55, 0xC3, 0xF3, 0xF3, 0x6B, 0x17,
  ];
  const COMPOSITE: [u8; 32] = [
    0x11, 0x91, 0x4C, 0x19, 0xA2, 0x8A, 0x98, 0xC5, 0x7D, 0x12, 0xF3, 0xCC, 0xE6, 0xC3, 0x2B, 0x79,
    0x44, 0x78, 0x4F, 0x4B, 0x47, 0x81, 0xA7, 0x06, 0xC2, 0x4E, 0xB1, 0xDC, 0x28, 0x4E, 0x28, 0x56,
  ];
  const POLICY_PCR: [u8; 32] = [
    0x64, 0xF2, 0x3B, 0x3D, 0x8F, 0x8E, 0xA8, 0x1D, 0x5F, 0x7D, 0x79, 0x2E, 0x17, 0x65, 0x47, 0xF8,
    0x7D, 0xC2, 0xA4, 0xFA, 0x1C, 0x42, 0xB4, 0xDE, 0x87, 0xB5, 0x35, 0x9B, 0xD8, 0x69, 0xD3, 0x9C,
  ];
  const POLICY_AUTHORIZE: [u8; 32] = [
    0x32, 0x07, 0xB7, 0x1E, 0xA0, 0xD6, 0x8A, 0x22, 0xC1, 0x0C, 0x9F, 0x08, 0x29, 0xF5, 0x03, 0xD4,
    0x8E, 0x19, 0x57, 0x2B, 0xC7, 0x63, 0x95, 0xF1, 0xB6, 0xD3, 0xF9, 0x77, 0xCD, 0x07, 0x05, 0xBB,
  ];

  #[test]
  fn measure_from_reset() {
    assert_eq!(pcr::measure(&pcr::PCR_INITIAL, b"pyria"), MEASURE_PYRIA);
  }

  #[test]
  fn predict_chains_measurements_in_order() {
    assert_eq!(pcr::predict([b"a", b"b", b"c"]), PREDICT_ABC);
    assert_ne!(
      pcr::predict([b"c", b"b", b"a"]),
      PREDICT_ABC,
      "order must matter"
    );
  }

  #[test]
  fn predict_of_nothing_is_reset_value() {
    assert_eq!(pcr::predict(std::iter::empty::<&[u8]>()), pcr::PCR_INITIAL);
  }

  #[test]
  fn composite_digest_concatenates_in_order() {
    let one: [u8; 32] = Sha256::digest(b"one").into();
    let two: [u8; 32] = Sha256::digest(b"two").into();
    assert_eq!(pcr::composite_digest(&[one, two]), COMPOSITE);
  }

  #[test]
  fn selection_marshalling_sets_slot_bits() {
    // slots 7, 9, 11: bit 7 of byte 0, bits 1 and 3 of byte 1
    assert_eq!(
      pcr::marshal_sha256_selection(&[7, 9, 11]),
      vec![0, 0, 0, 1, 0x00, 0x0B, 3, 0x80, 0x0A, 0x00],
    );
  }

  #[test]
  fn policy_pcr_matches_spec() {
    let one: [u8; 32] = Sha256::digest(b"one").into();
    let two: [u8; 32] = Sha256::digest(b"two").into();
    let composite = pcr::composite_digest(&[one, two]);
    assert_eq!(
      pcr::policy_pcr(&pcr::PCR_INITIAL, &[7, 9, 11], &composite),
      POLICY_PCR
    );
    // slot order must not matter; it is sorted before marshalling
    assert_eq!(
      pcr::policy_pcr(&pcr::PCR_INITIAL, &[11, 7, 9], &composite),
      POLICY_PCR
    );
  }

  #[test]
  fn policy_authorize_matches_spec() {
    let name: [u8; 32] = Sha256::digest(b"fake-key-name").into();
    assert_eq!(pcr::policy_authorize(&name, &[]), POLICY_AUTHORIZE);
  }
}

/// Tests for the `Key` derivation stack machine, using a mock hardware HMAC.
mod pipeline {
  use super::*;

  struct MockHmac {
    key: [u8; 32],
  }
  impl MockHmac {
    fn compute(&self, data: &[u8]) -> [u8; 32] {
      let mut hasher = Sha256::new();
      hasher.update(self.key);
      hasher.update(data);
      hasher.finalize().into()
    }
  }
  impl HwHmac for MockHmac {
    fn hmac(&self, data: Zeroizing<Vec<u8>>) -> Result<Zeroizing<[u8; 32]>> {
      Ok(Zeroizing::new(self.compute(&data)))
    }
  }

  #[test]
  fn argon2_stage_produces_output() -> Result<()> {
    let derive = || -> Result<_> {
      Key::builder()
        .with_data(z(b"saltsalt"))
        .with_data(z(b"hunter2"))
        .then_argon2id(8, 1, 1, Some(32))?
        .build()
        .derive()
    };
    let key = derive()?;
    assert_eq!(key.len(), 32, "argon2 stage must produce a full-size key");
    assert_ne!(key.as_slice(), [0u8; 32], "key must not be all zeroes");
    assert_eq!(key, derive()?, "derivation must be deterministic");
    Ok(())
  }

  #[test]
  fn argon2_stage_is_salt_sensitive() -> Result<()> {
    let with_salt = |salt: &[u8]| -> Result<_> {
      Key::builder()
        .with_data(z(salt))
        .with_data(z(b"hunter2"))
        .then_argon2id(8, 1, 1, Some(32))?
        .build()
        .derive()
    };
    assert_ne!(with_salt(b"saltsalt")?, with_salt(b"pepperpepper")?);
    Ok(())
  }

  #[test]
  fn hkdf_expand_produces_requested_size() -> Result<()> {
    for size in [16, 32, 64] {
      let key = Key::builder()
        .with_data(z(b"salt"))
        .with_data(z(b"input key material"))
        .then_expand(size)
        .build()
        .derive()?;
      assert_eq!(key.len(), size, "expand({size}) must produce {size} bytes");
      assert!(key.iter().any(|b| *b != 0), "key must not be all zeroes");
    }
    Ok(())
  }

  #[test]
  fn hmac_stage_uses_hardware_device() -> Result<()> {
    let device = MockHmac { key: [7u8; 32] };
    let expected = device.compute(b"data to hmac");
    let key = Key::builder()
      .with_data(z(b"data to hmac"))
      .then_hmac_using(Some(Arc::new(MockHmac { key: [7u8; 32] })))
      .build()
      .derive()?;
    assert_eq!(key.as_slice(), expected);
    Ok(())
  }

  #[test]
  fn hmac_stage_without_device_uses_software() -> Result<()> {
    let key = Key::builder()
      .with_data(z(b"software salt"))
      .with_data(z(b"data to hmac"))
      .then_hmac_using(None)
      .build()
      .derive()?;
    assert_eq!(key.len(), 32);
    assert!(key.iter().any(|b| *b != 0));
    Ok(())
  }

  #[test]
  fn empty_stack_is_an_error_not_a_panic() {
    let result = Key::builder().then_expand(32).build().derive();
    assert!(result.is_err());
  }

  #[test]
  fn derive_sized_wrong_length_is_an_error_not_a_panic() {
    let result = Key::builder()
      .with_data(z(b"salt"))
      .with_data(z(b"material"))
      .then_expand(32)
      .build()
      .derive_sized::<64>();
    assert!(result.is_err());
  }

  #[test]
  fn leftover_stack_values_are_an_error() {
    // an extra push that nothing consumes: the caller's program is wrong
    let result = Key::builder()
      .with_data(z(b"forgotten"))
      .with_data(z(b"salt"))
      .with_data(z(b"material"))
      .then_expand(32)
      .build()
      .derive();
    assert!(result.is_err());
  }

  #[test]
  fn derive_sized_returns_fixed_array() -> Result<()> {
    let key: Zeroizing<[u8; 32]> = Key::builder()
      .with_data(z(b"salt"))
      .with_data(z(b"material"))
      .then_expand(32)
      .build()
      .derive_sized()?;
    assert!(key.iter().any(|b| *b != 0));
    Ok(())
  }

  /// The full hybrid-enrollment pipeline shape from
  /// docs/crypto/hybrid-enrollment.md: passphrase -> argon2id ->
  /// hardware HMAC -> HKDF against the hardware salt.
  #[test]
  fn hybrid_pipeline_end_to_end() -> Result<()> {
    let hw_salt = [42u8; 32];
    let derive = || -> Result<_> {
      Key::builder()
        .with_data(z(&hw_salt)) // combined hardware salt
        .with_data(z(b"argon2 salt from luks header"))
        .with_data(z(b"correct horse battery staple"))
        .then_argon2id(8, 1, 1, Some(32))? // passphrase -> intermediate
        .then_hmac_using(Some(Arc::new(MockHmac { key: [9u8; 32] }))) // hw hmac
        .then_expand(64) // final 64-byte key, salted by hw salt
        .build()
        .derive()
    };
    let key = derive()?;
    assert_eq!(key.len(), 64);
    assert_eq!(key, derive()?, "full pipeline must be deterministic");
    Ok(())
  }
}

/// The FIDO2 side that can be checked without an authenticator.
mod fido2_salt {
  use crate::hw::fido2::hmac_salt;

  #[test]
  fn salt_depends_on_input() {
    assert_ne!(hmac_salt(b"a"), hmac_salt(b"b"));
    assert_eq!(hmac_salt(b"a"), hmac_salt(b"a"));
  }

  #[test]
  fn salt_is_domain_separated() {
    use sha2::{Digest as _, Sha256};
    let plain: [u8; 32] = Sha256::digest(b"a").into();
    assert_ne!(
      hmac_salt(b"a"),
      plain,
      "salt must not be a bare SHA256 of the input"
    );
  }
}

/// Hardware-gated TPM2 tests. These need a real (or software) TPM:
///
/// ```sh
/// swtpm socket --tpm2 --tpmstate dir=$DIR \
///   --server port=2321 --ctrl type=tcp,port=2322 \
///   --flags not-need-init,startup-clear &
/// TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=2321" \
///   cargo test -p pyria-crypt -- --ignored --test-threads=1
/// ```
mod tpm2_hw {
  use super::*;
  use crate::hw::crypto::HwSeal;
  use crate::hw::tpm2::{DEFAULT_PCR_SLOTS, Tpm2Crypt};

  #[test]
  #[ignore = "requires a TPM (set TPM2TOOLS_TCTI, e.g. to a swtpm socket)"]
  fn enroll_and_hmac_deterministic() -> Result<()> {
    let (tpm, _blob) = Tpm2Crypt::enroll(DEFAULT_PCR_SLOTS)?;
    let a = tpm.salt()?;
    let b = tpm.salt()?;
    assert_eq!(a, b, "salt must be stable while PCRs are unchanged");
    let c = tpm.hmac(z(b"different input"))?;
    assert_ne!(a, c, "different inputs must produce different HMACs");
    Ok(())
  }

  #[test]
  #[ignore = "requires a TPM (set TPM2TOOLS_TCTI, e.g. to a swtpm socket)"]
  fn reopen_from_blob_yields_same_salt() -> Result<()> {
    let (tpm, blob) = Tpm2Crypt::enroll(DEFAULT_PCR_SLOTS)?;
    let original = tpm.salt()?;
    drop(tpm);
    let reopened = Tpm2Crypt::open(&blob)?;
    assert_eq!(
      original,
      reopened.salt()?,
      "blob must reconstruct the same key"
    );
    Ok(())
  }

  /// Binding PCR 16 to a value it doesn't hold yet: unusable now, usable
  /// once the PCR reaches that value. Models PCR 15 = 0 at unlock time.
  #[test]
  #[ignore = "requires a TPM (set TPM2TOOLS_TCTI, e.g. to a swtpm socket)"]
  fn expected_values_override_current_ones() -> Result<()> {
    use tss_esapi::{
      Context, TctiNameConf,
      handles::PcrHandle,
      interface_types::algorithm::HashingAlgorithm,
      structures::{Digest, DigestValues},
    };
    // PCR 16 is resettable but this test only needs its value to move
    let extend_with = [0x5Au8; 32];
    let mut ctx = Context::new(TctiNameConf::from_environment_variable()?)?;
    let (_, _, now) = ctx.pcr_read(
      tss_esapi::structures::PcrSelectionListBuilder::new()
        .with_selection(
          HashingAlgorithm::Sha256,
          &[tss_esapi::structures::PcrSlot::Slot16],
        )
        .build()?,
    )?;
    let mut current = [0u8; 32];
    current.copy_from_slice(now.value()[0].as_slice());
    let future = pcr::extend(&current, &extend_with);

    let (tpm, _) = Tpm2Crypt::enroll_expecting(&[16], &[(16, future)])?;
    assert!(
      tpm.salt().is_err(),
      "must not unlock before PCR 16 reaches the expected value"
    );

    let mut values = DigestValues::new();
    values.set(
      HashingAlgorithm::Sha256,
      Digest::try_from(extend_with.to_vec())?,
    );
    ctx.execute_with_nullauth_session(|ctx| ctx.pcr_extend(PcrHandle::Pcr16, values))?;
    assert!(
      tpm.salt().is_ok(),
      "must unlock once PCR 16 holds the expected value"
    );

    assert!(
      Tpm2Crypt::enroll_expecting(&[7], &[(16, future)]).is_err(),
      "unselected override must be refused"
    );
    Ok(())
  }

  /// The imported key's software HMAC must equal the TPM's, and the TPM
  /// side must still be gated by the (future-value) policy.
  #[test]
  #[ignore = "requires a TPM (set TPM2TOOLS_TCTI, e.g. to a swtpm socket)"]
  fn imported_key_matches_tpm_and_respects_future_policy() -> Result<()> {
    use tss_esapi::{
      Context, TctiNameConf,
      handles::PcrHandle,
      interface_types::algorithm::HashingAlgorithm,
      structures::{Digest, DigestValues, PcrSelectionListBuilder, PcrSlot},
    };
    // bound to current values: software and TPM must agree
    let (soft, blob) = Tpm2Crypt::enroll_imported(&[7], &[])?;
    let tpm = Tpm2Crypt::open(&blob)?;
    assert_eq!(soft.hmac(z(b"probe"))?, tpm.hmac(z(b"probe"))?);

    // bound to a future PCR 16: software works now, TPM only later
    let step = [0xA5u8; 32];
    let mut ctx = Context::new(TctiNameConf::from_environment_variable()?)?;
    let (_, _, now) = ctx.pcr_read(
      PcrSelectionListBuilder::new()
        .with_selection(HashingAlgorithm::Sha256, &[PcrSlot::Slot16])
        .build()?,
    )?;
    let mut current = [0u8; 32];
    current.copy_from_slice(now.value()[0].as_slice());
    let (soft, blob) = Tpm2Crypt::enroll_imported(&[16], &[(16, pcr::extend(&current, &step))])?;
    let expected = soft.hmac(z(b"probe"))?;
    let tpm = Tpm2Crypt::open(&blob)?;
    assert!(
      !tpm.policy_satisfied()?,
      "pre-check must see the policy fail"
    );
    assert!(tpm.hmac(z(b"probe")).is_err(), "policy must not hold yet");
    let mut values = DigestValues::new();
    values.set(HashingAlgorithm::Sha256, Digest::try_from(step.to_vec())?);
    ctx.execute_with_nullauth_session(|ctx| ctx.pcr_extend(PcrHandle::Pcr16, values))?;
    assert!(
      tpm.policy_satisfied()?,
      "pre-check must see the policy hold"
    );
    assert_eq!(tpm.hmac(z(b"probe"))?, expected);
    Ok(())
  }

  #[test]
  #[ignore = "requires a TPM (set TPM2TOOLS_TCTI, e.g. to a swtpm socket)"]
  fn foreign_primary_is_rejected() -> Result<()> {
    let (_, mut blob) = Tpm2Crypt::enroll(DEFAULT_PCR_SLOTS)?;
    assert!(blob.primary_name.is_some(), "enroll must pin the primary");
    blob.primary_name.as_mut().unwrap()[4] ^= 0xFF;
    assert!(
      Tpm2Crypt::open(&blob).is_err(),
      "a different primary must be refused"
    );
    Ok(())
  }

  /// Cross-validates the pure-software policy math in [crate::pcr] against
  /// what the TPM itself computes in a trial session at enrollment.
  #[test]
  #[ignore = "requires a TPM (set TPM2TOOLS_TCTI, e.g. to a swtpm socket)"]
  fn enrollment_policy_matches_software_prediction() -> Result<()> {
    use tss_esapi::{
      Context, TctiNameConf,
      interface_types::algorithm::HashingAlgorithm,
      structures::{PcrSelectionListBuilder, PcrSlot},
    };
    let slots: &[u8] = &[7, 11];

    // read the current PCR values directly
    let mut ctx = Context::new(TctiNameConf::from_environment_variable()?)?;
    let selection = PcrSelectionListBuilder::new()
      .with_selection(HashingAlgorithm::Sha256, &[PcrSlot::Slot7, PcrSlot::Slot11])
      .build()?;
    let (_, _, digests) = ctx.pcr_read(selection)?;
    let values: Vec<[u8; 32]> = digests
      .value()
      .iter()
      .map(|d| {
        let mut v = [0u8; 32];
        v.copy_from_slice(d.as_slice());
        v
      })
      .collect();
    drop(ctx);

    // predict the policy digest in software, then compare against what
    // enrollment's TPM trial session produced
    let composite = pcr::composite_digest(&values);
    let predicted = pcr::policy_pcr(&pcr::PCR_INITIAL, slots, &composite);
    let (_, blob) = Tpm2Crypt::enroll(slots)?;
    assert_eq!(
      blob.policy_digest.as_slice(),
      predicted,
      "software policy math must match the TPM's trial session",
    );
    Ok(())
  }

  #[test]
  #[ignore = "requires a TPM (set TPM2TOOLS_TCTI, e.g. to a swtpm socket)"]
  fn seal_unseal_roundtrip() -> Result<()> {
    let (tpm, _) = Tpm2Crypt::enroll(DEFAULT_PCR_SLOTS)?;
    let secret = z(b"a very secret 32ish byte value!");
    let sealed = tpm.seal(secret.clone())?;
    assert_ne!(sealed.as_slice(), secret.as_slice());
    assert_eq!(tpm.unseal(sealed)?, secret);
    Ok(())
  }

  /// Enrolls against the debug PCR (16), extends it, and verifies the policy
  /// stops both HMAC and unseal afterwards.
  #[test]
  #[ignore = "requires a TPM (set TPM2TOOLS_TCTI, e.g. to a swtpm socket)"]
  fn pcr_change_breaks_the_policy() -> Result<()> {
    use tss_esapi::{
      Context, TctiNameConf,
      handles::PcrHandle,
      interface_types::algorithm::HashingAlgorithm,
      structures::{Digest, DigestValues},
    };
    let (tpm, _) = Tpm2Crypt::enroll(&[16])?;
    let secret = z(b"sealed against pcr 16");
    let sealed = tpm.seal(secret.clone())?;
    assert!(
      tpm.salt().is_ok(),
      "policy must hold before the PCR changes"
    );
    assert_eq!(tpm.unseal(sealed.clone())?, secret);

    let mut ctx = Context::new(TctiNameConf::from_environment_variable()?)?;
    let mut values = DigestValues::new();
    values.set(
      HashingAlgorithm::Sha256,
      Digest::try_from(vec![0xFFu8; 32])?,
    );
    ctx.execute_with_nullauth_session(|ctx| ctx.pcr_extend(PcrHandle::Pcr16, values))?;
    drop(ctx);

    assert!(tpm.salt().is_err(), "HMAC must fail after the PCR changed");
    assert!(
      tpm.unseal(sealed).is_err(),
      "unseal must fail after the PCR changed"
    );
    Ok(())
  }
}
