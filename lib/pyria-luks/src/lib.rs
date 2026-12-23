//! `pyria-luks`: pyria's multi-factor LUKS2 keyslots.
//!
//! A pyria keyslot is an ordinary LUKS2 keyslot whose passphrase is a
//! 64-byte key derived from the passphrase AND a hardware factor (TPM2 or
//! FIDO2), next to a LUKS2 token of type [token::TOKEN_TYPE] that records
//! the non-secret inputs needed to re-derive it. Two ways to unlock:
//!
//! - in-process ([unlock]), which `pyria luks key-file` uses in the initrd to
//!   hand stock `systemd-cryptsetup` a key file (the only way that works
//!   with `tpm2-measure-pcr=yes`);
//! - the standard libcryptsetup token-plugin interface (the
//!   `pyria-luks-token` crate), for TPM2 slots without PCR 15 measurement.
//!
//! systemd-cryptenroll's own tokens are OR-ed: each one unlocks alone. The
//! reason this crate exists is the AND: no single factor is enough.
//! See `docs/crypto/hybrid-enrollment.md`.

pub mod enroll;
pub mod hex;
pub mod recipe;
pub mod token;
pub mod unlock;

pub use enroll::{
  EnrollOptions, Fido2Enroll, Slot, SlotScan, enroll, open_with_token, pick_fido2_device, remove,
  scan,
};
pub use recipe::derive_keyslot_key;
pub use token::{Argon2Params, FactorKind, PyriaToken, TOKEN_TYPE};
pub use unlock::{DeriveError, derive_verified, fido2_credential, open_tpm2};
