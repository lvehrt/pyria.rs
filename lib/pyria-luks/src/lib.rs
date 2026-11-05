//! `pyria-luks`: pyria's multi-factor LUKS2 keyslots.
//!
//! A pyria keyslot is an ordinary LUKS2 keyslot whose passphrase is a
//! 64-byte key derived from *all* enrolled factors at once (passphrase AND
//! TPM2, …), next to a LUKS2 token of type [token::TOKEN_TYPE] that records
//! the non-secret inputs needed to re-derive it. Unlocking goes through the
//! standard libcryptsetup token-plugin interface (see the
//! `pyria-luks-token` crate), so stock `systemd-cryptsetup` in the initrd
//! unlocks it without any pyria-specific unlock service.
//!
//! systemd-cryptenroll's own tokens are OR-ed: each one unlocks alone. The
//! reason this crate exists is the AND: no single factor is enough.

pub mod enroll;
pub mod hex;
pub mod recipe;
pub mod token;

pub use enroll::{DeriveError, EnrollOptions, derive_verified_key, enroll, open_with_token};
pub use recipe::derive_keyslot_key;
pub use token::{Argon2Params, PyriaToken, TOKEN_TYPE};
