//! libcryptsetup token handler for `pyria-hybrid` tokens.
//!
//! This crate is `libpyria_luks_token.so`; `shim.c` wraps it into
//! `libcryptsetup-token-pyria-hybrid.so`, because libcryptsetup resolves
//! handlers with `dlvsym(…, "CRYPTSETUP_TOKEN_1.0")` and rustc's own
//! (anonymous) version script can't be combined with a named one. The shim
//! is linked by nix/workspace.nix.
//! libcryptsetup loads it
//! when it meets a token of that type, which is how stock
//! `systemd-cryptsetup` (and `cryptsetup open --token-only`) unlock a pyria
//! keyslot: systemd asks for the "token PIN", passes it here as `pin`, and
//! this handler turns PIN + TPM into the keyslot passphrase.
//!
//! Error codes follow libcryptsetup's contract:
//! - `-ENOANO`: a PIN (the pyria passphrase) is required.
//! - `-EAGAIN`: the TPM is missing, or its policy doesn't hold (wrong PCRs),
//!   so the caller should fall back to another keyslot (the recovery
//!   passphrase). Also returned for FIDO2 tokens, which only
//!   `pyria luks key-file` can open (it needs the key's PIN and a touch).
//! - `-EINVAL`: the token is malformed.
//!
//! A wrong passphrase isn't detected here: it yields a key that opens no
//! keyslot, and libcryptsetup reports `-EPERM` for that itself.

use std::{
  ffi::{CStr, c_char, c_int, c_void},
  panic::{AssertUnwindSafe, catch_unwind},
  sync::Arc,
};

use libcryptsetup_rs_sys::{crypt_device, crypt_token_json_get};
use pyria_crypt::hw::tpm2::Tpm2KeyBlob;
use pyria_crypt::hw::{crypto::HwHmac, tpm2::Tpm2Crypt};
use pyria_luks::{PyriaToken, derive_keyslot_key};
use zeroize::Zeroize;

fn log(msg: &str) {
  // systemd-cryptsetup's stderr ends up in the journal
  eprintln!("pyria-hybrid token: {msg}");
}

fn token_json(cd: *mut crypt_device, token: c_int) -> Result<serde_json::Value, c_int> {
  let mut json: *const c_char = std::ptr::null();
  // SAFETY: cd and token come straight from libcryptsetup
  let r = unsafe { crypt_token_json_get(cd, token, &mut json) };
  if r < 0 {
    return Err(r);
  }
  if json.is_null() {
    return Err(-libc::EINVAL);
  }
  // SAFETY: libcryptsetup returns a NUL-terminated string it owns
  let text = unsafe { CStr::from_ptr(json) }
    .to_str()
    .map_err(|_| -libc::EINVAL)?;
  serde_json::from_str(text).map_err(|_| -libc::EINVAL)
}

fn derive(
  cd: *mut crypt_device,
  token: c_int,
  pin: &[u8],
) -> Result<zeroize::Zeroizing<[u8; 64]>, c_int> {
  let json = token_json(cd, token)?;
  let token = PyriaToken::from_json(&json).map_err(|e| {
    log(&format!("malformed token: {e}"));
    -libc::EINVAL
  })?;
  if token.fido2.is_some() {
    // the plugin interface carries one PIN (the pyria passphrase); there's
    // no way to also ask for the security key's PIN and a touch here
    log("FIDO2 slots are opened by `pyria luks key-file`, not the token plugin");
    return Err(-libc::EAGAIN);
  }
  let tpm: Option<Arc<dyn HwHmac>> = match &token.tpm2 {
    Some(factor) => {
      let blob = Tpm2KeyBlob::from(factor);
      let tpm = Tpm2Crypt::open(&blob).map_err(|e| {
        log(&format!("TPM2 unavailable: {e}"));
        -libc::EAGAIN
      })?;
      Some(Arc::new(tpm))
    }
    None => None,
  };
  derive_keyslot_key(&token, pin, tpm).map_err(|e| {
    // with valid inputs the only thing that fails here is the TPM refusing
    // the policy, i.e. the boot state isn't the enrolled one
    log(&format!(
      "key derivation failed (TPM policy not satisfied?): {e}"
    ));
    -libc::EAGAIN
  })
}

/// # Safety
/// Called by libcryptsetup with valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pyria_token_open_pin(
  cd: *mut crypt_device,
  token: c_int,
  pin: *const c_char,
  pin_size: usize,
  buffer: *mut *mut c_char,
  buffer_len: *mut usize,
  _usrptr: *mut c_void,
) -> c_int {
  if pin.is_null() || pin_size == 0 {
    return -libc::ENOANO;
  }
  if buffer.is_null() || buffer_len.is_null() {
    return -libc::EINVAL;
  }
  // SAFETY: libcryptsetup guarantees pin points at pin_size bytes
  let pin = unsafe { std::slice::from_raw_parts(pin.cast::<u8>(), pin_size) };
  // never unwind across the C boundary
  let key = match catch_unwind(AssertUnwindSafe(|| derive(cd, token, pin))) {
    Ok(Ok(key)) => key,
    Ok(Err(r)) => return r,
    Err(_) => {
      log("internal panic");
      return -libc::EINVAL;
    }
  };
  // libcryptsetup frees the buffer through cryptsetup_token_buffer_free
  // (or free() if that's missing), so it has to come from malloc
  // SAFETY: plain malloc of a non-zero size, checked for NULL
  let out = unsafe { libc::malloc(key.len()) }.cast::<u8>();
  if out.is_null() {
    return -libc::ENOMEM;
  }
  // SAFETY: out has key.len() bytes
  unsafe {
    std::ptr::copy_nonoverlapping(key.as_ptr(), out, key.len());
    *buffer = out.cast();
    *buffer_len = key.len();
  }
  0
}

/// # Safety
/// Called by libcryptsetup with valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pyria_token_open(
  _cd: *mut crypt_device,
  _token: c_int,
  _buffer: *mut *mut c_char,
  _buffer_len: *mut usize,
  _usrptr: *mut c_void,
) -> c_int {
  // the passphrase is always a factor
  -libc::ENOANO
}

/// # Safety
/// `buffer` must have been returned by [pyria_token_open_pin].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pyria_token_buffer_free(buffer: *mut c_void, buffer_len: usize) {
  if buffer.is_null() {
    return;
  }
  // SAFETY: buffer has buffer_len bytes, allocated by us with malloc
  unsafe {
    std::slice::from_raw_parts_mut(buffer.cast::<u8>(), buffer_len).zeroize();
    libc::free(buffer);
  }
}

/// # Safety
/// `json` is a NUL-terminated string from libcryptsetup.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pyria_token_validate(
  _cd: *mut crypt_device,
  json: *const c_char,
) -> c_int {
  if json.is_null() {
    return -libc::EINVAL;
  }
  // SAFETY: as above
  let Ok(text) = unsafe { CStr::from_ptr(json) }.to_str() else {
    return -libc::EINVAL;
  };
  match parse(text) {
    Ok(_) => 0,
    Err(e) => {
      log(&format!("invalid token: {e}"));
      -libc::EINVAL
    }
  }
}

fn parse(text: &str) -> Result<PyriaToken, String> {
  let value: serde_json::Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
  PyriaToken::from_json(&value).map_err(|e| e.to_string())
}

/// # Safety
/// `json` is a NUL-terminated string from libcryptsetup.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pyria_token_dump(_cd: *mut crypt_device, json: *const c_char) {
  if json.is_null() {
    return;
  }
  // SAFETY: as above
  let Ok(text) = unsafe { CStr::from_ptr(json) }.to_str() else {
    return;
  };
  let Ok(token) = parse(text) else { return };
  // libcryptsetup prints the type and keyslots itself
  println!("\tpyria version: {}", token.version);
  println!(
    "\targon2id:      m={} KiB, t={}, p={}",
    token.argon2.m_cost, token.argon2.t_cost, token.argon2.p_cost
  );
  println!("\tfactors:       {}", token.factor());
  if let Some(t) = &token.tpm2 {
    println!("\ttpm2 pcrs:     {:?}", t.pcrs);
  }
  if let Some(f) = &token.fido2 {
    println!("\tfido2 rp:      {}", f.rp_id);
    println!(
      "\tfido2 needs:   {}",
      match (f.client_pin, f.user_presence) {
        (true, true) => "PIN + touch",
        (true, false) => "PIN",
        (false, true) => "touch",
        (false, false) => "nothing",
      }
    );
  }
}

#[unsafe(no_mangle)]
pub extern "C" fn pyria_token_version() -> *const c_char {
  c"pyria-hybrid 0.2.0".as_ptr()
}
