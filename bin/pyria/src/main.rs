//! `pyria`: installer and system manager for pyria.nix systems. For now it
//! only manages pyria LUKS2 keyslots.

use std::{
  path::{Path, PathBuf},
  process::ExitCode,
  sync::Arc,
  time::Duration,
};

use anyhow::Context;
use clap::{Args, Parser, Subcommand};
use pyria_crypt::hw::{
  crypto::HwHmac,
  fido2::{self, Fido2Crypt, Fido2Device, Fido2Failure},
};
use pyria_luks::{Argon2Params, DeriveError, EnrollOptions, FactorKind, Fido2Enroll, Slot};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "pyria", version, about = "manage pyria.nix systems")]
struct Cli {
  #[command(subcommand)]
  command: Command,
}

#[derive(Subcommand)]
enum Command {
  /// Multi-factor LUKS2 keyslots
  #[command(subcommand)]
  Luks(Luks),
}

#[derive(Subcommand)]
enum Luks {
  /// Add a pyria keyslot (passphrase AND TPM2, or passphrase AND FIDO2) to
  /// an existing LUKS2 volume
  Enroll(EnrollArgs),
  /// Unlock a volume through the pyria token, like systemd-cryptsetup would
  /// (TPM2 slots only; needs libcryptsetup-token-pyria-hybrid.so on the
  /// library path)
  Open(OpenArgs),
  /// Derive a keyslot key into a key file for systemd-cryptsetup. Used in
  /// the initrd when tpm2-measure-pcr=yes, which makes systemd skip token
  /// plugins. Tries the TPM2 slots whose policy holds right now first, then
  /// the FIDO2 slots. Exits 0 with the key written, 1 after too many wrong
  /// passphrases, 2 when no hardware factor is usable (let systemd ask for
  /// the recovery passphrase instead).
  KeyFile(KeyFileArgs),
  /// Show the pyria keyslots on a volume, and its other keyslots
  List(Device),
  /// Remove a pyria keyslot and its token (e.g. before re-enrolling after a
  /// firmware or secure boot change)
  Remove(RemoveArgs),
}

#[derive(Args)]
struct Device {
  /// The LUKS2 data device
  device: PathBuf,
  /// Detached LUKS2 header, if any
  #[arg(long)]
  header: Option<PathBuf>,
}

#[derive(Args)]
struct EnrollArgs {
  #[command(flatten)]
  device: Device,
  /// File holding an existing passphrase that authorizes adding a keyslot
  /// (default: prompt)
  #[arg(long)]
  existing_key_file: Option<PathBuf>,
  /// File holding the new pyria passphrase (default: prompt twice)
  #[arg(long)]
  passphrase_file: Option<PathBuf>,
  /// PCRs to bind the TPM2 factor to
  #[arg(long, value_delimiter = ',', default_value = "7,15")]
  tpm2_pcrs: Vec<u8>,
  /// Enroll without a TPM2 factor (testing only: no stronger than a plain
  /// passphrase keyslot)
  #[arg(long, conflicts_with = "tpm2_pcrs")]
  no_tpm2: bool,
  /// Bind PCR 15 to its current value instead of requiring all zeroes
  #[arg(long)]
  no_pcr15_zero: bool,
  /// Use a FIDO2 security key as the hardware factor instead of the TPM2.
  /// Every unlock then needs the key's PIN and a touch.
  #[arg(long, conflicts_with_all = ["tpm2_pcrs", "no_tpm2", "no_pcr15_zero"])]
  fido2: bool,
  /// hidraw path of the security key (default: the only one plugged in)
  #[arg(long, requires = "fido2")]
  fido2_device: Option<String>,
  /// File holding the security key's PIN (default: prompt)
  #[arg(long, requires = "fido2")]
  fido2_pin_file: Option<PathBuf>,
  /// Enroll the security key touch-only, without its PIN
  #[arg(long, requires = "fido2", conflicts_with = "fido2_pin_file")]
  fido2_no_pin: bool,
  /// Relying-party id for the FIDO2 credential
  #[arg(long, requires = "fido2", default_value = fido2::DEFAULT_RP_ID)]
  fido2_rp_id: String,
  /// Argon2id memory cost in KiB
  #[arg(long, default_value_t = Argon2Params::DEFAULT.m_cost)]
  argon2_memory: u32,
  /// Argon2id passes
  #[arg(long, default_value_t = Argon2Params::DEFAULT.t_cost)]
  argon2_time: u32,
  /// Argon2id lanes
  #[arg(long, default_value_t = Argon2Params::DEFAULT.p_cost)]
  argon2_lanes: u32,
  /// Allow argon2 costs below the built-in minimum (testing only)
  #[arg(long)]
  allow_weak_argon2: bool,
}

#[derive(Args)]
struct OpenArgs {
  #[command(flatten)]
  device: Device,
  /// Device-mapper name; omit to only check that the token unlocks
  name: Option<String>,
  /// File holding the pyria passphrase (default: prompt)
  #[arg(long)]
  passphrase_file: Option<PathBuf>,
}

#[derive(Args)]
struct KeyFileArgs {
  #[command(flatten)]
  device: Device,
  /// Where to write the key (mode 0400), e.g. /run/cryptsetup-keys.d/root.key
  #[arg(long)]
  output: PathBuf,
  /// File holding the pyria passphrase; default: ask via systemd-ask-password
  #[arg(long)]
  passphrase_file: Option<PathBuf>,
  /// File holding the security key's PIN; default: ask via systemd-ask-password
  #[arg(long)]
  fido2_pin_file: Option<PathBuf>,
  /// Passphrase (and PIN) attempts when asking interactively
  #[arg(long, default_value_t = 3)]
  tries: u32,
  /// Seconds to wait for a security key to be plugged in when only a FIDO2
  /// slot can open the volume
  #[arg(long, default_value_t = 30)]
  fido2_timeout: u64,
}

#[derive(Args)]
struct RemoveArgs {
  #[command(flatten)]
  device: Device,
  /// The pyria token to remove (see `pyria luks list`)
  #[arg(long)]
  token: u32,
  /// Don't ask for confirmation
  #[arg(long)]
  yes: bool,
}

fn read_secret_file(path: &Path) -> anyhow::Result<Zeroizing<Vec<u8>>> {
  let mut data =
    Zeroizing::new(std::fs::read(path).with_context(|| format!("reading {}", path.display()))?);
  // a trailing newline from `echo` is almost never meant to be part of it
  if data.last() == Some(&b'\n') {
    data.pop();
  }
  Ok(data)
}

fn secret(
  file: &Option<PathBuf>,
  prompt: &str,
  confirm: bool,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
  if let Some(path) = file {
    return read_secret_file(path);
  }
  let mut input = dialoguer::Password::new().with_prompt(prompt);
  if confirm {
    input = input.with_confirmation("repeat", "passphrases don't match");
  }
  Ok(Zeroizing::new(input.interact()?.into_bytes()))
}

fn pin_string(pin: Zeroizing<Vec<u8>>) -> anyhow::Result<Zeroizing<String>> {
  let pin = String::from_utf8(pin.to_vec()).context("the PIN is not valid UTF-8")?;
  Ok(Zeroizing::new(pin))
}

/// Ask through systemd's password agents (console, plymouth, …), which is
/// what works in the initrd.
fn ask_password(id: &str, prompt: &str) -> anyhow::Result<Zeroizing<Vec<u8>>> {
  let out = std::process::Command::new("systemd-ask-password")
    .arg(format!("--id={id}"))
    .arg("--timeout=0")
    .arg(prompt)
    .stderr(std::process::Stdio::inherit())
    .output()
    .context("running systemd-ask-password")?;
  anyhow::ensure!(out.status.success(), "systemd-ask-password failed");
  let mut pass = Zeroizing::new(out.stdout);
  // systemd-ask-password terminates the answer with a newline
  if pass.last() == Some(&b'\n') {
    pass.pop();
  }
  Ok(pass)
}

/// Where key-file gets its secrets from: files (tests, one try) or prompts.
struct Prompter<'a> {
  device: &'a Path,
  passphrase_file: Option<&'a Path>,
  pin_file: Option<&'a Path>,
  tries: u32,
}

impl Prompter<'_> {
  fn passphrase(&self, what: &str) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    match self.passphrase_file {
      Some(path) => read_secret_file(path),
      None => ask_password(
        &format!("pyria-luks:{}", self.device.display()),
        &format!(
          "Please enter pyria passphrase for {} ({what}):",
          self.device.display()
        ),
      ),
    }
  }

  fn pin(&self) -> anyhow::Result<Zeroizing<String>> {
    pin_string(match self.pin_file {
      Some(path) => read_secret_file(path)?,
      None => ask_password(
        &format!("pyria-luks-fido2-pin:{}", self.device.display()),
        &format!(
          "Please enter security key PIN for {} (then touch the key):",
          self.device.display()
        ),
      )?,
    })
  }

  fn passphrase_tries(&self) -> u32 {
    if self.passphrase_file.is_some() {
      1
    } else {
      self.tries.max(1)
    }
  }

  fn pin_tries(&self) -> u32 {
    if self.pin_file.is_some() {
      1
    } else {
      self.tries.max(1)
    }
  }
}

fn write_key_file(path: &Path, key: &[u8]) -> anyhow::Result<()> {
  use std::io::Write;
  use std::os::unix::fs::OpenOptionsExt;
  if let Some(dir) = path.parent() {
    std::fs::create_dir_all(dir)?;
  }
  let mut f = std::fs::OpenOptions::new()
    .write(true)
    .create(true)
    .truncate(true)
    .mode(0o400)
    .open(path)
    .with_context(|| format!("creating {}", path.display()))?;
  f.write_all(key)?;
  Ok(())
}

/// How one slot's attempt ended.
enum Outcome {
  /// key written
  Opened,
  /// out of passphrase (or PIN) attempts: stop, don't fall back
  Exhausted,
  /// this slot's hardware can't help on this boot: try the next slot
  Unavailable,
}

const EXIT_EXHAUSTED: u8 = 1;
const EXIT_NO_HARDWARE: u8 = 2;

fn key_file(a: KeyFileArgs) -> anyhow::Result<ExitCode> {
  let data = a.device.device.as_path();
  let header = a.device.header.as_deref();
  let prompt = Prompter {
    device: data,
    passphrase_file: a.passphrase_file.as_deref(),
    pin_file: a.fido2_pin_file.as_deref(),
    tries: a.tries,
  };
  let scan = pyria_luks::scan(data, header)?;
  for (id, why) in &scan.invalid {
    eprintln!("pyria: ignoring token {id}: {why}");
  }
  let of_kind = |kind| {
    scan
      .slots
      .iter()
      .filter(move |s: &&Slot| s.token.factor() == kind)
  };

  let done = |outcome: Outcome| match outcome {
    Outcome::Opened => Some(ExitCode::SUCCESS),
    Outcome::Exhausted => Some(ExitCode::from(EXIT_EXHAUSTED)),
    Outcome::Unavailable => None,
  };

  // 1. TPM2: only slots whose policy holds right now, checked before
  //    asking for anything
  for slot in of_kind(FactorKind::Tpm2) {
    match pyria_luks::open_tpm2(slot) {
      Ok(tpm) => {
        let tpm: Arc<dyn HwHmac> = Arc::new(tpm);
        let outcome = passphrase_loop(&a.output, data, header, slot, &prompt, "TPM2", || {
          Some(tpm.clone())
        })?;
        if let Some(code) = done(outcome) {
          return Ok(code);
        }
      }
      Err(e) => eprintln!(
        "pyria: TPM2 slot (keyslot {}) can't open on this boot: {e}",
        slot.keyslot
      ),
    }
  }

  // 2. FIDO2
  let fido_slots: Vec<&Slot> = of_kind(FactorKind::Fido2).collect();
  if !fido_slots.is_empty()
    && let Some(code) = done(fido2_unlock(&a, data, header, &fido_slots, &prompt)?)
  {
    return Ok(code);
  }

  // 3. passphrase-only slots (testing)
  for slot in of_kind(FactorKind::None) {
    let outcome = passphrase_loop(
      &a.output,
      data,
      header,
      slot,
      &prompt,
      "passphrase only",
      || None,
    )?;
    if let Some(code) = done(outcome) {
      return Ok(code);
    }
  }

  eprintln!(
    "pyria: no pyria slot can open {} on this boot",
    data.display()
  );
  Ok(ExitCode::from(EXIT_NO_HARDWARE))
}

/// Ask for the passphrase up to `tries` times for a slot whose hardware is
/// ready. `hw` hands out the hardware for each attempt.
fn passphrase_loop(
  output: &Path,
  data: &Path,
  header: Option<&Path>,
  slot: &Slot,
  prompt: &Prompter,
  what: &str,
  hw: impl Fn() -> Option<Arc<dyn HwHmac>>,
) -> anyhow::Result<Outcome> {
  let tries = prompt.passphrase_tries();
  for attempt in 1..=tries {
    let pass = prompt.passphrase(what)?;
    match pyria_luks::derive_verified(data, header, slot, &pass, hw()) {
      Ok(key) => {
        write_key_file(output, key.as_slice())?;
        eprintln!(
          "pyria: key for keyslot {} ({}) written to {}",
          slot.keyslot,
          slot.token.factor(),
          output.display()
        );
        return Ok(Outcome::Opened);
      }
      Err(DeriveError::WrongPassphrase) => {
        eprintln!("pyria: wrong passphrase (attempt {attempt}/{tries})");
      }
      Err(DeriveError::Hardware(e)) => {
        eprintln!("pyria: TPM2 refused (keyslot {}): {e:#}", slot.keyslot);
        return Ok(Outcome::Unavailable);
      }
      Err(DeriveError::Fido2(e)) => {
        eprintln!("pyria: {e}");
        return Ok(Outcome::Unavailable);
      }
      Err(DeriveError::Other(e)) => return Err(e),
    }
  }
  Ok(Outcome::Exhausted)
}

/// Find a plugged-in key that holds one of the FIDO2 slots' credentials,
/// then ask for its PIN and the passphrase.
fn fido2_unlock(
  a: &KeyFileArgs,
  data: &Path,
  header: Option<&Path>,
  slots: &[&Slot],
  prompt: &Prompter,
) -> anyhow::Result<Outcome> {
  if fido2::devices().is_empty() {
    eprintln!(
      "pyria: plug in your security key to unlock {} (waiting {} s)",
      data.display(),
      a.fido2_timeout
    );
  }
  let mut devices = fido2::wait_for_devices(Duration::from_secs(a.fido2_timeout));
  if devices.is_empty() {
    eprintln!("pyria: no security key showed up");
    return Ok(Outcome::Unavailable);
  }
  // pair a key with a slot it holds the credential for (silent probe)
  let mut pick = None;
  'outer: for (d, device) in devices.iter().enumerate() {
    for slot in slots {
      let Some(cred) = pyria_luks::fido2_credential(slot) else {
        continue;
      };
      match device.has_credential(&cred) {
        Ok(true) => {
          pick = Some((d, *slot, cred));
          break 'outer;
        }
        Ok(false) => {}
        Err(e) => eprintln!("pyria: probing {}: {e:#}", device.path()),
      }
    }
  }
  let Some((d, slot, cred)) = pick else {
    eprintln!("pyria: no plugged-in security key holds an enrolled credential");
    return Ok(Outcome::Unavailable);
  };
  let device: Fido2Device = devices.swap_remove(d);
  eprintln!(
    "pyria: using {} {} for keyslot {}",
    device.path(),
    device.product(),
    slot.keyslot
  );

  let mut device = Some(device);
  let mut pin: Zeroizing<Option<String>> = Zeroizing::new(None);
  let mut pin_attempts = 0;
  let mut pass_attempts = 0;
  let (pin_tries, pass_tries) = (prompt.pin_tries(), prompt.passphrase_tries());
  loop {
    if cred.client_pin && pin.is_none() {
      if pin_attempts >= pin_tries {
        return Ok(Outcome::Exhausted);
      }
      pin_attempts += 1;
      *pin = Some(prompt.pin()?.to_string());
    }
    if pass_attempts >= pass_tries {
      return Ok(Outcome::Exhausted);
    }
    let pass = prompt.passphrase("FIDO2 security key")?;
    // single-threaded; a libfido2 handle is neither Send nor Sync
    #[allow(clippy::arc_with_non_send_sync)]
    let crypt = Arc::new(Fido2Crypt::open(
      device
        .take()
        .expect("device is handed back after every attempt"),
      pin.clone(),
      cred.clone(),
    )?);
    eprintln!("pyria: touch your security key now");
    let result = pyria_luks::derive_verified(data, header, slot, &pass, Some(crypt.clone()));
    device = Some(
      Arc::try_unwrap(crypt)
        .map_err(|_| anyhow::anyhow!("security key handle still in use"))?
        .into_device(),
    );
    match result {
      Ok(key) => {
        write_key_file(&a.output, key.as_slice())?;
        eprintln!(
          "pyria: key for keyslot {} (passphrase + FIDO2) written to {}",
          slot.keyslot,
          a.output.display()
        );
        return Ok(Outcome::Opened);
      }
      Err(DeriveError::WrongPassphrase) => {
        pass_attempts += 1;
        eprintln!("pyria: wrong passphrase (attempt {pass_attempts}/{pass_tries})");
      }
      Err(DeriveError::Fido2(Fido2Failure::WrongPin { retries })) => {
        // the passphrase wasn't checked yet: don't count it
        eprintln!(
          "pyria: wrong security key PIN (attempt {pin_attempts}/{pin_tries}{})",
          retries
            .map(|r| format!(", {r} left on the key"))
            .unwrap_or_default()
        );
        *pin = None;
      }
      Err(DeriveError::Fido2(Fido2Failure::Timeout)) => {
        pass_attempts += 1;
        eprintln!("pyria: the security key wasn't touched in time");
      }
      Err(DeriveError::Fido2(e)) => {
        eprintln!("pyria: {e}");
        return Ok(Outcome::Unavailable);
      }
      Err(DeriveError::Hardware(e)) => {
        eprintln!("pyria: {e:#}");
        return Ok(Outcome::Unavailable);
      }
      Err(DeriveError::Other(e)) => return Err(e),
    }
  }
}

fn list(d: Device) -> anyhow::Result<()> {
  let scan = pyria_luks::scan(&d.device, d.header.as_deref())?;
  if scan.slots.is_empty() {
    println!("no pyria keyslots");
  }
  for slot in &scan.slots {
    let t = &slot.token;
    let detail = match (&t.tpm2, &t.fido2) {
      (Some(tpm), _) => format!(
        "PCRs {}",
        tpm
          .pcrs
          .iter()
          .map(u8::to_string)
          .collect::<Vec<_>>()
          .join(",")
      ),
      (None, Some(f)) => format!(
        "{}, credential {}…",
        match (f.client_pin, f.user_presence) {
          (true, true) => "PIN + touch",
          (true, false) => "PIN",
          (false, true) => "touch",
          (false, false) => "no checks",
        },
        pyria_luks::hex::encode(&f.credential_id[..f.credential_id.len().min(8)])
      ),
      (None, None) => "testing only".into(),
    };
    println!(
      "token {:<2} keyslot {:<2} {:<20} {}  (argon2id {} MiB, t={}, p={}; token v{})",
      slot.token_id,
      slot.keyslot,
      t.factor().to_string(),
      detail,
      t.argon2.m_cost / 1024,
      t.argon2.t_cost,
      t.argon2.p_cost,
      t.version
    );
  }
  for (id, why) in &scan.invalid {
    println!("token {id:<2} invalid pyria token: {why}");
  }
  let others = scan.other_keyslots();
  if others.is_empty() {
    println!(
      "other keyslots: none. Every way in needs hardware; add a recovery passphrase (cryptsetup luksAddKey)"
    );
  } else {
    println!(
      "other keyslots: {} (recovery passphrase, systemd-cryptenroll, …)",
      others
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(", ")
    );
  }
  Ok(())
}

fn remove(r: RemoveArgs) -> anyhow::Result<()> {
  let scan = pyria_luks::scan(&r.device.device, r.device.header.as_deref())?;
  let slot = scan
    .slots
    .iter()
    .find(|s| s.token_id == r.token)
    .ok_or_else(|| anyhow::anyhow!("token {} is not a valid pyria token", r.token))?;
  if !r.yes {
    let ok = dialoguer::Confirm::new()
      .with_prompt(format!(
        "remove token {} and keyslot {} ({}) from {}?",
        slot.token_id,
        slot.keyslot,
        slot.token.factor(),
        r.device.device.display()
      ))
      .default(false)
      .interact()?;
    anyhow::ensure!(ok, "cancelled");
  }
  let keyslot = pyria_luks::remove(&r.device.device, r.device.header.as_deref(), r.token)?;
  println!("removed token {} and keyslot {keyslot}", r.token);
  Ok(())
}

fn enroll(a: EnrollArgs) -> anyhow::Result<()> {
  let existing = secret(&a.existing_key_file, "existing passphrase", false)?;
  let new = secret(&a.passphrase_file, "new pyria passphrase", true)?;
  let fido2 = if a.fido2 {
    let pin = if a.fido2_no_pin {
      None
    } else {
      Some(pin_string(secret(&a.fido2_pin_file, "security key PIN", false)?)?.to_string())
    };
    println!("touch your security key when it blinks (twice: create, then derive)");
    Some(Fido2Enroll {
      device: a.fido2_device,
      pin: Zeroizing::new(pin),
      rp_id: a.fido2_rp_id,
    })
  } else {
    None
  };
  let opts = EnrollOptions {
    tpm2_pcrs: (!a.no_tpm2 && !a.fido2).then_some(a.tpm2_pcrs),
    pcr15_must_be_zero: !a.no_pcr15_zero,
    fido2,
    argon2: Argon2Params {
      m_cost: a.argon2_memory,
      t_cost: a.argon2_time,
      p_cost: a.argon2_lanes,
    },
    allow_weak_argon2: a.allow_weak_argon2,
  };
  let (keyslot, token) = pyria_luks::enroll(
    &a.device.device,
    a.device.header.as_deref(),
    &existing,
    &new,
    &opts,
  )?;
  println!("enrolled keyslot {keyslot} with token {token}");
  Ok(())
}

fn main() -> anyhow::Result<ExitCode> {
  match Cli::parse().command {
    Command::Luks(Luks::KeyFile(a)) => return key_file(a),
    Command::Luks(Luks::Enroll(a)) => enroll(a)?,
    Command::Luks(Luks::List(d)) => list(d)?,
    Command::Luks(Luks::Remove(r)) => remove(r)?,
    Command::Luks(Luks::Open(a)) => {
      let pass = secret(&a.passphrase_file, "pyria passphrase", false)?;
      let keyslot = pyria_luks::open_with_token(
        &a.device.device,
        a.device.header.as_deref(),
        a.name.as_deref(),
        &pass,
      )?;
      match a.name {
        Some(name) => println!("opened {name} via keyslot {keyslot}"),
        None => println!("token unlocks keyslot {keyslot}"),
      }
    }
  }
  Ok(ExitCode::SUCCESS)
}
