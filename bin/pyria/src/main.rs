//! `pyria`: installer and system manager for pyria.nix systems. For now it
//! only manages pyria LUKS2 keyslots.

use std::path::{Path, PathBuf};

use anyhow::Context;
use clap::{Args, Parser, Subcommand};
use pyria_luks::{Argon2Params, EnrollOptions};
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
  /// Add a pyria keyslot (passphrase AND TPM2) to an existing LUKS2 volume
  Enroll(EnrollArgs),
  /// Unlock a volume through the pyria token, like systemd-cryptsetup would
  /// (needs libcryptsetup-token-pyria-hybrid.so on the library path)
  Open(OpenArgs),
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

fn main() -> anyhow::Result<()> {
  match Cli::parse().command {
    Command::Luks(Luks::Enroll(a)) => {
      let existing = secret(&a.existing_key_file, "existing passphrase", false)?;
      let new = secret(&a.passphrase_file, "new pyria passphrase", true)?;
      let opts = EnrollOptions {
        tpm2_pcrs: (!a.no_tpm2).then_some(a.tpm2_pcrs),
        pcr15_must_be_zero: !a.no_pcr15_zero,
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
    }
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
  Ok(())
}
