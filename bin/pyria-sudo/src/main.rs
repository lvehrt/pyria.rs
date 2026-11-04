//! `sudo`, implemented as a front-end for systemd's `run0`. Not setuid.

use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitCode};

use pyria_sudo::{Action, translate};

/// run0 is resolved through PATH unless the package pins it at build time.
const RUN0: &str = match option_env!("PYRIA_SUDO_RUN0") {
  Some(path) => path,
  None => "run0",
};

fn main() -> ExitCode {
  let args: Vec<OsString> = std::env::args_os().skip(1).collect();
  match translate(RUN0.as_ref(), &args, std::env::vars_os()) {
    Action::Print(text) => {
      println!("{text}");
      ExitCode::SUCCESS
    }
    Action::Fail(text) => {
      eprintln!("{text}");
      ExitCode::FAILURE
    }
    Action::Exec(argv) if argv.is_empty() => ExitCode::SUCCESS,
    Action::Exec(argv) => {
      let err = Command::new(&argv[0]).args(&argv[1..]).exec();
      eprintln!("sudo: failed to run {}: {err}", argv[0].to_string_lossy());
      ExitCode::from(127)
    }
  }
}
