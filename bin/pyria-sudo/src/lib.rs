//! Translate a `sudo` command line into a `run0` one.
//!
//! `run0` asks the service manager (through polkit) to start the command, so
//! no setuid binary is involved and the command doesn't inherit the
//! caller's environment, file descriptors or resource limits. That isolation
//! is the point, so this translator only forwards what sudo's own flags ask
//! for, and rejects flags it can't honour, instead of approximating them.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;

/// What `sudo` should do.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
  /// exec this argv (argv[0] is the run0 binary)
  Exec(Vec<OsString>),
  /// print to stdout and exit 0
  Print(String),
  /// print to stderr and exit 1
  Fail(String),
}

pub const USAGE: &str = "\
usage: sudo [-EHikKns] [-u user] [-g group] [-D directory] [--preserve-env=list]
            [VAR=value]... [--] command [args...]
       sudo -i | -s [-u user] [command]
       sudo -k | -K

pyria-sudo: a sudo front-end for systemd's run0 (no setuid). Unsupported:
-e/sudoedit, -l, -b, -S, -A, -p, -h host, -r, -t, -T, -U, -C, -P, -v.";

/// Variables sudo never passes through even with -E (sudo's env_delete
/// list, abridged): they change how the target program or its shell or
/// loader behaves.
const UNSAFE_ENV: &[&str] = &[
  "IFS",
  "CDPATH",
  "LOCALDOMAIN",
  "RES_OPTIONS",
  "HOSTALIASES",
  "NLSPATH",
  "PATH_LOCALE",
  "TERMINFO",
  "TERMINFO_DIRS",
  "TERMPATH",
  "TERMCAP",
  "ENV",
  "BASH_ENV",
  "PS4",
  "GLOBIGNORE",
  "BASHOPTS",
  "SHELLOPTS",
  "JAVA_TOOL_OPTIONS",
  "PERLIO_DEBUG",
  "PERLLIB",
  "PERL5LIB",
  "PERL5OPT",
  "PERL5DB",
  "FPATH",
  "NULLCMD",
  "READNULLCMD",
  "ZDOTDIR",
  "TMPPREFIX",
  "PYTHONHOME",
  "PYTHONPATH",
  "PYTHONINSPECT",
  "PYTHONUSERBASE",
  "RUBYLIB",
  "RUBYOPT",
];

fn env_is_safe(name: &OsStr, value: &OsStr) -> bool {
  let name = name.as_bytes();
  if name.starts_with(b"LD_") || name.starts_with(b"_RLD") {
    return false;
  }
  // exported bash functions
  if value.as_bytes().starts_with(b"()") {
    return false;
  }
  !UNSAFE_ENV.iter().any(|bad| bad.as_bytes() == name)
}

fn is_assignment(arg: &OsStr) -> bool {
  let bytes = arg.as_bytes();
  match bytes.iter().position(|b| *b == b'=') {
    Some(0) | None => false,
    Some(eq) => {
      bytes[..eq]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
        && !bytes[0].is_ascii_digit()
    }
  }
}

fn setenv(name: &OsStr, value: &OsStr) -> OsString {
  let mut arg = OsString::from("--setenv=");
  arg.push(name);
  arg.push("=");
  arg.push(value);
  arg
}

#[derive(Default)]
struct Opts {
  user: Option<OsString>,
  group: Option<OsString>,
  chdir: Option<OsString>,
  login: bool,
  shell: bool,
  preserve_all: bool,
  preserve: Vec<OsString>,
  non_interactive: bool,
  reset_timestamp: bool,
}

/// Translate `args` (without argv[0]) given the caller's environment.
pub fn translate<I>(run0: &OsStr, args: &[OsString], env: I) -> Action
where
  I: IntoIterator<Item = (OsString, OsString)>,
{
  let mut o = Opts::default();
  let mut i = 0;
  // sudo uses getopt with "+": options stop at the first non-option
  while i < args.len() {
    let arg = args[i].as_bytes();
    if arg == b"--" {
      i += 1;
      break;
    }
    if let Some(long) = arg.strip_prefix(b"--") {
      let (name, value) = match long.iter().position(|b| *b == b'=') {
        Some(eq) => (&long[..eq], Some(OsStr::from_bytes(&long[eq + 1..]))),
        None => (long, None),
      };
      // long options that take a value accept "--opt value" too
      let take_value = |i: &mut usize| -> Option<OsString> {
        if let Some(v) = value {
          return Some(v.to_owned());
        }
        *i += 1;
        args.get(*i).cloned()
      };
      match name {
        b"user" => match take_value(&mut i) {
          Some(v) => o.user = Some(v),
          None => return Action::Fail("sudo: option '--user' requires an argument".into()),
        },
        b"group" => match take_value(&mut i) {
          Some(v) => o.group = Some(v),
          None => return Action::Fail("sudo: option '--group' requires an argument".into()),
        },
        b"chdir" => match take_value(&mut i) {
          Some(v) => o.chdir = Some(v),
          None => return Action::Fail("sudo: option '--chdir' requires an argument".into()),
        },
        b"login" => o.login = true,
        b"shell" => o.shell = true,
        b"non-interactive" => o.non_interactive = true,
        b"reset-timestamp" | b"remove-timestamp" => o.reset_timestamp = true,
        b"set-home" => {} // run0 always sets HOME for the target user
        b"preserve-env" => match value {
          None => o.preserve_all = true,
          Some(list) => o.preserve.extend(
            list
              .as_bytes()
              .split(|b| *b == b',')
              .filter(|n| !n.is_empty())
              .map(|n| OsStr::from_bytes(n).to_owned()),
          ),
        },
        b"help" => return Action::Print(USAGE.into()),
        b"version" => {
          return Action::Print(format!(
            "pyria-sudo {} (run0 front-end)",
            env!("CARGO_PKG_VERSION")
          ));
        }
        _ => {
          return Action::Fail(format!(
            "sudo: unsupported option '--{}'\n{USAGE}",
            String::from_utf8_lossy(name)
          ));
        }
      }
      i += 1;
      continue;
    }
    if arg.len() > 1 && arg[0] == b'-' {
      // grouped short options, e.g. -Ei or -uroot
      let mut j = 1;
      while j < arg.len() {
        let c = arg[j];
        match c {
          b'u' | b'g' | b'D' => {
            let value = if j + 1 < arg.len() {
              OsStr::from_bytes(&arg[j + 1..]).to_owned()
            } else {
              i += 1;
              match args.get(i) {
                Some(v) => v.clone(),
                None => {
                  return Action::Fail(format!(
                    "sudo: option requires an argument -- '{}'",
                    c as char
                  ));
                }
              }
            };
            match c {
              b'u' => o.user = Some(value),
              b'g' => o.group = Some(value),
              _ => o.chdir = Some(value),
            }
            j = arg.len();
            continue;
          }
          b'i' => o.login = true,
          b's' => o.shell = true,
          b'E' => o.preserve_all = true,
          b'n' => o.non_interactive = true,
          b'k' | b'K' => o.reset_timestamp = true,
          b'H' => {}
          b'h' => return Action::Print(USAGE.into()),
          b'V' => {
            return Action::Print(format!(
              "pyria-sudo {} (run0 front-end)",
              env!("CARGO_PKG_VERSION")
            ));
          }
          other => {
            return Action::Fail(format!(
              "sudo: unsupported option -- '{}'\n{USAGE}",
              other as char
            ));
          }
        }
        j += 1;
      }
      i += 1;
      continue;
    }
    break;
  }

  // VAR=value assignments before the command
  let mut assignments = vec![];
  while i < args.len() && is_assignment(&args[i]) {
    let bytes = args[i].as_bytes();
    let eq = bytes.iter().position(|b| *b == b'=').unwrap_or(0);
    assignments.push((
      OsStr::from_bytes(&bytes[..eq]).to_owned(),
      OsStr::from_bytes(&bytes[eq + 1..]).to_owned(),
    ));
    i += 1;
  }
  let command = &args[i..];

  if o.login && o.shell {
    return Action::Fail("sudo: you may not specify both the -i and -s options".into());
  }
  if command.is_empty() && !o.login && !o.shell {
    if o.reset_timestamp {
      // sudo -k alone: forget cached credentials. run0's authorizations are
      // polkit's, which expire on their own; there's nothing to reset here.
      return Action::Exec(vec![]);
    }
    return Action::Fail(USAGE.into());
  }

  let mut argv = vec![run0.to_owned()];
  if let Some(u) = o.user {
    let mut a = OsString::from("--user=");
    a.push(u);
    argv.push(a);
  }
  if let Some(g) = o.group {
    let mut a = OsString::from("--group=");
    a.push(g);
    argv.push(a);
  }
  if o.non_interactive {
    argv.push("--no-ask-password".into());
  }
  if o.login {
    // --via-shell + cd to the target's home, like sudo -i
    argv.push("-i".into());
  } else if o.shell {
    argv.push("--via-shell".into());
  }
  if let Some(d) = o.chdir {
    let mut a = OsString::from("--chdir=");
    a.push(d);
    argv.push(a);
  }

  let mut env: Vec<(OsString, OsString)> = env.into_iter().collect();
  env.sort();
  if o.preserve_all {
    for (name, value) in &env {
      if env_is_safe(name, value) {
        argv.push(setenv(name, value));
      }
    }
  } else {
    for wanted in &o.preserve {
      if let Some((name, value)) = env.iter().find(|(n, _)| n == wanted)
        && env_is_safe(name, value)
      {
        argv.push(setenv(name, value));
      }
    }
  }
  for (name, value) in &assignments {
    if !env_is_safe(name, value) {
      return Action::Fail(format!(
        "sudo: refusing to set unsafe variable {}",
        name.to_string_lossy()
      ));
    }
    argv.push(setenv(name, value));
  }

  if !command.is_empty() {
    argv.push("--".into());
    argv.extend(command.iter().cloned());
  }
  Action::Exec(argv)
}

#[cfg(test)]
mod tests {
  use super::*;

  fn run(args: &[&str]) -> Action {
    run_env(args, &[])
  }
  fn run_env(args: &[&str], env: &[(&str, &str)]) -> Action {
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    translate(
      OsStr::new("run0"),
      &args,
      env
        .iter()
        .map(|(k, v)| (OsString::from(k), OsString::from(v))),
    )
  }
  fn exec(args: &[&str]) -> Vec<String> {
    match run(args) {
      Action::Exec(argv) => argv.into_iter().map(|a| a.into_string().unwrap()).collect(),
      other => panic!("expected exec, got {other:?}"),
    }
  }

  #[test]
  fn plain_command() {
    assert_eq!(
      exec(&["ls", "-la", "/root"]),
      ["run0", "--", "ls", "-la", "/root"]
    );
  }

  #[test]
  fn command_options_are_not_parsed_as_sudo_options() {
    // getopt "+" semantics: the first non-option ends sudo's options
    assert_eq!(
      exec(&["grep", "-u", "x"]),
      ["run0", "--", "grep", "-u", "x"]
    );
  }

  #[test]
  fn user_group_and_chdir_in_every_spelling() {
    let want = [
      "run0",
      "--user=alice",
      "--group=wheel",
      "--chdir=/tmp",
      "--",
      "id",
    ];
    assert_eq!(
      exec(&["-u", "alice", "-g", "wheel", "-D", "/tmp", "id"]),
      want
    );
    assert_eq!(exec(&["-ualice", "-gwheel", "-D/tmp", "id"]), want);
    assert_eq!(
      exec(&["--user=alice", "--group", "wheel", "--chdir=/tmp", "id"]),
      want
    );
  }

  #[test]
  fn login_and_shell() {
    assert_eq!(exec(&["-i"]), ["run0", "-i"]);
    assert_eq!(exec(&["-iu", "alice"]), ["run0", "--user=alice", "-i"]);
    assert_eq!(exec(&["-s"]), ["run0", "--via-shell"]);
    assert_eq!(
      exec(&["-s", "echo", "hi"]),
      ["run0", "--via-shell", "--", "echo", "hi"]
    );
    assert!(matches!(run(&["-i", "-s"]), Action::Fail(_)));
  }

  #[test]
  fn double_dash_ends_options() {
    assert_eq!(
      exec(&["-u", "bob", "--", "-weird-command"]),
      ["run0", "--user=bob", "--", "-weird-command"]
    );
  }

  #[test]
  fn non_interactive() {
    assert_eq!(
      exec(&["-n", "true"]),
      ["run0", "--no-ask-password", "--", "true"]
    );
  }

  #[test]
  fn reset_timestamp_is_a_no_op() {
    assert_eq!(run(&["-k"]), Action::Exec(vec![]));
    assert_eq!(run(&["-K"]), Action::Exec(vec![]));
    assert_eq!(exec(&["-k", "true"]), ["run0", "--", "true"]);
  }

  #[test]
  fn preserve_env_drops_dangerous_variables() {
    let env = [
      ("EDITOR", "vim"),
      ("LD_PRELOAD", "/tmp/evil.so"),
      ("BASH_ENV", "/tmp/x"),
      ("F", "() { evil; }"),
    ];
    let Action::Exec(argv) = run_env(&["-E", "env"], &env) else {
      panic!()
    };
    let argv: Vec<String> = argv.into_iter().map(|a| a.into_string().unwrap()).collect();
    assert_eq!(argv, ["run0", "--setenv=EDITOR=vim", "--", "env"]);
  }

  #[test]
  fn preserve_env_list() {
    let env = [
      ("EDITOR", "vim"),
      ("PAGER", "less"),
      ("LD_LIBRARY_PATH", "/x"),
    ];
    let Action::Exec(argv) = run_env(&["--preserve-env=PAGER,LD_LIBRARY_PATH", "env"], &env) else {
      panic!()
    };
    let argv: Vec<String> = argv.into_iter().map(|a| a.into_string().unwrap()).collect();
    assert_eq!(argv, ["run0", "--setenv=PAGER=less", "--", "env"]);
  }

  #[test]
  fn assignments_before_the_command() {
    assert_eq!(
      exec(&["FOO=bar", "env"]),
      ["run0", "--setenv=FOO=bar", "--", "env"]
    );
    assert!(matches!(run(&["LD_PRELOAD=/x", "env"]), Action::Fail(_)));
    // not an assignment: starts with a digit / no name
    assert_eq!(exec(&["1A=b"]), ["run0", "--", "1A=b"]);
  }

  #[test]
  fn unsupported_and_missing() {
    assert!(matches!(run(&["-e", "/etc/hosts"]), Action::Fail(_)));
    assert!(matches!(run(&["-S", "true"]), Action::Fail(_)));
    assert!(matches!(run(&["--askpass", "true"]), Action::Fail(_)));
    assert!(matches!(run(&["-u"]), Action::Fail(_)));
    assert!(matches!(run(&[]), Action::Fail(_)));
    assert!(matches!(run(&["-h"]), Action::Print(_)));
  }
}
