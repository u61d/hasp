macro_rules! log {
    ($lvl:expr, $($arg:tt)*) => {
        if crate::journald() {
            eprintln!("<{}>{}", $lvl, format_args!($($arg)*))
        } else {
            eprintln!($($arg)*)
        }
    };
}

mod agent;
mod config;
mod events;
mod guard;
mod notify;
mod proc;
mod report;

use nix::sys::signal::{SigHandler, Signal, signal};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::OnceLock;

const DEFAULT_CONFIG: &str = "/etc/hasp/hasp.toml";

const USAGE: &str = "\
usage: hasp <command> [-c CONFIG]

commands:
  run     start guarding (needs root, normally started by systemd)
  check   list the files that would be guarded and exit
  log     what was blocked, grouped by program (--all: every event)
  learn   suggest allow entries from the log
  agent   show blocks as desktop notifications (run as yourself)
  allow GUARD PROGRAM
          allow a program for a guard, saved in /etc/hasp/allowed

default config: /etc/hasp/hasp.toml
reload after editing it: systemctl reload hasp";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mut cmd = None;
    let mut all = false;
    let mut rest = Vec::new();
    let mut cfg_path = PathBuf::from(DEFAULT_CONFIG);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-c" | "--config" => match args.next() {
                Some(p) => cfg_path = p.into(),
                None => return bad_usage(),
            },
            "-h" | "--help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "-V" | "--version" => {
                println!("hasp {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "-a" | "--all" => all = true,
            "run" | "check" | "log" | "learn" | "agent" | "allow" if cmd.is_none() => {
                cmd = Some(arg)
            }
            _ if cmd.as_deref() == Some("allow") && rest.len() < 2 => rest.push(arg),
            _ => return bad_usage(),
        }
    }
    let Some(cmd) = cmd else { return bad_usage() };

    if cmd != "run" {
        // die quietly on a closed pipe (hasp log | head) like other cli tools
        // SAFETY: nothing else is running yet
        unsafe {
            let _ = signal(Signal::SIGPIPE, SigHandler::SigDfl);
        }
    }

    let res = match cmd.as_str() {
        "log" => report::log(all),
        "learn" => report::learn(),
        "agent" => agent::agent(),
        "allow" if rest.len() == 2 => agent::allow(&cfg_path, &rest[0], &rest[1]),
        "allow" => return bad_usage(),
        _ => match config::load(&cfg_path) {
            Ok(cfg) if cmd == "run" => guard::run(cfg, &cfg_path),
            Ok(cfg) => guard::check(&cfg),
            Err(e) => Err(format!("{}: {e}", cfg_path.display())),
        },
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            log!(3, "hasp: {e}");
            ExitCode::FAILURE
        }
    }
}

// systemd sets JOURNAL_STREAM when stderr goes to the journal
fn journald() -> bool {
    static J: OnceLock<bool> = OnceLock::new();
    *J.get_or_init(|| std::env::var_os("JOURNAL_STREAM").is_some())
}

fn bad_usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}
