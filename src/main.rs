macro_rules! log {
    ($lvl:expr, $($arg:tt)*) => {
        if crate::journald() {
            eprintln!("<{}>{}", $lvl, format_args!($($arg)*))
        } else {
            eprintln!($($arg)*)
        }
    };
}

mod config;
mod guard;
mod proc;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::OnceLock;

const DEFAULT_CONFIG: &str = "/etc/hasp/hasp.toml";

const USAGE: &str = "\
usage: hasp <command> [-c CONFIG]

commands:
  run     start guarding (needs root, normally started by systemd)
  check   list the files that would be guarded and exit

default config: /etc/hasp/hasp.toml";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mut cmd = None;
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
            "run" | "check" if cmd.is_none() => cmd = Some(arg),
            _ => return bad_usage(),
        }
    }
    let Some(cmd) = cmd else { return bad_usage() };

    let cfg = match config::load(&cfg_path) {
        Ok(c) => c,
        Err(e) => {
            log!(3, "hasp: {}: {e}", cfg_path.display());
            return ExitCode::FAILURE;
        }
    };

    let res = match cmd.as_str() {
        "run" => guard::run(cfg),
        _ => guard::check(&cfg),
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
