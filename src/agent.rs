// hasp agent runs as you and turns blocks on your files into desktop
// notifications. hasp allow is what its "allow always" button runs, through
// pkexec, so malware running as you can't press it for itself

use crate::config;
use crate::events::Event;
use crate::notify::SOCKET;
use crate::proc::{self, NOT_ALLOWED};
use crate::report::is_generic;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::Duration;

pub fn agent() -> Result<(), String> {
    loop {
        if let Ok(s) = UnixStream::connect(SOCKET) {
            for line in BufReader::new(s).lines() {
                let Ok(line) = line else { break };
                if let Some(e) = Event::parse(&line) {
                    thread::spawn(move || show(e));
                }
            }
        }
        // daemon not running yet, or restarted
        thread::sleep(Duration::from_secs(5));
    }
}

// only offer the button where allowing is actually safe
fn allowable(e: &Event) -> bool {
    e.why == NOT_ALLOWED
        && e.exe.starts_with('/')
        && !is_generic(&e.exe)
        && proc::root_only(Path::new(&e.exe))
}

fn show(e: Event) {
    let name = e.exe.rsplit('/').next().unwrap_or(&e.exe);
    let title = if e.blocked {
        format!("hasp blocked {name}")
    } else {
        format!("hasp: {name} would be blocked")
    };
    let body = markup_escape(&format!("{}\nopened {}\n{}", e.exe, e.file, e.why));

    let mut cmd = Command::new("notify-send");
    cmd.args(["-a", "hasp", "-i", "dialog-warning"]);
    if e.blocked {
        cmd.args(["-u", "critical"]);
    }
    if allowable(&e) {
        cmd.args(["--action=allow=Allow always", "--action=ignore=Ignore"]);
    }
    // with actions notify-send waits for a click and prints which one
    let Ok(out) = cmd.arg(title).arg(body).output() else {
        return;
    };
    if String::from_utf8_lossy(&out.stdout).trim() != "allow" {
        return;
    }
    let me = std::env::current_exe().unwrap_or_else(|_| "/usr/local/bin/hasp".into());
    let _ = Command::new("pkexec")
        .arg(me)
        .args(["allow", &e.guard, &e.exe])
        .status();
}

fn markup_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub fn allow(cfg_path: &Path, guard: &str, exe: &str) -> Result<(), String> {
    if !nix::unistd::geteuid().is_root() {
        return Err("allow needs root".into());
    }
    let cfg = config::load(cfg_path)?;
    let g = cfg
        .guards
        .iter()
        .find(|g| g.name == guard)
        .ok_or(format!("no guard called {guard}"))?;
    let path = Path::new(exe);
    if !path.is_absolute() || !proc::root_only(path) {
        return Err(format!(
            "{exe} can be changed by non-root users, not allowing it"
        ));
    }
    if is_generic(exe) {
        return Err(format!("{exe} would let any script in, not allowing it"));
    }
    if g.allow.iter().any(|a| a == path) {
        println!("{exe} is already allowed for {guard}");
        return Ok(());
    }

    let file = config::allowed_path(cfg_path);
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&file)
        .map_err(|e| format!("{}: {e}", file.display()))?;
    writeln!(f, "{guard} {exe}").map_err(|e| format!("{}: {e}", file.display()))?;
    println!("allowed {exe} for {guard}");

    let reloaded = Command::new("systemctl")
        .args(["reload", "hasp"])
        .status()
        .is_ok_and(|s| s.success());
    if !reloaded {
        println!("couldn't reload hasp, run: systemctl reload hasp");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(exe: &str, why: &str) -> Event {
        Event {
            time: 0,
            blocked: true,
            guard: "ssh".into(),
            pid: 1,
            uid: "1000".into(),
            exe: exe.into(),
            file: "/home/a/.ssh/id".into(),
            why: why.into(),
            parents: String::new(),
        }
    }

    #[test]
    fn only_safe_programs_get_the_button() {
        assert!(allowable(&ev("/usr/bin/ssh", NOT_ALLOWED)));
        assert!(!allowable(&ev("/usr/bin/cat", NOT_ALLOWED)));
        assert!(!allowable(&ev("/tmp/x", NOT_ALLOWED)));
        assert!(!allowable(&ev(
            "/usr/bin/ssh",
            "started with LD_PRELOAD set"
        )));
    }

    #[test]
    fn escapes_markup() {
        assert_eq!(markup_escape("<a&b>"), "&lt;a&amp;b&gt;");
    }
}
