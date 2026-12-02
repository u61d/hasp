// blocks are also kept in /var/lib/hasp/events.tsv, so they survive a
// volatile journal. one event per line, tab separated, rotated at 4 MiB

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DIR: &str = "/var/lib/hasp";
const MAX_SIZE: u64 = 4 << 20;

pub struct Event {
    pub time: u64,
    pub blocked: bool,
    pub guard: String,
    pub pid: i32,
    pub uid: String,
    pub exe: String,
    pub file: String,
    pub why: String,
    pub parents: String,
}

impl Event {
    pub fn to_line(&self) -> String {
        let verdict = if self.blocked {
            "blocked"
        } else {
            "would-block"
        };
        let fields = [
            &self.time.to_string(),
            verdict,
            &self.guard,
            &self.pid.to_string(),
            &self.uid,
            &self.exe,
            &self.file,
            &self.why,
            &self.parents,
        ];
        let mut line = fields.map(escape).join("\t");
        line.push('\n');
        line
    }

    pub fn parse(line: &str) -> Option<Event> {
        let f: Vec<String> = line.split('\t').map(unescape).collect();
        if f.len() != 9 {
            return None;
        }
        Some(Event {
            time: f[0].parse().ok()?,
            blocked: f[1] == "blocked",
            guard: f[2].clone(),
            pid: f[3].parse().ok()?,
            uid: f[4].clone(),
            exe: f[5].clone(),
            file: f[6].clone(),
            why: f[7].clone(),
            parents: f[8].clone(),
        })
    }
}

fn escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
}

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some(o) => out.push(o),
            None => out.push('\\'),
        }
    }
    out
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn path() -> PathBuf {
    PathBuf::from(DIR).join("events.tsv")
}

pub struct Log {
    file: Option<File>,
}

impl Log {
    pub fn open() -> Log {
        let _ = fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(DIR);
        Log { file: open_file() }
    }

    pub fn write(&mut self, ev: &Event) {
        if self.file.is_none() {
            self.file = open_file();
        }
        let Some(f) = &mut self.file else { return };
        if f.write_all(ev.to_line().as_bytes()).is_err() {
            self.file = None;
            return;
        }
        if f.metadata().is_ok_and(|m| m.len() > MAX_SIZE) {
            let _ = fs::rename(path(), path().with_extension("tsv.1"));
            self.file = open_file();
        }
    }
}

fn open_file() -> Option<File> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path())
        .ok()
}

/// Everything on disk, oldest first.
pub fn read() -> Result<Vec<Event>, String> {
    let mut out = Vec::new();
    let old = fs::read_to_string(path().with_extension("tsv.1")).unwrap_or_default();
    let cur = match fs::read_to_string(path()) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err("the log is root-only, try sudo".into());
        }
        Err(e) => return Err(format!("{}: {e}", path().display())),
    };
    for line in old.lines().chain(cur.lines()) {
        out.extend(Event::parse(line));
    }
    Ok(out)
}

/// "11-29 18:07" in local time.
pub fn fmt_time(secs: u64) -> String {
    let t = secs as nix::libc::time_t;
    // SAFETY: localtime_r only writes into tm
    let tm = unsafe {
        let mut tm: nix::libc::tm = std::mem::zeroed();
        nix::libc::localtime_r(&t, &mut tm);
        tm
    };
    format!(
        "{:02}-{:02} {:02}:{:02}",
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let ev = Event {
            time: 1764435000,
            blocked: false,
            guard: "ssh".into(),
            pid: 42,
            uid: "1000".into(),
            exe: "/tmp/we\tird".into(),
            file: "/home/a/.ssh/id_ed25519".into(),
            why: "not on the allow list".into(),
            parents: "bash[1] \\ x".into(),
        };
        let line = ev.to_line();
        assert_eq!(line.matches('\t').count(), 8);
        let back = Event::parse(line.trim_end_matches('\n')).unwrap();
        assert_eq!(back.exe, ev.exe);
        assert_eq!(back.parents, ev.parents);
        assert!(!back.blocked);
    }
}
