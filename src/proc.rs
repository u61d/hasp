use crate::config::Guard;
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub const NOT_ALLOWED: &str = "not on the allow list";

pub enum Verdict {
    Allow(String),
    Block(String),
}

pub struct Proc {
    pub pid: i32,
    pub exe: Option<PathBuf>,
    pub uid: Option<u32>,
    pub ppid: Option<i32>,
    status: String,
}

impl Proc {
    pub fn read(pid: i32) -> Proc {
        let exe = fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .map(|p| strip_deleted(&p));
        let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        Proc {
            pid,
            exe,
            // real, effective, saved, fs
            uid: field(&status, "Uid:", 1),
            ppid: field(&status, "PPid:", 0),
            status,
        }
    }

    fn tracer(&self) -> Option<i32> {
        field(&self.status, "TracerPid:", 0).filter(|&t| t != 0)
    }
}

fn field<T: std::str::FromStr>(status: &str, key: &str, idx: usize) -> Option<T> {
    status
        .lines()
        .find_map(|l| l.strip_prefix(key))?
        .split_whitespace()
        .nth(idx)?
        .parse()
        .ok()
}

// upgraded while running -> "/usr/lib/firefox/firefox (deleted)"
fn strip_deleted(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    PathBuf::from(s.strip_suffix(" (deleted)").unwrap_or(&s))
}

pub fn judge(g: &Guard, p: &Proc, allow_root: bool) -> Verdict {
    use Verdict::*;

    if allow_root && p.uid == Some(0) {
        return Allow("runs as root".into());
    }
    let Some(exe) = &p.exe else {
        return Block("can't tell which program it is".into());
    };
    if !g.allow.iter().any(|a| a == exe) {
        return Block(NOT_ALLOWED.into());
    }
    if !root_only(exe) {
        return Block(format!(
            "{} can be changed by non-root users",
            exe.display()
        ));
    }
    if let Some(t) = p.tracer() {
        return Block(format!("it's being traced by pid {t}"));
    }
    if let Some(var) = preload(p.pid) {
        return Block(format!("started with {var} set"));
    }
    if let Some(arg) = flagged_arg(g, p) {
        return Block(format!("started with {arg}"));
    }
    if let Some(lib) = foreign_code(p.pid) {
        return Block(format!("runs code from {}", lib.display()));
    }
    Allow("on the allow list".into())
}

// only root can change the file or any dir above it
pub fn root_only(path: &Path) -> bool {
    for (i, p) in path.ancestors().enumerate() {
        match fs::symlink_metadata(p) {
            Ok(md) => {
                if md.uid() != 0 || md.mode() & 0o022 != 0 {
                    return false;
                }
            }
            // gone after an upgrade, the dirs still get checked
            Err(_) if i == 0 => continue,
            Err(_) => return false,
        }
    }
    true
}

fn preload(pid: i32) -> Option<String> {
    let env = fs::read(format!("/proc/{pid}/environ")).ok()?;
    env.split(|&b| b == 0).find_map(|kv| {
        let kv = String::from_utf8_lossy(kv);
        let (k, v) = kv.split_once('=')?;
        (matches!(k, "LD_PRELOAD" | "LD_AUDIT") && !v.is_empty()).then(|| k.to_string())
    })
}

fn cmdline(pid: i32) -> Vec<String> {
    let raw = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    raw.split(|&b| b == 0)
        .filter(|a| !a.is_empty())
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .collect()
}

// browsers are a process tree, the flag can be on a parent
fn flagged_arg(g: &Guard, p: &Proc) -> Option<String> {
    if g.deny_args.is_empty() {
        return None;
    }
    let mut pid = p.pid;
    for _ in 0..8 {
        if let Some(a) = cmdline(pid)
            .into_iter()
            .skip(1)
            .find(|a| g.deny_args.iter().any(|d| a.starts_with(d.as_str())))
        {
            return Some(a);
        }
        let parent = Proc::read(pid).ppid?;
        if parent <= 1 || Proc::read(parent).exe != p.exe {
            return None;
        }
        pid = parent;
    }
    None
}

// first executable mapping from a file a normal user could have written
fn foreign_code(pid: i32) -> Option<PathBuf> {
    let maps = fs::read_to_string(format!("/proc/{pid}/maps")).ok()?;
    let mut seen: HashMap<PathBuf, bool> = HashMap::new();
    for line in maps.lines() {
        let Some(perms) = line.split_whitespace().nth(1) else {
            continue;
        };
        if !perms.contains('x') {
            continue;
        }
        let Some(i) = line.find(" /") else { continue };
        let path = strip_deleted(Path::new(line[i + 1..].trim_end()));
        let ok = *seen.entry(path.clone()).or_insert_with(|| root_only(&path));
        if !ok {
            return Some(path);
        }
    }
    None
}

// bash[4100] < kitty[1022] < systemd[1]
pub fn lineage(mut pid: Option<i32>, n: usize) -> String {
    let mut parts = Vec::new();
    while let Some(p) = pid {
        if parts.len() == n || p <= 0 {
            break;
        }
        let comm = fs::read_to_string(format!("/proc/{p}/comm")).unwrap_or_else(|_| "?".into());
        parts.push(format!("{}[{p}]", comm.trim_end()));
        if p == 1 {
            break;
        }
        pid = Proc::read(p).ppid;
    }
    if parts.is_empty() {
        "?".into()
    } else {
        parts.join(" < ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_fields() {
        let s = "Name:\tcat\nPPid:\t412\nTracerPid:\t0\nUid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(field::<i32>(s, "PPid:", 0), Some(412));
        assert_eq!(field::<u32>(s, "Uid:", 1), Some(1000));
        assert_eq!(field::<i32>(s, "TracerPid:", 0), Some(0));
        assert_eq!(field::<i32>(s, "Gid:", 0), None);
    }

    #[test]
    fn deleted_suffix() {
        assert_eq!(
            strip_deleted(Path::new("/usr/lib/firefox/firefox (deleted)")),
            PathBuf::from("/usr/lib/firefox/firefox")
        );
        assert_eq!(
            strip_deleted(Path::new("/usr/bin/ssh")),
            PathBuf::from("/usr/bin/ssh")
        );
    }

    #[test]
    fn system_files_are_root_only() {
        assert!(root_only(Path::new("/usr/bin")));
        assert!(!root_only(Path::new("/tmp")));
    }
}
