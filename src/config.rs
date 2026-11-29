use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Deserialize, Clone, Copy, PartialEq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Watch,
    Enforce,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub mode: Mode,
    #[serde(default = "yes")]
    pub allow_root: bool,
    #[serde(default)]
    pub log_allowed: bool,
    #[serde(default = "default_rescan")]
    pub rescan_secs: u64,
    #[serde(rename = "guard", default)]
    pub guards: Vec<Guard>,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Guard {
    pub name: String,
    pub paths: Vec<String>,
    #[serde(default)]
    pub depth: usize,
    // empty = every file
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub allow: Vec<PathBuf>,
    // prefix match
    #[serde(default)]
    pub deny_args: Vec<String>,
}

fn yes() -> bool {
    true
}

fn default_rescan() -> u64 {
    30
}

pub fn load(path: &Path) -> Result<Config, String> {
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    parse(&text)
}

pub fn parse(text: &str) -> Result<Config, String> {
    let cfg: Config = toml::from_str(text).map_err(|e| e.to_string())?;
    for g in &cfg.guards {
        if let Some(p) = g.allow.iter().find(|p| !p.is_absolute()) {
            return Err(format!(
                "guard \"{}\": {} isn't a full path",
                g.name,
                p.display()
            ));
        }
        if let Some(p) = g
            .paths
            .iter()
            .find(|p| !p.starts_with("~/") && !p.starts_with('/'))
        {
            return Err(format!(
                "guard \"{}\": path {p} must start with / or ~/",
                g.name
            ));
        }
    }
    Ok(cfg)
}

impl Guard {
    pub fn roots(&self, homes: &[PathBuf]) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for p in &self.paths {
            match p.strip_prefix("~/") {
                Some(rest) => out.extend(homes.iter().map(|h| h.join(rest))),
                None => out.push(PathBuf::from(p)),
            }
        }
        out
    }

    pub fn wants(&self, name: &str) -> bool {
        self.files.is_empty() || self.files.iter().any(|pat| glob(pat, name))
    }
}

// only * is special
fn glob(pat: &str, s: &str) -> bool {
    let Some((head, tail)) = pat.split_once('*') else {
        return pat == s;
    };
    let Some(rest) = s.strip_prefix(head) else {
        return false;
    };
    if tail.is_empty() {
        return true;
    }
    (0..=rest.len())
        .filter(|&i| rest.is_char_boundary(i))
        .any(|i| glob(tail, &rest[i..]))
}

// uid >= 1000 with a real shell
pub fn homes() -> Vec<PathBuf> {
    let Ok(passwd) = fs::read_to_string("/etc/passwd") else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = passwd
        .lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() < 7 {
                return None;
            }
            let uid: u32 = f[2].parse().ok()?;
            let shell = f[6];
            if uid < 1000 || uid == 65534 || shell.ends_with("nologin") || shell.ends_with("false")
            {
                return None;
            }
            let home = PathBuf::from(f[5]);
            home.is_dir().then_some(home)
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs() {
        assert!(glob("id_*", "id_ed25519"));
        assert!(glob("*.pem", "work.pem"));
        assert!(glob("Login Data*", "Login Data For Account"));
        assert!(glob("a*b*c", "axxbyyc"));
        assert!(!glob("id_*", "known_hosts"));
        assert!(!glob("*.pem", "pem"));
        assert!(glob("key4.db", "key4.db"));
        assert!(!glob("key4.db", "key4.db-journal"));
    }

    #[test]
    fn expands_home() {
        let g = Guard {
            name: "t".into(),
            paths: vec!["~/.ssh".into(), "/srv/keys".into()],
            depth: 0,
            files: vec![],
            allow: vec![],
            deny_args: vec![],
        };
        let roots = g.roots(&["/home/a".into(), "/home/b".into()]);
        assert_eq!(
            roots,
            vec![
                PathBuf::from("/home/a/.ssh"),
                PathBuf::from("/home/b/.ssh"),
                PathBuf::from("/srv/keys")
            ]
        );
    }

    #[test]
    fn shipped_config_parses() {
        let cfg = parse(include_str!("../hasp.toml")).unwrap();
        assert_eq!(cfg.mode, Mode::Watch);
        assert!(cfg.guards.iter().any(|g| g.name == "ssh"));
    }

    #[test]
    fn rejects_relative_allow() {
        let err = parse(
            "mode = \"watch\"\n[[guard]]\nname = \"x\"\npaths = [\"~/.x\"]\nallow = [\"ssh\"]\n",
        );
        assert!(err.is_err());
    }
}
