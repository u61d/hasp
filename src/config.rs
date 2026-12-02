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
    // * and ? work, empty = every file
    #[serde(default)]
    pub files: Vec<String>,
    // left out even when files matches
    #[serde(default)]
    pub skip: Vec<String>,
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
    let mut cfg = parse(&text)?;
    let extra = fs::read_to_string(allowed_path(path)).unwrap_or_default();
    add_allowed(&mut cfg, &extra);
    Ok(cfg)
}

// what hasp allow wrote, next to the config
pub fn allowed_path(cfg_path: &Path) -> PathBuf {
    cfg_path.with_file_name("allowed")
}

// "<guard> <program>" per line
fn add_allowed(cfg: &mut Config, text: &str) {
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((guard, exe)) = line.split_once(' ') else {
            continue;
        };
        let exe = PathBuf::from(exe.trim());
        if !exe.is_absolute() {
            continue;
        }
        if let Some(g) = cfg.guards.iter_mut().find(|g| g.name == guard) {
            g.allow.push(exe);
        }
    }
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
        !self.skip.iter().any(|pat| glob(pat, name))
            && (self.files.is_empty() || self.files.iter().any(|pat| glob(pat, name)))
    }
}

// * is any run of characters, ? is exactly one
fn glob(pat: &str, s: &str) -> bool {
    let mut p = pat.chars();
    match p.next() {
        None => s.is_empty(),
        Some('*') => {
            let rest = p.as_str();
            s.char_indices()
                .map(|(i, _)| i)
                .chain([s.len()])
                .any(|i| glob(rest, &s[i..]))
        }
        Some(c) => {
            let mut t = s.chars();
            match t.next() {
                Some(d) if c == '?' || c == d => glob(p.as_str(), t.as_str()),
                _ => false,
            }
        }
    }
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
        assert!(glob("????????????????s", "D877F783D5D3EF8Cs"));
        assert!(!glob("????????????????s", "settingss"));
        assert!(glob("key_data?", "key_datas"));
    }

    #[test]
    fn expands_home() {
        let g = Guard {
            name: "t".into(),
            paths: vec!["~/.ssh".into(), "/srv/keys".into()],
            depth: 0,
            files: vec![],
            skip: vec![],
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
    fn skip_wins() {
        let cfg = parse(
            "mode = \"watch\"\n[[guard]]\nname = \"ssh\"\npaths = [\"~/.ssh\"]\nskip = [\"known_hosts*\", \"*.pub\"]\n",
        )
        .unwrap();
        let g = &cfg.guards[0];
        assert!(g.wants("id_ed25519"));
        assert!(!g.wants("id_ed25519.pub"));
        assert!(!g.wants("known_hosts.old"));
    }

    #[test]
    fn allowed_file() {
        let mut cfg =
            parse("mode = \"watch\"\n[[guard]]\nname = \"ssh\"\npaths = [\"~/.ssh\"]\n").unwrap();
        add_allowed(
            &mut cfg,
            "# comment\nssh /usr/bin/my tool\nnope /usr/bin/x\nssh relative\n",
        );
        assert_eq!(cfg.guards[0].allow, vec![PathBuf::from("/usr/bin/my tool")]);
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
