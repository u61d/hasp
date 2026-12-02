// hasp log and hasp learn, both read events.tsv

use crate::events::{self, Event};
use crate::proc::{self, NOT_ALLOWED};
use std::collections::BTreeMap;
use std::path::Path;

pub fn log(all: bool) -> Result<(), String> {
    let evs = events::read()?;
    if evs.is_empty() {
        println!("nothing logged yet");
        return Ok(());
    }
    if all {
        for e in &evs {
            println!(
                "{}  {:<11} [{}] {} by {} (pid {}, uid {}): {}; parents: {}",
                events::fmt_time(e.time),
                if e.blocked { "blocked" } else { "would block" },
                e.guard,
                e.file,
                e.exe,
                e.pid,
                e.uid,
                e.why,
                e.parents
            );
        }
        return Ok(());
    }

    let groups = group(&evs);
    let w = groups
        .keys()
        .map(|(_, exe, _)| exe.len())
        .max()
        .unwrap_or(0);
    println!(
        "{:<10} {:<w$}  {:>5}  {:<11}  reason",
        "guard", "program", "times", "last"
    );
    for ((guard, exe, why), g) in &groups {
        println!(
            "{guard:<10} {exe:<w$}  {:>5}  {}  {why}",
            g.count,
            events::fmt_time(g.last)
        );
    }
    println!(
        "\n{} events since {}. `hasp log --all` for each one",
        evs.len(),
        events::fmt_time(evs[0].time)
    );
    Ok(())
}

pub fn learn() -> Result<(), String> {
    let evs = events::read()?;
    if evs.is_empty() {
        println!("nothing logged yet, let hasp run in watch mode for a while");
        return Ok(());
    }
    let groups = group(&evs);

    let mut add: BTreeMap<&str, Vec<(&str, usize)>> = BTreeMap::new();
    let mut generic = Vec::new();
    let mut writable = Vec::new();
    let mut odd = Vec::new();
    for ((guard, exe, why), g) in &groups {
        let line = (guard.as_str(), exe.as_str(), why.as_str(), g.count);
        if why != NOT_ALLOWED {
            odd.push(line);
        } else if !exe.starts_with('/') || !proc::root_only(Path::new(exe)) {
            writable.push(line);
        } else if is_generic(exe) {
            generic.push(line);
        } else {
            add.entry(guard).or_default().push((exe, g.count));
        }
    }

    println!(
        "# from {} events since {}\n",
        evs.len(),
        events::fmt_time(evs[0].time)
    );
    if add.is_empty() {
        println!("# nothing to add\n");
    }
    for (guard, exes) in &add {
        println!("# add to allow in [[guard]] {guard}:");
        for (exe, n) in exes {
            println!("  \"{exe}\", # {n}x");
        }
        println!();
    }
    section("not suggested, generic tools any script can run:", &generic);
    section(
        "not suggested, these live where non-root users can write:",
        &writable,
    );
    section("look at these, flagged for more than the allow list:", &odd);
    println!("# edit /etc/hasp/hasp.toml, then: sudo systemctl reload hasp");
    Ok(())
}

fn section(title: &str, lines: &[(&str, &str, &str, usize)]) {
    if lines.is_empty() {
        return;
    }
    println!("# {title}");
    for (guard, exe, why, n) in lines {
        if *why == NOT_ALLOWED {
            println!("#   {guard}: {exe} ({n}x)");
        } else {
            println!("#   {guard}: {exe}: {why} ({n}x)");
        }
    }
    println!();
}

struct Group {
    count: usize,
    last: u64,
}

fn group(evs: &[Event]) -> BTreeMap<(String, String, String), Group> {
    let mut out: BTreeMap<_, Group> = BTreeMap::new();
    for e in evs {
        let g = out
            .entry((e.guard.clone(), e.exe.clone(), e.why.clone()))
            .or_insert(Group { count: 0, last: 0 });
        g.count += 1;
        g.last = g.last.max(e.time);
    }
    out
}

// allowing any of these would let every script through
pub fn is_generic(exe: &str) -> bool {
    const TOOLS: &[&str] = &[
        "sh", "bash", "zsh", "fish", "dash", "ksh", "busybox", "env", "sudo", "doas", "su", "cat",
        "cp", "mv", "dd", "tar", "zip", "7z", "rsync", "scp", "grep", "rg", "find", "xargs",
        "head", "tail", "less", "more", "base64", "xxd", "od", "strings", "curl", "wget", "nc",
        "ncat", "socat", "vim", "nvim", "vi", "nano", "emacs", "code", "codium",
    ];
    const RUNTIMES: &[&str] = &[
        "python", "perl", "ruby", "node", "deno", "bun", "lua", "php", "java", "tclsh",
    ];
    let name = exe.rsplit('/').next().unwrap_or(exe);
    TOOLS.contains(&name) || RUNTIMES.iter().any(|r| name.starts_with(r))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generic_tools() {
        assert!(is_generic("/usr/bin/cat"));
        assert!(is_generic("/usr/bin/python3.13"));
        assert!(is_generic("/usr/lib/node_modules/x/node"));
        assert!(!is_generic("/usr/lib/firefox/firefox"));
        assert!(!is_generic("/usr/share/discord/discord"));
    }
}
