// inode marks via fanotify, inotify on the dirs for files that show up later
// (new keys, atomic saves) plus a full rescan every rescan_secs.
// SIGHUP reloads the config

use crate::config::{self, Config, Mode};
use crate::events::{self, Event};
use crate::notify::Hub;
use crate::proc::{self, Proc, Verdict};
use nix::errno::Errno;
use nix::fcntl::AT_FDCWD;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::fanotify::{
    EventFFlags, Fanotify, FanotifyEvent, FanotifyResponse, InitFlags, MarkFlags, MaskFlags,
    Response,
};
use nix::sys::inotify::{AddWatchFlags, InitFlags as InotifyFlags, Inotify, WatchDescriptor};
use nix::sys::signal::{SigSet, Signal};
use nix::sys::signalfd::{SfdFlags, SignalFd};
use nix::sys::stat::fstat;
use std::collections::HashMap;
use std::fs;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::MetadataExt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

// per guard
const MAX_DIRS: usize = 5000;

struct Daemon {
    cfg: Config,
    fan: Fanotify,
    ino: Inotify,
    // (dev, ino) -> guard index. never shrinks, so mv'ing a file out
    // doesn't unguard it
    files: HashMap<(u64, u64), usize>,
    dirs: HashMap<WatchDescriptor, (PathBuf, usize)>,
    events: events::Log,
    hub: Hub,
}

pub fn run(cfg: Config, cfg_path: &Path) -> Result<(), String> {
    if !nix::unistd::geteuid().is_root() {
        return Err("run needs root".into());
    }
    let fan = Fanotify::init(
        InitFlags::FAN_CLASS_CONTENT
            | InitFlags::FAN_CLOEXEC
            | InitFlags::FAN_NONBLOCK
            | InitFlags::FAN_UNLIMITED_QUEUE
            | InitFlags::FAN_UNLIMITED_MARKS,
        EventFFlags::O_RDONLY | EventFFlags::O_LARGEFILE | EventFFlags::O_CLOEXEC,
    )
    .map_err(|e| format!("fanotify_init: {e} (kernel without fanotify permission events?)"))?;
    let ino = Inotify::init(InotifyFlags::IN_NONBLOCK | InotifyFlags::IN_CLOEXEC)
        .map_err(|e| format!("inotify_init: {e}"))?;

    let mut hup = SigSet::empty();
    hup.add(Signal::SIGHUP);
    hup.thread_block()
        .map_err(|e| format!("blocking SIGHUP: {e}"))?;
    let sig = SignalFd::with_flags(&hup, SfdFlags::SFD_NONBLOCK | SfdFlags::SFD_CLOEXEC)
        .map_err(|e| format!("signalfd: {e}"))?;

    let mut d = Daemon {
        cfg,
        fan,
        ino,
        files: HashMap::new(),
        dirs: HashMap::new(),
        events: events::Log::open(),
        hub: Hub::open(),
    };
    d.scan();
    log!(5, "hasp {}: {}", env!("CARGO_PKG_VERSION"), d.summary());

    let mut next_scan = Instant::now() + d.every();
    loop {
        let wait = next_scan.saturating_duration_since(Instant::now());
        let timeout = PollTimeout::try_from(wait).unwrap_or(PollTimeout::MAX);
        let (fan_ready, ino_ready, sig_ready, sock_ready) = {
            let mut fds = vec![
                PollFd::new(d.fan.as_fd(), PollFlags::POLLIN),
                PollFd::new(d.ino.as_fd(), PollFlags::POLLIN),
                PollFd::new(sig.as_fd(), PollFlags::POLLIN),
            ];
            if let Some(l) = &d.hub.listener {
                fds.push(PollFd::new(l.as_fd(), PollFlags::POLLIN));
            }
            match poll(&mut fds, timeout) {
                Ok(_) | Err(Errno::EINTR) => {}
                Err(e) => return Err(format!("poll: {e}")),
            }
            let ready = |f: &PollFd| f.revents().is_some_and(|r| r.contains(PollFlags::POLLIN));
            (
                ready(&fds[0]),
                ready(&fds[1]),
                ready(&fds[2]),
                fds.get(3).is_some_and(ready),
            )
        };

        if fan_ready {
            while let Ok(events) = d.fan.read_events() {
                if events.is_empty() {
                    break;
                }
                for ev in &events {
                    d.answer(ev);
                }
            }
        }
        if sock_ready {
            d.hub.accept();
        }
        if ino_ready && d.new_files() {
            next_scan = next_scan.min(Instant::now() + Duration::from_secs(1));
        }
        if sig_ready {
            while let Ok(Some(_)) = sig.read_signal() {}
            d.reload(cfg_path);
            next_scan = Instant::now() + d.every();
        }
        if Instant::now() >= next_scan {
            d.scan();
            next_scan = Instant::now() + d.every();
        }
    }
}

impl Daemon {
    fn summary(&self) -> String {
        let mode = match self.cfg.mode {
            Mode::Watch => "watch mode, nothing is blocked",
            Mode::Enforce => "enforcing",
        };
        format!(
            "{mode}; guarding {} files in {} folders",
            self.files.len(),
            self.dirs.len()
        )
    }

    fn every(&self) -> Duration {
        Duration::from_secs(self.cfg.rescan_secs.max(5))
    }

    fn reload(&mut self, path: &Path) {
        match config::load(path) {
            Ok(cfg) => {
                self.cfg = cfg;
                // guard indexes may have moved
                self.files.clear();
                self.scan();
                log!(5, "hasp: reloaded, {}", self.summary());
            }
            Err(e) => log!(3, "hasp: reload failed, keeping the old config: {e}"),
        }
    }

    fn scan(&mut self) {
        let mut dirs = HashMap::new();
        let mut found = Vec::new();
        walk(
            &self.cfg,
            &mut |gi, dir| {
                let flags = AddWatchFlags::IN_CREATE
                    | AddWatchFlags::IN_MOVED_TO
                    | AddWatchFlags::IN_ONLYDIR;
                if let Ok(wd) = self.ino.add_watch(dir, flags) {
                    dirs.insert(wd, (dir.to_path_buf(), gi));
                }
            },
            &mut |gi, file| found.push((gi, file.to_path_buf())),
        );
        self.dirs = dirs;
        for (gi, file) in found {
            self.mark(gi, &file);
        }
    }

    fn mark(&mut self, gi: usize, file: &Path) {
        let Ok(md) = fs::symlink_metadata(file) else {
            return;
        };
        if !md.is_file() {
            return;
        }
        let res = self.fan.mark(
            MarkFlags::FAN_MARK_ADD | MarkFlags::FAN_MARK_DONT_FOLLOW,
            MaskFlags::FAN_OPEN_PERM,
            AT_FDCWD,
            Some(file),
        );
        match res {
            Ok(()) => {
                self.files.entry((md.dev(), md.ino())).or_insert(gi);
            }
            Err(e) => log!(4, "hasp: can't guard {}: {e}", file.display()),
        }
    }

    // true if a new dir showed up and we should rescan
    fn new_files(&mut self) -> bool {
        let Ok(events) = self.ino.read_events() else {
            return false;
        };
        let mut rescan = false;
        for ev in events {
            if ev.mask.contains(AddWatchFlags::IN_ISDIR) {
                rescan = true;
                continue;
            }
            let (Some(name), Some((dir, gi))) = (ev.name, self.dirs.get(&ev.wd).cloned()) else {
                continue;
            };
            if self.cfg.guards[gi].wants(&name.to_string_lossy()) {
                self.mark(gi, &dir.join(name));
            }
        }
        rescan
    }

    fn answer(&mut self, ev: &FanotifyEvent) {
        if !ev.check_version() {
            log!(3, "hasp: fanotify metadata version mismatch, exiting");
            std::process::exit(1);
        }
        let Some(fd) = ev.fd() else { return };
        if !ev.mask().contains(MaskFlags::FAN_OPEN_PERM) {
            return;
        }
        // never leave the opener hanging, even on a panic
        let event = catch_unwind(AssertUnwindSafe(|| self.decide(ev))).unwrap_or(None);
        let deny = event.as_ref().is_some_and(|(e, _)| e.blocked);
        let response = if deny {
            Response::FAN_DENY
        } else {
            Response::FAN_ALLOW
        };
        if let Err(e) = self.fan.write_response(FanotifyResponse::new(fd, response)) {
            log!(3, "hasp: answering pid {}: {e}", ev.pid());
        }
        // logged after answering, so the opener isn't kept waiting on disk
        if let Some((e, owner)) = event {
            log!(
                4,
                "{} [{}] {} by {} (pid {}, uid {}): {}; parents: {}",
                if e.blocked { "blocked" } else { "would block" },
                e.guard,
                e.file,
                e.exe,
                e.pid,
                e.uid,
                e.why,
                e.parents
            );
            self.events.write(&e);
            self.hub.send(&e, owner);
        }
    }

    // Some((event, owner of the file)) if the open looks wrong
    fn decide(&self, ev: &FanotifyEvent) -> Option<(Event, u32)> {
        let pid = ev.pid();
        if pid as u32 == std::process::id() {
            return None;
        }
        let fd = ev.fd()?;
        let st = fstat(fd).ok()?;
        let &gi = self.files.get(&(st.st_dev, st.st_ino))?;
        let g = &self.cfg.guards[gi];
        let file = fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).unwrap_or_default();
        let p = Proc::read(pid);
        let exe = p
            .exe
            .as_deref()
            .map_or("?".into(), |e| e.display().to_string());
        let uid = p.uid.map_or("?".into(), |u| u.to_string());

        match proc::judge(g, &p, self.cfg.allow_root) {
            Verdict::Allow(why) => {
                if self.cfg.log_allowed {
                    log!(
                        6,
                        "allowed [{}] {} by {exe} (pid {pid}): {why}",
                        g.name,
                        file.display()
                    );
                }
                None
            }
            Verdict::Block(why) => Some((
                Event {
                    time: events::now(),
                    blocked: self.cfg.mode == Mode::Enforce,
                    guard: g.name.clone(),
                    pid,
                    uid,
                    exe,
                    file: file.display().to_string(),
                    why,
                    parents: proc::lineage(p.ppid, 4),
                },
                st.st_uid,
            )),
        }
    }
}

pub fn check(cfg: &Config) -> Result<(), String> {
    println!("mode: {:?}", cfg.mode);
    let mut count = vec![0; cfg.guards.len()];
    walk(cfg, &mut |_, _| {}, &mut |gi, file| {
        count[gi] += 1;
        println!("{:<10} {}", cfg.guards[gi].name, file.display());
    });
    println!();
    for (g, n) in cfg.guards.iter().zip(&count) {
        let missing: Vec<_> = g.allow.iter().filter(|a| !a.exists()).collect();
        print!("{:<10} {n} files", g.name);
        if !missing.is_empty() {
            print!(
                " (not installed: {})",
                missing
                    .iter()
                    .map(|m| m.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        println!();
    }
    if !nix::unistd::geteuid().is_root() {
        println!("\nnot root: other users' folders weren't looked at");
    }
    Ok(())
}

fn walk(cfg: &Config, on_dir: &mut dyn FnMut(usize, &Path), on_file: &mut dyn FnMut(usize, &Path)) {
    let homes = config::homes();
    for (gi, g) in cfg.guards.iter().enumerate() {
        let mut budget = MAX_DIRS;
        for root in g.roots(&homes) {
            walk_dir(cfg, gi, &root, 0, &mut budget, on_dir, on_file);
        }
    }
}

fn walk_dir(
    cfg: &Config,
    gi: usize,
    dir: &Path,
    level: usize,
    budget: &mut usize,
    on_dir: &mut dyn FnMut(usize, &Path),
    on_file: &mut dyn FnMut(usize, &Path),
) {
    if *budget == 0 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    *budget -= 1;
    on_dir(gi, dir);
    let g = &cfg.guards[gi];
    for entry in entries.flatten() {
        // file_type() doesn't follow symlinks
        let Ok(ft) = entry.file_type() else { continue };
        let path = entry.path();
        if ft.is_dir() {
            if level < g.depth {
                walk_dir(cfg, gi, &path, level + 1, budget, on_dir, on_file);
            }
        } else if ft.is_file() && g.wants(&entry.file_name().to_string_lossy()) {
            on_file(gi, &path);
        }
    }
}
