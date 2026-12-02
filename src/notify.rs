// the socket desktop agents (hasp agent) connect to. the daemon only ever
// writes to it, so an agent can't change anything, it just gets told

use crate::events::Event;
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::{Duration, Instant};

pub const SOCKET: &str = "/run/hasp/agent.sock";
// same program on the same guard at most once a minute
const QUIET: Duration = Duration::from_secs(60);

pub struct Hub {
    pub listener: Option<UnixListener>,
    agents: Vec<(u32, UnixStream)>,
    last: HashMap<(String, String), Instant>,
}

impl Hub {
    pub fn open() -> Hub {
        let _ = fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create("/run/hasp");
        let _ = fs::remove_file(SOCKET);
        let listener = match UnixListener::bind(SOCKET) {
            Ok(l) => {
                let _ = l.set_nonblocking(true);
                // anyone may connect, each user only hears about their own files
                let _ = fs::set_permissions(SOCKET, fs::Permissions::from_mode(0o666));
                Some(l)
            }
            Err(e) => {
                log!(4, "hasp: no desktop notifications, {SOCKET}: {e}");
                None
            }
        };
        Hub {
            listener,
            agents: Vec::new(),
            last: HashMap::new(),
        }
    }

    pub fn accept(&mut self) {
        let Some(l) = &self.listener else { return };
        while let Ok((s, _)) = l.accept() {
            let Ok(cred) = getsockopt(&s, PeerCredentials) else {
                continue;
            };
            let _ = s.set_nonblocking(true);
            self.agents.push((cred.uid(), s));
        }
    }

    // tell the agents of whoever owns the file
    pub fn send(&mut self, e: &Event, owner: u32) {
        let now = Instant::now();
        let key = (e.guard.clone(), e.exe.clone());
        if self
            .last
            .get(&key)
            .is_some_and(|t| now.duration_since(*t) < QUIET)
        {
            return;
        }
        self.last.insert(key, now);
        let line = e.to_line();
        // a failed write means the agent is gone, it reconnects on its own
        self.agents
            .retain_mut(|(uid, s)| *uid != owner || s.write_all(line.as_bytes()).is_ok());
    }
}
