# Changelog

## 0.3.0

- `hasp agent`: desktop notifications for blocks on your files, with an
  "Allow always" button for programs that are safe to allow
- `hasp allow GUARD PROGRAM`: saves to /etc/hasp/allowed, the button runs
  it through pkexec
- the daemon serves /run/hasp/agent.sock, write-only, each user only hears
  about their own files
- hasp-agent.service user unit

## 0.2.0

- `hasp check | head` no longer panics on the closed pipe
- `hasp log`: blocks grouped by program, `--all` for every event
- `hasp learn`: suggests allow entries from the log, skips shells,
  interpreters and other generic tools
- blocks are kept in /var/lib/hasp/events.tsv as well as the journal
- `systemctl reload hasp` reloads the config, a broken one is rejected
- log lines carry syslog levels, blocks are warnings
- `?` in file patterns, `skip` to leave files out
- ssh guard skips known_hosts, \*.pub, authorized_keys and config. curl
  reads known_hosts on every run, and none of them are secret
- telegram guard only covers the session files now
- dropped the discord guard: discord runs from ~/.config/discord, where any
  user process can patch it, so it can't be allow-listed safely

## 0.1.0

First version. Guards ssh, gnupg, firefox, chromium, chrome, brave,
telegram and discord files, watch and enforce modes.
