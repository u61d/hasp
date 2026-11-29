# hasp

Blocks programs from opening files they shouldn't touch: ssh/gpg keys,
saved browser logins and cookies, telegram/discord sessions. Each file gets
an allow list of programs, anything else is denied.

Uses fanotify permission events, so the open is held in the kernel until
hasp answers. Nothing gets read first.

Early. Start in watch mode (the default), read the log, then enforce.

## What gets blocked

An open is denied if the program:

- isn't on the allow list (full path, so a copy of ssh in /tmp doesn't count)
- or any dir above it is writable by non-root
- is being ptraced
- was started with LD_PRELOAD or LD_AUDIT
- has executable code mapped from a user-writable file
- (or a parent running the same binary) has one of the guard's `deny_args`,
  e.g. a browser launched with `--headless` / `--remote-debugging-port`

Root is let through unless you set `allow_root = false`.

Marks are on the inodes, so hard links or moving the file elsewhere don't
help. New files (new keys, firefox replacing logins.json on save) are picked
up via inotify right away.

If hasp dies the kernel allows everything again, so a crash won't lock you out.

## Install

Needs rust (`pacman -S rust`).

```sh
git clone https://github.com/u61d/hasp
cd hasp
cargo build --release
sudo install -Dm755 target/release/hasp /usr/local/bin/hasp
sudo install -Dm644 hasp.toml /etc/hasp/hasp.toml
sudo install -Dm644 hasp.service /etc/systemd/system/hasp.service
sudo systemctl daemon-reload
sudo systemctl enable --now hasp
```

`sudo hasp check` lists the guarded files and any allowed program that isn't
installed.

Watch the log for a few days:

```sh
journalctl -u hasp -f
```

```
would block [ssh] /home/me/.ssh/id_ed25519 by /usr/bin/cat (pid 4242, uid 1000): not on the allow list; parents: bash[4200] < kitty[1022] < systemd[1001]
```

Add anything legit to `allow`, then set `mode = "enforce"` in
/etc/hasp/hasp.toml and `sudo systemctl restart hasp`.

Uninstall:

```sh
sudo systemctl disable --now hasp
sudo rm /usr/local/bin/hasp /etc/systemd/system/hasp.service
sudo rm -r /etc/hasp
```

## Config

```toml
[[guard]]
name = "firefox"
paths = ["~/.mozilla/firefox"]   # ~/ = every user's home
depth = 1                        # how many dirs down to look
files = ["logins.json", "key4.db", "cookies.sqlite"]   # * works, empty = all
allow = ["/usr/lib/firefox/firefox"]
deny_args = ["--headless", "--marionette"]
```

The shipped hasp.toml covers ssh, gnupg, firefox, chromium, chrome, brave,
telegram and discord. No flatpak paths yet.

## Limitations

- root malware can just stop it
- a compromised allowed program (e.g. firefox exploited at runtime) is
  still trusted
- interpreters can't be allow-listed, allowing python allows every script.
  so no electrum etc.
- no notifications yet, blocked programs just get EPERM and the reason
  goes to the journal

## TODO

- desktop notifications with allow once/always
- sandbox for npm/pip/makepkg so install scripts can't see $HOME
- AUR package

## License

MIT