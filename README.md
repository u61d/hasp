# hasp

Blocks programs from opening files they shouldn't touch: ssh/gpg keys,
saved browser logins and cookies, telegram sessions. Each file gets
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

Let it run for a few days, then see what it caught:

```sh
sudo hasp log
```

```
guard      program        times  last         reason
ssh        /usr/bin/cat       3  11-29 18:07  not on the allow list
firefox    /tmp/.x/upd        1  11-29 21:40  not on the allow list
```

`sudo hasp log --all` prints every event. Blocks also go to the journal as
warnings (`journalctl -u hasp -p warning`), but `hasp log` keeps its own copy
in /var/lib/hasp, so it works with a volatile journal too.

`sudo hasp learn` turns the log into allow entries you can paste. It leaves
out shells, interpreters and tools like cat or curl, because allowing those
would let any script in, and lists anything that looked tampered with
separately.

Add what's legit to `allow`, set `mode = "enforce"` in /etc/hasp/hasp.toml
and `sudo systemctl reload hasp`. A broken config is rejected and the old
one keeps running.

Uninstall:

```sh
sudo systemctl disable --now hasp
sudo rm /usr/local/bin/hasp /etc/systemd/system/hasp.service /etc/systemd/user/hasp-agent.service
sudo rm -r /etc/hasp /var/lib/hasp
```

## Notifications

`hasp agent` runs as you and shows a notification for every block on your
files. Needs a notification daemon (mako, dunst, swaync, your bar's...) and,
for the button, a polkit agent (e.g. hyprpolkitagent).

Hyprland, in hyprland.conf:

```
exec-once = hasp agent
```

Other desktops / uwsm:

```sh
sudo install -Dm644 hasp-agent.service /etc/systemd/user/hasp-agent.service
systemctl --user enable --now hasp-agent
```

Programs that are safe to allow get an "Allow always" button. It asks for
your password and adds the program to /etc/hasp/allowed, so malware running
as you can't click it for itself. Same from a terminal:

```sh
sudo hasp allow ssh /usr/bin/some-tool
```

Shells, interpreters, generic tools and anything in a user-writable folder
never get the button, and `hasp allow` refuses them.

The same program on the same guard notifies at most once a minute.

## Config

```toml
[[guard]]
name = "firefox"
paths = ["~/.mozilla/firefox"]   # ~/ = every user's home
depth = 1                        # how many dirs down to look
files = ["logins.json", "key4.db", "cookies.sqlite"]   # * and ? work, empty = all
skip = ["*.bak"]                 # left out even if files matches
allow = ["/usr/lib/firefox/firefox"]
deny_args = ["--headless", "--marionette"]
```

The shipped hasp.toml covers ssh, gnupg, firefox, chromium, chrome, brave
and telegram. No flatpak paths yet.

## Limitations

- root malware can just stop it
- a compromised allowed program (e.g. firefox exploited at runtime) is
  still trusted
- interpreters can't be allow-listed, allowing python allows every script.
  so no electrum etc.
- same for apps that keep their own code in your home folder, like
  discord's updater. anything running as you can patch them, so hasp
  can't vouch for them

## TODO

- allow once (for a few minutes) next to allow always
- sandbox for npm/pip/makepkg so install scripts can't see $HOME
- AUR package

## License

MIT