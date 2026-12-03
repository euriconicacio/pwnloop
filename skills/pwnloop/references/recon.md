# Recon

Goal: a complete port/service picture within a few minutes, without blocking on
the slow scans. Everything runs inside the container via `pwnloop x '...'`.

## Setup

```bash
T=10.10.11.x; NAME=machinename
pwnloop x "mkdir -p /engagements/$NAME/{scans,loot,www}"
pwnloop x "ip -4 addr show tun0 | grep inet"     # your attacker IP — use this in payloads
```

## Layered scanning

Run these three at once. The first gives you something to work with in seconds;
the others keep running in the background.

```bash
# 1. fast top ports, no ping (HTB hosts often drop ICMP)
pwnloop x "nmap -Pn -T4 --top-ports 1000 -oN /engagements/$NAME/scans/nmap-top.txt $T"

# 2. full TCP range, background
pwnloop x "nmap -Pn -T4 -p- --min-rate 3000 -oN /engagements/$NAME/scans/nmap-all.txt $T" &

# 3. UDP top 100, background — slow, but SNMP/TFTP/NFS live here
pwnloop x "nmap -Pn -sU -T4 --top-ports 100 -oN /engagements/$NAME/scans/nmap-udp.txt $T" &
```

Then deep-scan only the ports that are actually open:

```bash
PORTS=$(pwnloop x "grep -oP '^\d+(?=/tcp\s+open)' /engagements/$NAME/scans/nmap-all.txt | paste -sd,")
pwnloop x "nmap -Pn -sCV -p $PORTS -oN /engagements/$NAME/scans/nmap-deep.txt $T"
```

`-sCV` (default scripts + version) is where the useful detail comes from:
versions, TLS subject names, SMB signing, HTTP titles, anonymous FTP.

## Hostnames and vhosts — do this immediately

Lab web apps are frequently virtual-host gated: hitting the raw IP gives a
default page or a redirect, while `Host: machine.htb` gives the real app.

Sources of the real hostname, in order of reliability:
- nmap `-sCV` output: `http-title`, redirect `Location:` headers
- TLS certificate CN/SAN (`ssl-cert` script output)
- SMB/LDAP domain name (`nmap --script smb-os-discovery`)
- the HTB machine name itself, as `<name>.htb`

Add every candidate to the container's hosts file:

```bash
pwnloop x "echo '$T machine.htb www.machine.htb' >> /etc/hosts"
```

Append only — `sed -i /etc/hosts` fails inside a container with
`Device or resource busy`, because `/etc/hosts` is bind-mounted and `sed -i`
works by renaming a temporary file over the original. To replace a line, read
the file, filter it, and append the corrected set rather than editing in place.

When the raw IP 302s to a hostname, that is vhost gating and it is worth
fuzzing for more vhosts *immediately* — the hostname you were given is rarely
the only one. Take the response size of a deliberately wrong `Host` header as
the `-fs` filter:

```bash
pwnloop x "curl -s -o /dev/null -w '%{size_download}\n' -H 'Host: nope.machine.htb' http://$T/"
pwnloop x "ffuf -u http://$T/ -H 'Host: FUZZ.machine.htb' -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt -fs <size> -s"
```

**When a size/word filter matches *everything*, the redirect is echoing the
Host.** A 301/302 whose body is `... href="http://FUZZ.machine.htb/" ...`
changes length with the candidate name, so `-fs`/`-fw` against one baseline
never matches and every word in the list looks "found". Don't trust that list:
switch the filter to the HTTP *status* instead (`-fc 301,302` to hide the
default redirect, or `-mc 200,401,403`), or probe a handful of likely names
directly and compare status codes — the real internal vhost usually answers
with a *different code* (a 401/200), not merely a different size. On this box
the only true vhost (`statistics.`) was a 401 hiding in a sea of 301s that the
size filter had flagged as hits.

Then fuzz for more subdomains once you know the base domain — see
`references/web.md`.

## Reading the output

**Print the full port list once and read all of it.** `tail -20` on a scan
result is how a service gets missed — a broker, a database, an admin panel
sitting in the middle of a list you only saw the end of. Filtering is for a
result you already understand, not for deciding what the scan found. Running the
right scan and then not reading its output is indistinguishable from not running
it.

```bash
pwnloop x "grep -E '^[0-9]+/(tcp|udp) +open' /engagements/$NAME/scans/nmap-all.txt"
```

Then ask which of those ports has no business being there. On a hardened host the
standard services are hardened; the one service that does not belong to the
host's role — MQTT on a domain controller, IIS on a database server — is where
the path usually is.

For each open port, record in FINDINGS.md: port, protocol, service, exact
version string. The version string is the input to `searchsploit`:

```bash
pwnloop x "searchsploit apache 2.4.49"
pwnloop x "searchsploit -m <path>"       # copy a PoC into the working directory
```

Version-based exploits are only worth chasing when the version is precise and
the exploit is remote-unauthenticated. A vague banner is a `LEAD`, not a plan.

Record each surface you sweep — including the ones that come back empty — as a
row in the ledger's `## Coverage` table. An unexamined port and a clean one must
not look alike.

## Quick triage table

| Open | First move |
|------|-----------|
| 21 FTP | anonymous login, then `ls -la`, look for uploads dir writable + web root |
| 22 SSH | note version; never brute force root; wait for credentials from elsewhere |
| 53 DNS | zone transfer `dig axfr @$T domain.htb` |
| 80/443/8080 | full web track — see `references/web.md` |
| 111/2049 | `showmount -e $T`, mount NFS exports |
| 135/139/445 | SMB track — shares, null session, RID cycling |
| 161 UDP | `onesixtyone`, then `snmpwalk` with community `public` |
| 389/636 | LDAP anonymous bind, dump naming contexts |
| 1433/3306/5432 | default creds, then service-specific file read/write |
| 3389 | note it; useful after you have credentials |
| 5985/5986 | WinRM — instant shell once you have Windows creds |
| 6379 | Redis unauthenticated — see `references/services.md` |
