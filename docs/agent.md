# Signing agent: installation and distribution

`stella-sign-agent` runs on the signer's PC and lets UNSCH web pages sign with **their DNIe** or
with **the digital certificate installed on their computer**. It serves the same `/v1` API as
the server, only on `http://127.0.0.1:8790`, only for allowed sites, and asks for confirmation
on every signature. How a page uses it: [`integration.md`](integration.md#example-browser--agent-users-dnie).

## What each PC needs

| System                                      | Installer                                                                | Certificates the agent sees                                                                             |
| ------------------------------------------- | ------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------- |
| Windows 10/11 (x64)                         | `stella-sign-agent-windows-x64-setup.exe`, per user, no admin rights     | Windows personal store (`certmgr.msc`): imported `.pfx`, tokens and the **DNIe with the RENIEC driver** |
| macOS 11 or later (Intel and Apple Silicon) | `stella-sign-agent-macos-universal.pkg` (asks for the computer password) | Login keychain and DNIe (PC/SC reader, no extra driver)                                                 |
| Linux x64 (glibc 2.35+)                     | `stella-sign-agent-linux-x64.tar.gz` + `./install.sh`                    | DNIe (`pcscd` and the reader driver); dialog with `zenity` or `kdialog`                                 |

The DNIe needs a smart card reader. The person types the PIN on the page; the agent does not
store it.

**DNIe 3.0** (the current card, ATR `3BDF9600…`): on **Windows** it goes through the RENIEC
driver and the Windows store. On macOS and Linux the agent talks to it over PC/SC with the
commands in RENIEC's APDU manual (IAS applet, signing key `0x82`, RSA PKCS#1 v1.5 with SHA-256).
If a card refuses them without a secure channel (PACE with the CAN printed on the card, which the
agent does not open yet), `GET /v1/certificates` leaves it out and adds an
`X-Certificate-Notice` header with a message for the user (`certs.notices` in the JS client).
DNIe 1 and 2 work on every system.

## Downloads

For now the installers are served from **`https://agent.stella.org.pe`** (`R2_PUBLIC_URL`).
When the university gets the plan they will move to a `unsch.edu.pe` subdomain (see
[Changing the domain](#changing-the-domain)).

**https://agent.stella.org.pe** is the link to share with users: the download page detects the
visitor's OS and offers its installer, with the version, SHA-256 and installation steps
(`packaging/download/index.html`, uploaded by the CI on every release).

Direct links to the latest version:

```
https://agent.stella.org.pe/stella-sign-agent/latest/stella-sign-agent-windows-x64-setup.exe
https://agent.stella.org.pe/stella-sign-agent/latest/stella-sign-agent-macos-universal.pkg
https://agent.stella.org.pe/stella-sign-agent/latest/stella-sign-agent-linux-x64.tar.gz
https://agent.stella.org.pe/stella-sign-agent/latest.json     version, URL and SHA-256 of each installer
https://agent.stella.org.pe/stella-sign-agent/v0.2.0/...       each version, never changed, with SHA256SUMS.txt
```

Web pages can build the link with `StellaSign.installerUrl(R2_PUBLIC_URL)` from the JavaScript
client, which picks the installer for the visitor's OS (it returns `null` on phones and
tablets).

## Install, update and uninstall

### With one command (recommended)

```bash
curl -fsSL https://agent.stella.org.pe/install.sh | sh          # macOS and Linux (Terminal)
```

```powershell
irm https://agent.stella.org.pe/install.ps1 | iex               # Windows (PowerShell, no admin)
```

The scripts (`packaging/install/`, uploaded to the bucket root by the CI on every release) read
`latest.json`, download the installer for the OS, check its SHA-256, install it and wait for the
agent to answer on `/health`. Running them again updates the agent. They also avoid the
unsigned-installer warnings: a file downloaded by `curl` or `Invoke-WebRequest` carries no
"downloaded from the internet" mark (macOS quarantine, Windows Mark of the Web), and
`installer -pkg` / the silent Inno Setup run do not go through Gatekeeper or SmartScreen. Their
integrity comes from HTTPS plus the SHA-256 in `latest.json`.

- **macOS:** asks for the computer password (`sudo installer -pkg …`).
- **Linux:** x86_64 only; runs the package's `install.sh` (no root).
- **Windows:** runs the installer with `/VERYSILENT` (per user, no admin rights).
- `STELLA_AGENT_URL` (or `$env:STELLA_AGENT_URL`) points them at another domain, for example
  during a [domain change](#changing-the-domain).

To **uninstall** (stops the agent and removes the program and its start at login):

```bash
curl -fsSL https://agent.stella.org.pe/uninstall.sh | sh        # macOS (asks for the password) and Linux
```

```powershell
irm https://agent.stella.org.pe/uninstall.ps1 | iex             # Windows (runs the installer's own uninstaller)
```

Each user's configuration (`agent.local.toml`) and signing audit log are kept; the script prints
their folders in case they should be deleted too. Running it when the agent is not installed
only says so.

The download page shows the four commands with a copy button. The CI installs and then
uninstalls with them on clean Windows, macOS and Linux runners on every PR that touches
`packaging/`, and checks that nothing is left running or at login.

### With the downloaded installer

- **Windows:** run the `.exe`. It installs to `%LOCALAPPDATA%\Programs\stella-sign`, starts at
  login and starts right after installing. To update, run the new installer (it stops the old
  agent). Uninstall from _Settings → Apps_ (or `uninstall.ps1` above).
- **macOS:** open the `.pkg`. It installs to `/Library/Application Support/stella-sign/bin` with
  a LaunchAgent that starts it in each user's session. Update: open the new `.pkg`.
  Uninstall: `uninstall.sh` above, or `sudo "/Library/Application Support/stella-sign/bin/uninstall.sh"`.
- **Linux:** `tar xzf stella-sign-agent-*-linux-x64.tar.gz && cd stella-sign-agent-*/ && ./install.sh`.
  It installs to `~/.local/share/stella-sign/bin` and starts with the graphical session.
  Uninstall: `uninstall.sh` above.

The agent does not update itself: each PC installs the new version when it is published.

While the installers are **not code-signed**, the OS warns when they are opened from the
browser's downloads (the one-line install above avoids this):

- Windows SmartScreen: _"Windows protected your PC"_ → **More info → Run anyway**.
- macOS: _"Apple could not verify … is free of malware"_ (older versions: _"unidentified
  developer"_) → **Done**, then **System Settings → Privacy & Security → Open Anyway**. Or, for
  a file already downloaded: `xattr -d com.apple.quarantine ~/Downloads/stella-sign-agent-macos-universal.pkg`
  and open it again.

Removing those warnings needs a code-signing certificate for Windows and an Apple Developer
account (Developer ID Installer + notarization). `build-pkg.sh` already signs the `.pkg` when
`MACOS_INSTALLER_IDENTITY` is set; notarization and Windows signing are not in the CI yet.

Check that it works: open `http://127.0.0.1:8790/health` in the browser (it answers `ok`).

## Configuration

The installer puts an `agent.toml` next to the executable with UNSCH's settings: the allowed
sites (`allowed_origins`) and, if set, the TSA. `packaging/agent-config.sh` writes it from the
CI's `AGENT_ALLOWED_ORIGINS` variable.

**Allowed origins.** A comma-separated list in `AGENT_ALLOWED_ORIGINS` (an array in
`allowed_origins`). Each item is either an exact origin (`https://intranet.unsch.edu.pe`) or a
domain wildcard:

| Pattern                  | Matches                                                     | Does not match                                                                        |
| ------------------------ | ----------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| `https://*.unsch.edu.pe` | `https://intranet.unsch.edu.pe`, `https://a.b.unsch.edu.pe` | `https://unsch.edu.pe`, `http://intranet.unsch.edu.pe`, `https://x.unsch.edu.pe:8443` |
| `http://localhost:5173`  | exactly that origin                                         | any other port or host                                                                |
| `*`                      | any site (development only)                                 |                                                                                       |

The published installers allow `https://*.unsch.edu.pe`, so **any system on a university
subdomain** can use the agent without changes. A site outside that domain is added to
`AGENT_ALLOWED_ORIGINS` and a new version is published; PCs get it when they update.

To change something on a single PC, do not edit that file (the next update replaces it); use
`agent.local.toml` in the user's folder, which takes precedence:

| System  | Folder                                       |
| ------- | -------------------------------------------- |
| Windows | `%APPDATA%\stella-sign\`                     |
| macOS   | `~/Library/Application Support/stella-sign/` |
| Linux   | `~/.config/stella-sign/`                     |

```toml
# agent.local.toml: replaces the whole list
[agent]
allowed_origins = ["https://*.unsch.edu.pe", "http://localhost:5173"]
```

After changing it, restart the agent (log out and in, or end the `stella-sign-agent` process
and start it again). `stella-sign-agent config` shows the files it read and the effective
configuration. The audit trail of every signature is in `%LOCALAPPDATA%\stella-sign\audit\`
(Windows) or under the user folder from the table (`audit/signatures.jsonl`).

## Publishing a version

The CI (`.github/workflows/agent-release.yml`) builds the three installers on every PR that
touches the agent or `packaging/`, and on a `v*` tag attaches them to the GitHub release and
uploads them to R2.

### Current setup

Done once, already in place since v0.2.0:

| Where                                     | What                                                                                           |
| ----------------------------------------- | ---------------------------------------------------------------------------------------------- |
| Cloudflare → R2                           | Bucket `stella-sign-agent` (ENAM), no CORS policy, `r2.dev` URL disabled                       |
| Cloudflare → R2 → bucket → Custom Domains | `agent.stella.org.pe`, minimum TLS 1.2, Active / Enabled                                       |
| Cloudflare → DNS (`stella.org.pe`)        | `agent` record of type **R2**, Proxied (created by the custom domain; managed from the bucket) |
| Cloudflare → R2 → API Tokens              | Account token `stella-sign-agent-ci`: Object Read & Write on `stella-sign-agent` only          |
| Cloudflare → Rules (`stella.org.pe`)      | URL Rewrite Rule `agent: raíz a index.html` (`/` → `/index.html`)                              |
| GitHub → Actions secrets                  | `R2_ACCOUNT_ID`, `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`                                    |
| GitHub → Actions variables                | `R2_BUCKET`, `R2_PUBLIC_URL`, `AGENT_ALLOWED_ORIGINS=https://*.unsch.edu.pe`                   |

The local copy of those values is `.env.prod` (not versioned; template: `.env.example`).

### From scratch: Cloudflare R2 and GitHub

Everything in the Cloudflare dashboard of the account that holds `stella.org.pe`.

**1. Bucket.** _R2 Object Storage → Create bucket_, name `stella-sign-agent`, automatic
location. Leave the other options at their defaults.

**2. Public domain.** In the bucket: _Settings → Custom Domains → Add_, type
`agent.stella.org.pe` and confirm with the defaults:

- **Minimum TLS: 1.2** (the default; keep it). Every current browser and OS supports it. 1.3
  would lock out old machines (Windows 7/8.1, old browsers) without any real gain for
  downloading installers, whose integrity is checked with SHA-256.
- Cloudflare creates the DNS record by itself (type **R2**, _Proxied_, target
  `stella-sign-agent`) in the `stella.org.pe` zone. Do not edit it by hand; it is managed from
  the bucket. The domain must be in the same account.

Wait until the row shows _Status: Active_ and _Access: Enabled_. Leave the _Public Development
URL_ (`r2.dev`) **disabled**: it is meant for testing and is rate limited.

**3. Write token for the CI.** _R2 Object Storage → API Tokens_ (_Manage API tokens_ on the R2
overview) → **Create Account API token** (not a user token: an account token keeps working
when the person who created it leaves the organization):

| Field                       | Value                                                  |
| --------------------------- | ------------------------------------------------------ |
| Token name                  | `stella-sign-agent-ci`                                 |
| Permissions                 | **Object Read & Write**                                |
| Specify bucket(s)           | _Apply to specific buckets only_ → `stella-sign-agent` |
| TTL                         | _Forever_ (or a date, and write down when to renew it) |
| Client IP Address Filtering | empty (GitHub runners have no fixed IP)                |

On creation Cloudflare shows **only once** the _Token value_, _Access Key ID_, _Secret Access
Key_ and the S3 endpoint. Copy the **Access Key ID** and **Secret Access Key** right away (they
go in `.env.prod`, step 6). The _Token value_ (`cfat_…`) is for the Cloudflare API and the CI
does not use it; no need to keep it, but do not revoke the token, since the S3 keys depend on
it. Do not reuse another token from the account (for example one scoped to another bucket): it
would have no permission on `stella-sign-agent`.

The **Account ID** is in _R2 Object Storage → Overview_ (_Account details_), and it is also the
subdomain of the _S3 API_ URL the bucket shows in _Settings → General_:
`https://<ACCOUNT_ID>.r2.cloudflarestorage.com/stella-sign-agent`.

**4. Download page at the root.** R2 does not serve `index.html` for `/` by itself. Cloudflare
→ domain `stella.org.pe` → _Rules → Overview → Create rule → URL Rewrite Rule_:

| Field                         | Value                                                                                             |
| ----------------------------- | ------------------------------------------------------------------------------------------------- |
| Rule name                     | `agent: raíz a index.html`                                                                        |
| If incoming requests match... | _Custom filter expression_: _Hostname_ equals `agent.stella.org.pe` **And** _URI Path_ equals `/` |
| Then... → Path                | **Rewrite to...** → _Static_ → `/index.html`                                                      |
| Then... → Query               | _Preserve_                                                                                        |

The expression preview must read
`(http.host eq "agent.stella.org.pe" and http.request.uri.path eq "/")`. **Path defaults to
_Preserve_**: if it is left that way the rule does nothing and `/` keeps returning 404. Press
_Deploy_; the rule list shows _Rewrite path to /index.html_ and _Active_.

**5. Bucket CORS: not needed.** The download links and the page on `agent.stella.org.pe` do not
use it. Only if a page on another domain (for example a system on `*.unsch.edu.pe`) reads
`latest.json` with `fetch` from the browser, add under _Settings → CORS Policy → Add_:

```json
[
  {
    "AllowedOrigins": ["https://*.unsch.edu.pe"],
    "AllowedMethods": ["GET", "HEAD"],
    "AllowedHeaders": ["*"],
    "MaxAgeSeconds": 3600
  }
]
```

R2 accepts **one** `*` wildcard per origin: `https://*.unsch.edu.pe` covers any subdomain
(`https://intranet.unsch.edu.pe`, `https://a.b.unsch.edu.pe`), but not `https://unsch.edu.pe`
nor `http://`. Add those as separate list items if needed (`"https://unsch.edu.pe"`, or
`"http://localhost:5173"` for development: ports take no wildcard). Each origin is
`scheme://host[:port]`, with no path and no trailing `/`. After changing the CORS policy, purge
the cache for `agent.stella.org.pe` (_Caching → Purge Cache → Custom Purge → Hostname_). To
check it:
`curl -sI -H "Origin: https://intranet.unsch.edu.pe" https://agent.stella.org.pe/stella-sign-agent/latest.json | grep -i access-control`.

(This is the **bucket's** CORS, for downloads. The **agent's** on each PC is
`AGENT_ALLOWED_ORIGINS`, with the same `https://*.unsch.edu.pe` form.)

**6. GitHub.** The settings live in `.env.prod` (not versioned; template: `.env.example`):

```bash
cp .env.example .env.prod      # fill in R2_ACCOUNT_ID, R2_ACCESS_KEY_ID and R2_SECRET_ACCESS_KEY
gh auth login                  # once, with an account that is admin on the repo
make github/config             # uploads each value to GitHub (as a secret or a variable)
```

`make github/config` stores these under _Settings → Secrets and variables → Actions_ (they can
also be entered by hand there):

| Tab           | Name                    | Value                         | Purpose                                                   |
| ------------- | ----------------------- | ----------------------------- | --------------------------------------------------------- |
| **Secrets**   | `R2_ACCOUNT_ID`         | Account ID (step 3)           | R2 S3 endpoint                                            |
| **Secrets**   | `R2_ACCESS_KEY_ID`      | Access Key ID (step 3)        | write credential for the bucket                           |
| **Secrets**   | `R2_SECRET_ACCESS_KEY`  | Secret Access Key (step 3)    | write credential for the bucket                           |
| **Variables** | `R2_BUCKET`             | `stella-sign-agent`           | bucket the CI uploads to                                  |
| **Variables** | `R2_PUBLIC_URL`         | `https://agent.stella.org.pe` | URLs inside `latest.json`                                 |
| **Variables** | `AGENT_ALLOWED_ORIGINS` | `https://*.unsch.edu.pe`      | sites allowed to use the agent (built into the installer) |
| **Variables** | `AGENT_TSA_URL`         | (optional) TSA URL            | agent's default timestamp authority                       |

Variables also work if they were stored as secrets (the CI reads both), but as variables they
are visible in the dashboard and the logs; `make github/config` moves them to _Variables_ and
deletes the duplicate secret. **Without `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY` or
`R2_BUCKET` the CI uploads nothing to R2**, and a tag without `AGENT_ALLOWED_ORIGINS` fails.

**7. Test.** Publish a version (below) and check it (next section).

Without the R2 secrets the release is still published on GitHub and the CI warns that nothing
was uploaded to R2. Since the repository is private, the GitHub release files can only be
downloaded by people with access to the repository; R2 is the public download.

### Every version

**Version number.** [SemVer](https://semver.org/): new features → minor (`0.2.0` → `0.3.0`),
fixes only → patch (`0.2.1`). Before a version, pre-releases ([SemVer §9](https://semver.org/#spec-item-9))
can be published for testers, in this order:

```
0.5.0-alpha.1 → 0.5.0-alpha.2 → 0.5.0-beta.1 → 0.5.0-rc.1 → 0.5.0
```

- `alpha`: incomplete, internal testing. `beta`: complete, wider testing. `rc`: release
  candidate, becomes the version unless a bug shows up.
- Only `-alpha.N`, `-beta.N` and `-rc.N` are accepted (the tag's CI fails on anything else).
- A pre-release goes to the **beta channel** only: GitHub release marked _Pre-release_,
  installers in `stella-sign-agent/vX.Y.Z-beta.N/` and `latest-beta.json`. It does not touch
  `latest.json`, `latest/`, the download page or the root scripts, so regular users never get it.
- A stable version updates both channels, so testers move on to it.
- Testers install from the beta channel (the PIN, settings and uninstall are the same):

  ```bash
  curl -fsSL https://agent.stella.org.pe/install.sh | STELLA_CHANNEL=beta sh
  ```

  ```powershell
  $env:STELLA_CHANNEL = 'beta'; irm https://agent.stella.org.pe/install.ps1 | iex
  ```

  While no pre-release has been published, the beta channel installs the stable version.
- On Windows the file version is numbers only (`0.5.0`); the installer name and _Programs and
  Features_ keep `0.5.0-beta.1`.

The installers the CI attaches to each PR (_Actions → run → Artifacts_) are still the quickest
way to try a branch yourself.

**Steps** (repository branch flow, the same one used for 0.1.0 and 0.2.0):

1. Merge the feature PRs into `develop`.
2. Branch `release-X.Y.Z` from `develop`: version in `Cargo.toml` (and `cargo check` to update
   `Cargo.lock`), `docs/openapi.yaml` and a new section in `CHANGELOG.md`. PR to `main` titled
   `release: X.Y.Z`.
3. When the CI is green, merge it, then tag `main`. On a `release-*` PR the CI runs on Linux
   only (about 2 minutes): the code was already checked on the three systems in the PRs to
   `develop`, and macOS runners can wait in the queue for a long time.

   ```bash
   git switch main && git pull
   git tag -a vX.Y.Z -m "stella-sign X.Y.Z" && git push origin vX.Y.Z
   ```

   The tag must match the version in `Cargo.toml`, otherwise the CI fails.
4. Back-merge: PR `chore/back-merge-X.Y.Z` from `main` to `develop`. It does not need to wait
   for the tag's build; its CI also runs on Linux only.

**Pre-release** (no PR to `main`, no back-merge):

1. Branch `release-X.Y.Z-beta.N` from `develop`: version `X.Y.Z-beta.N` in `Cargo.toml`,
   `Cargo.lock`, `docs/openapi.yaml` and a `CHANGELOG.md` section. PR to `develop` titled
   `release: X.Y.Z-beta.N` (Linux-only CI).
2. Merge it and tag `develop`:

   ```bash
   git switch develop && git pull
   git tag -a vX.Y.Z-beta.N -m "stella-sign X.Y.Z-beta.N" && git push origin vX.Y.Z-beta.N
   ```

The final `release-X.Y.Z` then sets the version to `X.Y.Z` as usual.

The tag's CI takes about 15 minutes (the Windows build is the slowest). It:

- builds the three installers;
- creates the GitHub release `vX.Y.Z` with the installers and `SHA256SUMS.txt`;
- uploads to the bucket:

```
index.html, logo.png                                download page (bucket root)
install.sh, install.ps1                             one-line installers (no-cache)
uninstall.sh, uninstall.ps1                         one-line uninstallers (no-cache)
stella-sign-agent/vX.Y.Z/                           installers with the version in the name + SHA256SUMS.txt (immutable cache)
stella-sign-agent/latest/                           installers without the version (no-cache)
stella-sign-agent/latest.json                       version, URL and SHA-256 of each installer (no-cache)
stella-sign-agent/latest-beta.json                  the same for the beta channel: newest version, pre-releases included
```

In the _publish_ job log the line `faltan R2_ACCOUNT_ID, …` shows up as part of the script's
source; it only matters if it appears as a `::warning` annotation on the run.

**Check the release:**

```bash
B=https://agent.stella.org.pe
curl -s -o /dev/null -w '%{http_code}\n' $B/                     # 200: download page
curl -s $B/stella-sign-agent/latest.json | jq .version           # "X.Y.Z"
for f in windows-x64-setup.exe macos-universal.pkg linux-x64.tar.gz; do
  curl -s -o /dev/null -w "%{http_code} $f\n" -r 0-0 $B/stella-sign-agent/latest/stella-sign-agent-$f
done                                                             # 206 for each (first byte)
gh release view vX.Y.Z                                           # 3 installers + SHA256SUMS.txt
```

To verify an installer: `shasum -a 256 <file>` must match its `sha256` in `latest.json`.

### Changing the domain

When there is a university subdomain (for example `agent.unsch.edu.pe`):

1. In the same bucket, _Settings → Custom Domains → Add_ with the new domain (the
   `unsch.edu.pe` zone must be in the same Cloudflare account), and the same `/` →
   `/index.html` rewrite rule in that zone, with the new domain as _Hostname_. Keep
   `agent.stella.org.pe` connected during the transition: both serve the same files, so old
   links keep working.
2. In GitHub, change the `R2_PUBLIC_URL` variable (and `.env.prod`) to the new domain. From the
   next version on, `latest.json` points there.
3. In every system that shows the download link, change the URL passed to
   `StellaSign.installerUrl(...)`.
4. Once no system uses the old domain, disconnect it from the bucket and delete its rewrite
   rule.

The agent installed on the PCs does not depend on that domain (it does not self-update), so
nothing needs reinstalling.

### Building by hand

```bash
AGENT_ALLOWED_ORIGINS='https://*.unsch.edu.pe' make package/macos    # on macOS
AGENT_ALLOWED_ORIGINS='https://*.unsch.edu.pe' make package/linux    # on Linux
AGENT_ALLOWED_ORIGINS='https://*.unsch.edu.pe' make package/windows  # Git Bash + Inno Setup 6
```

The installers end up in `dist/`.

## Troubleshooting

| Symptom                                     | Cause and fix                                                                                                                                                                   |
| ------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| The page says the agent is not installed    | Check `http://127.0.0.1:8790/health`. If it does not answer, start it (log out and in, or reinstall). Chrome and Edge ask for **local network access** the first time: allow it |
| `status()` returns `origin_not_allowed`     | The site is not in `allowed_origins` (outside `*.unsch.edu.pe`, `http://` or with a port): add it to `AGENT_ALLOWED_ORIGINS` (or to that PC's `agent.local.toml`)               |
| The DNIe does not show up on Windows        | The RENIEC DNIe driver or the reader is missing; the certificate must appear in `certmgr.msc → Personal`                                                                        |
| The DNIe does not show up on macOS or Linux | Reader disconnected, on Linux `pcscd` stopped (`systemctl status pcscd`), or a DNIe 3.0 that wants a secure channel (see `certs.notices`): use Windows                         |
| "no se pudo escuchar en 127.0.0.1:8790"     | Another agent is already running (or a program is using that port)                                                                                                              |
| No confirmation dialog on Linux             | Install `zenity` or `kdialog`                                                                                                                                                   |
| `install.sh` / `install.ps1` return 404     | They are uploaded with the next release tag; until then use the download page                                                                                                   |
| `https://agent.stella.org.pe/` returns 404  | The rewrite rule is missing or its _Path_ was left on _Preserve_ (step 4)                                                                                                       |
| The tag's CI did not upload anything to R2  | Missing `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY` or `R2_BUCKET` in GitHub (step 6); upload them and re-run the _publish_ job                                                  |
| The tag's CI fails at "Versión"             | The tag does not match `Cargo.toml`: delete the tag, fix the version on `main` and tag again                                                                                    |
