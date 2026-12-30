# MSAT — macOS Server Administration Tools

MSAT is a graphical application for macOS that manages the Windows Server
components of an Active Directory environment — the same jobs the Windows
RSAT tools do, from a MacBook. It keeps your credentials in memory only:
they are never written to disk, logged, or stored in the macOS Keychain.

The app has **two front ends over one shared backend**. The
primary front end is built on **PySide6 (Qt)** (`src/msat_qt/`) —
it became the primary interface in **v2.0.0**, covering the full
feature set of the original Tkinter front end (`src/msat/`):
same connection bar, same four tabs, same dialogs, same backend
modules — with a more native, more polished macOS look and feel.
The Tk front end remains in the tree and fully functional. Both
front ends read the same `~/.msat/settings.json`, so you can run
either against the same environment. See
[Qt front end](#qt-front-end) below.

> **Built with Muse** — this app was developed with AI assistance (Meta's
> Muse assistant). See [AI disclosure](#ai-disclosure) and
> [AI_DISCLOSURE.md](AI_DISCLOSURE.md).

| Tab | What it manages | How it talks to the server |
| --- | --- | --- |
| AD Users & Computers | Users, computers, groups, OUs | LDAP over LDAPS (636) |
| DHCP | Scopes, leases, reservations, superscopes | PowerShell over WinRM (5985) |
| DNS | Zones and records | PowerShell over WinRM (5985) |
| Directory Info | Forest/domain data, sites & subnets, trusts | LDAP over LDAPS (636) |

Group Policy is **not** included (removed in v1.4) — GPO work is done in
the Group Policy Management Console on a domain controller.

## Features

- **One global connection bar** for the whole app: server, domain,
  username, password (masked), Connect / Disconnect, and a status
  label. AD, DHCP and DNS all run on the same domain controllers, so
  you connect once. Pressing Enter while the password field has
  focus connects, the same as clicking Connect. Connect turns blue
  while a connection is underway; once connected it returns to
  gray and Disconnect is blue instead, so the blue button always
  shows the current state. If the connection fails, both return
  to gray. Disconnect also clears the password field, so the
  password is not left sitting in the UI after you disconnect,
  and cancels any search filter still waiting to run.
- **Credential validation up front.** Connect gates on the LDAP bind
  and a small validation search before anything is marked connected.
  If the username or password is wrong, the app stays disconnected
  and says so plainly — a dialog titled "Invalid credentials"
  ("Invalid credentials — the username or password is incorrect.
  Check your credentials and try again."), and the connection status
  label and status bar both read "Connection failed: invalid
  credentials". Correct the credentials and click Connect again.
  After a wrong password the password text is left in the field
  fully selected, with focus in the field, so the new password can
  be typed straight over it.
- **Role detection.** On connect, the app examines the installed
  roles on the connected server (over WinRM) and enables each tab
  only where its role is present: AD and Directory Info are always
  on (a successful LDAP bind means AD DS is present); DNS is on
  only when the DNS Server role is installed on the connected
  server; DHCP is on when any configured server has the DHCP Server
  role, and the DHCP tab manages the first one found (connected
  server first, then the other configured servers in order). A tab
  whose role is missing is gated — its tools are disabled and a
  note names the server and the missing role; its Refresh button
  stays enabled, so installing the role and clicking Refresh
  enables the tab. If role detection itself fails (WinRM down,
  timeout), the connection is not broken and no tab is disabled —
  the app falls back to all tabs enabled and says so in the status
  bar.
- **AD tree browsing:** the left pane is the OU tree; clicking an OU
  lists its contents on the right. Expanding a node loads its
  children on the first try, at any depth. Double-click an OU in the
  right-hand list to drill into it. The list has a **Locked** column
  that shows "Yes" for a user account that is currently locked out
  (read from AD's `msDS-User-Account-Control-Computed`, the
  DC-computed effective lockout state ADUC reports) and is blank
  otherwise, so locked accounts are
  identifiable at a glance; the Status column also reads
  "Enabled, Locked" / "Disabled, Locked" for those accounts.
- **User and Group Properties:** double-click a user or group (or
  select one and click **Properties**). A General tab edits the common
  fields; for a user it also shows a read-only "Locked out" row
  (Yes/No) for the account's current lockout state, which is never
  written back. An Attribute Editor lists every attribute (binary
  attributes such as `objectGUID` / `objectSid` shown as hex,
  read-only), with a search box that filters by attribute name or
  value. Only changed attributes are written back. Groups also get a
  **Members** tab (Add / Remove, applied immediately); the `member`
  attribute is read-only in the Attribute Editor.
- **AD actions:** New User / Computer / Group, Enable / Disable,
  Unlock, Reset Password, Add to Group, **Move…**, Delete (with
  confirmation). Move relocates a user, computer or group to
  another OU (same name, new parent — no rename, and containers
  themselves cannot be moved); pick the destination OU in the
  picker, which marks the current parent so it cannot be chosen.
  Creating a user is atomic: if setting the password fails (for
  example the password does not meet the complexity policy), the
  half-created account is removed again, so you can fix the
  password and retry instead of hitting "object already exists".
  Right-clicking an object in the AD list shows a context menu
  with the same actions as the toolbar (including Move…), and
  right-clicking a row selects it first; menu items are
  enabled/disabled to match the toolbar buttons.
- **DHCP:** scopes with leases and reservations, superscopes.
  Reservations can be added and edited in place (IP, name,
  description); changing the MAC recreates the reservation
  (remove + re-add) and the dialog says so.
- **DNS:** zones and records. Records can be added (A, CNAME, PTR,
  MX), edited in place (A, AAAA, CNAME, PTR, MX, TXT — data and TTL;
  name and type are the identity and are read-only), and deleted.
  The edit uses `Set-DnsServerResourceRecord` (fetch, clone, modify,
  write back), so it is atomic — a failed edit leaves the original
  record untouched.
- **Directory Info (read-only):** forest/domain naming contexts and
  functional levels, AD sites with their subnets, and trusted domains.
  All naming contexts are shown, not just the first.
- **Search:** the AD, DHCP and DNS tabs each have a Search box above
  their lists, and the Properties Attribute Editor has one too. It
  filters the rows already loaded, as you type (case-insensitive);
  clearing it shows everything again. Each search box has a small
  **×** button beside it that clears the search text and restores
  the full list. The filter waits a short moment after you stop
  typing before rebuilding the list, so typing stays smooth in
  large zones. Adding, editing or removing a DHCP reservation or
  DNS record refreshes that scope or zone even while a search
  filter is active, so the list no longer goes stale after a change.
- **Update check:** shortly after launch the app quietly checks
  GitHub Releases for a newer published version. Help → Check for
  Updates… runs the same check on demand. Nothing happens when you
  are up to date or the check cannot reach GitHub. When a newer
  release exists, a dialog shows the new version against yours and
  the release notes, and offers to download the release zip into
  ~/Downloads — you install it yourself (unzip over the project
  folder, or replace MSAT.app in /Applications). The app never
  replaces itself in place, and your settings
  (`~/.msat/settings.json`) are never touched.
- **Tab load failures are non-modal:** if a tab fails to load while
  connecting, the failure is reported in the status bar instead of a
  dialog, and the other tabs keep working. Retry from the tab's own
  Refresh button.

## Qt front end

The PySide6 port of the interface in `src/msat_qt/`, launched by
`src/qt_main.py`, is the primary front end as of **v2.0.0** (it
was developed on the `qt-poc` branch and merged after seven
rounds of live testing against a production domain). It is a
port, not a rewrite: every backend module in `src/msat/` (LDAP,
WinRM, DHCP, DNS, settings, credentials, updater) is shared with
the Tk app, and the Qt window reproduces the Tk app's behaviour —
connection bar with credential validation and wrong-password
select-all, role detection and tab gating (including the
detection-failure fallback), all twelve AD actions with the same
toolbar, right-click menu and dialogs (New User / Computer /
Group, Reset Password, Add to Group, Move…, Properties with the
Attribute Editor, group Members tab), the DHCP and DNS tabs with
their reservation/record dialogs, Directory Info, the Settings
dialog, the 15-minute idle disconnect, connection-lost clearing,
and Help → Check for Updates….

Additions the Qt front end has over the Tk one:

- **View → Appearance** — System / Light / Dark, remembered
  between launches; light mode carries a small polish stylesheet
  (hairline gridlines, defined field borders).
- **Sortable tables** — the AD, DHCP and DNS tables show in
  first-column A–Z order by default; clicking a column header
  sorts by it, clicking again reverses. Number runs compare
  numerically, so IP addresses sort by octet.
- **Remove Lease** in DHCP (toolbar and right-click menu) —
  backed by a matching `DHCPManager.remove_lease()` addition in
  the shared backend.
- **Directory Info** shows the forest and domain functional
  levels by their Windows names (e.g. "Windows Server 2012 R2
  (6)"), via a shared-backend formatter.
- Launch focus starts in the Username field, the DHCP panes are
  user-resizable, and reservations have a right-click menu.

Differences from the Tk front end are otherwise presentational:

- Buttons take the **native macOS accent** for the current default
  action (Connect while disconnected, Disconnect while connected)
  instead of the Tk `-default` emulation.
- The status bar's important-message highlight is a stylesheet
  background, and search boxes pair the text field with a **Clear**
  button rather than a × glyph.
- Dialogs are native Qt dialogs (same fields, same validation, same
  backend calls).

The Qt front end has its own setup and launcher, separate from the
Tk one, so both can live in the same checkout:

```bash
./setup-qt.sh     # creates .venv from requirements-qt.txt (PySide6)
./run-qt.sh       # starts the Qt front end
```

`requirements-qt.txt` pulls in PySide6 plus the same runtime
dependencies as the Tk app (`ldap3`, `pywinrm`). The Qt UI has its
own test module, `tests/test_qt_ui.py`, which runs headless
(`QT_QPA_PLATFORM=offscreen`) against fake AD/WinRM backends. The
`.app` bundle build (`build_app.sh`) packages this Qt front end;
the bundle's version is read from `APP_VERSION` at build time.

## Requirements

- macOS.
- **Python 3.15 via Homebrew** (`brew install python`).
- **Tkinter** (Tk front end only) — Homebrew Python ships *without*
  Tkinter. Install it before running setup, or `./setup.sh` fails
  with `ModuleNotFoundError: _tkinter`:
  ```bash
  brew install python-tk@3.15
  ```
  The Qt front end does not need Tkinter; it installs PySide6 from
  `requirements-qt.txt` instead.
- Network access from the Mac to the domain controllers:
  - **LDAPS 636** (Active Directory)
  - **WinRM 5985** (DHCP / DNS) — the target server must allow WinRM
    with NTLM authentication.
- An AD account with the rights for the jobs you want to do (Domain
  Admin, or delegated rights for the specific objects).

### Defaults and Settings

The app ships with generic placeholder defaults — it is not tied to
any real environment:

- Domain: **example.local**
- Servers: **dc1, dc2, dc3** (the server dropdown lists them and
  defaults to dc1). There is a single servers list: role detection
  at connection time sorts out what each server does, so there is
  no separate list per role.

All of these are defaults shown in the connection bar — every field
is editable, so you can point the app at your own environment right
away. To save your own defaults, click **Settings…** in the
connection bar: enter your domain, add servers to the list with the
**+** button (type a hostname and click **+**, or press Enter), remove
one by selecting it and clicking **−**, and pick the default server
from the dropdown (its options are exactly the servers in the list).
The default is automatic when you do not pick one: a single server
becomes the default, and with several servers the first entry is the
default. They are stored in `~/.msat/settings.json` — a `.msat` directory in
your home directory, outside the repo and outside the app bundle —
and used as the connection bar's defaults on the next launch. That
location works the same whether the app is run from source or
installed as MSAT.app in `/Applications`, because it is never
stored inside the app bundle. Settings hold **only** the domain and
server list — never credentials. Your username and password are
entered each time you connect and are never written to disk.

## Installation

```bash
git clone https://github.com/michaelhrunyon/msat.git
cd msat
./setup.sh        # creates .venv, installs dependencies, checks Tkinter
./run.sh          # starts the app
```

Or manually:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python src/main.py
```

For the Qt front end (the primary one):

```bash
./setup-qt.sh     # creates .venv, installs requirements-qt.txt
./run-qt.sh       # starts the Qt front end (src/qt_main.py)
```

The virtual environment holds only the runtime dependencies
(`ldap3`, `pywinrm`) — no app code lives in it. Deleting the whole
project folder and re-cloning is safe; `./setup.sh` recreates the
venv.

## Usage

Enter the server, domain, username and password in the connection bar
at the top and click **Connect**. When validation succeeds, the tabs
whose roles were detected load and their toolbars become active
(AD and Directory Info always; DNS/DHCP only where the role is
present — see Role detection above). LDAPS uses port 636;
WinRM uses port 5985.

Click **Disconnect** when you are done — it disconnects everything
and wipes the stored credentials. Closing the app wipes them too.

Double-click to work faster: an OU in the right-hand list drills
into it; a user or group opens Properties; a DHCP reservation opens
Edit Reservation; a DNS record opens Edit Record.

See [docs/USER_GUIDE.md](docs/USER_GUIDE.md) for a walkthrough of
each tab, including role detection, the DHCP server picker, and
troubleshooting.

## Build a double-clickable .app (on the Mac)

```bash
./build_app.sh    # must be run on macOS; produces dist/MSAT.app
```

Drag `dist/MSAT.app` to `/Applications`. The bundle is **unsigned**,
so the first launch needs a right-click → Open (Gatekeeper). The
build script refuses to run on Linux — PyInstaller can only build a
macOS bundle on macOS.

### App icon

The app icon is a custom RSAT-inspired directory-tree design (a
parent user node branching to child users, in RSAT blue, as a macOS
squircle). The `.icns` bundle (`msat.icns`) is built from the
1024×1024 source PNG (`msat-icon.png`). Both are binary assets, so
they ship in the **release zip, not in this repo** — copy them into
the project root before running `./build_app.sh` (`msat.spec`
references `msat.icns`). To change the icon, replace `msat-icon.png`,
rebuild `msat.icns` from it (7 sizes: 16–1024), and re-run
`./build_app.sh`.

## Security model

- **Credentials are collected once, in the connection bar at the top
  of the window** (server, domain, username, password masked). They
  are held in memory only, in a single `CredentialStore` shared by
  all four tabs — the tools all run on the same domain controllers,
  so there is one connection, not one per tab. The store never
  touches the disk: no file I/O, no logging, no macOS Keychain, no
  config file.
- **Disconnect (or closing the app) wipes them.** When the process
  exits the memory is gone.
- **AD traffic is always LDAPS (port 636).** Password changes use the
  `unicodePwd` attribute, which AD only accepts over an encrypted
  connection. Note: the DC's certificate is *not* validated (ldap3's
  default) — this is deliberate for internal AD where DCs use
  self-signed certificates. If your DCs have properly chained
  certificates, validation can be enabled in `ldap_client.py`.
- **WinRM uses HTTP (5985) + NTLM.** pywinrm encrypts the
  WS-Management messages under NTLM, so credentials and PowerShell
  traffic are protected even though the transport is HTTP.
- **ldap3 connections are not thread-safe**, so all LDAP work is
  synchronous on the main UI thread — there is no background-thread
  LDAP anywhere in the app.

## Project layout

```
src/main.py                 Tk entry point (creates the Tk root)
src/qt_main.py              Qt entry point (creates the QApplication)
src/msat/
  constants.py              environment defaults (domain, servers, ports)
  credentials.py            in-memory credential store (no disk I/O, ever)
  settings.py               user-defined defaults (~/.msat/settings.json)
  ldap_client.py            AD over LDAPS (ldap3): browse/search/create/
                            enable/disable/unlock/password reset/groups/
                            sites/subnets/trusts; object attributes
                            (get/modify, incl. binary-as-hex); credential
                            validation (bind + test search)
  winrm_client.py           WinRM + PowerShell (pywinrm), JSON parsing,
                            role detection (DNS/DHCP roles per server)
  dhcp.py                   DHCP cmdlets (scopes/leases/reservations)
  dns.py                    DNS cmdlets (zones/records)
  dialogs.py                Tk modal dialogs (connect, new user/computer/
                            group, reset password, add/edit record,
                            user/group properties, ...)
  app.py                    Tkinter main window (4 tabs + status bar)
src/msat_qt/
  main_window.py            Qt main window (connection bar, 4 tabs,
                            role gating, idle disconnect, updater)
  dialogs.py                Qt dialogs mirroring msat/dialogs.py
tests/                      pytest suite (ldap3 mock + fake WinRM + GUI;
                            test_qt_ui.py covers the Qt front end)
docs/USER_GUIDE.md          full walkthrough of each tab
msat.spec                   PyInstaller spec for the .app bundle
build_app.sh                builds dist/MSAT.app (macOS only)
setup.sh / run.sh           Tk venv setup / launcher
setup-qt.sh / run-qt.sh     Qt venv setup / launcher
requirements-qt.txt         Qt front end dependencies (PySide6, ...)
```

Run the tests with:

```bash
.venv/bin/python -m pytest tests/ -q
# GUI tests need a display; on Linux use:
xvfb-run -a .venv/bin/python -m pytest tests/ -q
# Qt UI tests run headless with the offscreen platform:
QT_QPA_PLATFORM=offscreen .venv/bin/python -m pytest tests/test_qt_ui.py -q
```

## Current status

**v2.0.0** — the Qt front end is the primary interface (see
[Qt front end](#qt-front-end)), merged from the `qt-poc` branch
after seven rounds of live testing against a production Active
Directory environment (3 DCs). Test suite: 259 passing under the
Tk setup (xvfb; the Qt UI test module is excluded there — that
venv has no PySide6), and 217 passing with 104 skipped under the
Qt setup (offscreen; the Tk GUI tests skip there because that
venv has no Tkinter). The previous release, v1.8.16, was the
last Tk-only one.

- **Wrong-password selection, third mechanism:** the idle-callback timing in v1.8.15 still lost the selection on macOS — the field's native control discards any selection made before it becomes first responder, and idle callbacks can still run ahead of that. The selection is now applied from the password field's own FocusIn event (a one-shot hook armed only by a wrong-password failure), which is the moment focus has actually arrived, so nothing resets it afterwards.
- **Wrong-password selection fixed (again) (v1.8.15):** v1.8.14 set the selection inline, in the same moment as the focus request, and on macOS that selection is discarded when the field actually becomes first responder after the modal dialog closes — live testing showed just the cursor at the end of the text. The selection is now applied from an idle callback, once the field holds focus, so it sticks.
- **Wrong password leaves the password selected (v1.8.14):** after an invalid-credentials failure, the password text stays in the field but is fully selected with focus in the field once the dialog is dismissed, so the new password can be typed straight over it instead of clearing the field by hand first.
- **Locked column fixed (v1.8.13):** it never reported a lockout against a real DC. The connection loads the schema, so ldap3 formats `lockoutTime` as a datetime, and the old integer check read that as 0 — every account showed as not locked. Lockout is now read from `msDS-User-Account-Control-Computed` (the DC-computed effective state ADUC reports), which also handles an expired lockout correctly; `lockoutTime` is the fallback and is now parsed in all the forms ldap3 returns it.

## Known limitations

- **Group Policy was removed in v1.4.** GPO work is done in the Group
  Policy Management Console on a domain controller (RDP), not in MSAT.
- **WinRM must be enabled on the target server** with NTLM allowed.
  If the server only allows Kerberos, or WinRM is blocked by the
  firewall, the DHCP / DNS tools cannot reach it.
- The app is **unsigned**; see the Gatekeeper note above.

## AI disclosure

MSAT was built by **vibe coding with Muse** — Meta's AI assistant
(model: Muse Spark 1.3). The AI wrote the code, tests, documentation,
and the app icon, working from the maintainer's direction. The
maintainer (Michael Runyon) defined every feature, reviewed and tested
each release against a live Active Directory environment
(3 domain controllers), and is responsible for the project — including
its bugs. AI output is not a substitute for that review: the code is
covered by a 124-test suite and by live testing, and security-sensitive
parts (credentials, LDAP/WinRM handling) were checked against vendor
documentation before release.

Contributors: if you use AI assistance on a contribution, say so in
your pull request and use the `Assisted-by:` commit trailer (see
[AI_DISCLOSURE.md](AI_DISCLOSURE.md) and
[CONTRIBUTING.md](CONTRIBUTING.md)). The human submitting a change is
responsible for it, AI-assisted or not.
