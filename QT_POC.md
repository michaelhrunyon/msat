# Qt front end

The PySide6 (Qt) front end in `src/msat_qt/` (launched by
`src/qt_main.py` via `./run-qt.sh` after `./setup-qt.sh`) is the
primary MSAT interface as of **v2.0.0**. It began as a proof of
concept on the `qt-poc` branch in December 2026, grew into a full
port of the Tk app's feature set, went through seven rounds of
live testing against a production domain, and merged into
`main`.

- One shared backend: `src/msat/` serves both front ends (LDAP,
  WinRM, DHCP, DNS, settings, credentials, updater), and both
  read the same `~/.msat/settings.json`. The port added two
  backend capabilities that arrived with it:
  `DHCPManager.remove_lease()` and `format_functional_level()`
  in `ldap_client.py`.
- The Tk front end remains in the tree, unchanged and fully
  functional (`./setup.sh`, `./run.sh`).
- Qt-only additions over the Tk app: View → Appearance
  (System / Light / Dark), sortable tables on the AD, DHCP and
  DNS tabs, Remove Lease, functional levels shown by their
  Windows names in Directory Info, a reservations right-click
  menu, and user-resizable DHCP panes.
- Tests: `tests/test_qt_ui.py` (headless, offscreen platform,
  fake backends).
- The `.app` bundle build (`build_app.sh` + `msat.spec`)
  packages this Qt front end; the bundle version is read from
  `APP_VERSION` at build time, and UPX is off (it corrupts Qt
  plugin dylibs on macOS).

See the "Qt front end" section of [README.md](README.md) and the
head of [docs/USER_GUIDE.md](docs/USER_GUIDE.md) for the details.
