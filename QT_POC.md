# Qt front end — branch note (qt-poc)

This branch started as a proof of concept for a PySide6 (Qt) front
end and has since grown into a **full port** of the Tk app's
feature set. The POC proved itself on the first try where the Tk
app needed three attempts (wrong-password select-all just works in
Qt), and the expansion kept the same shape: one shared backend,
two front ends.

- Front end code: `src/msat_qt/` (`main_window.py`, `dialogs.py`),
  launched by `src/qt_main.py` via `./run-qt.sh` after
  `./setup-qt.sh`.
- Backend: `src/msat/` is **unchanged** on this branch — the Qt
  front end uses the same LDAP/WinRM/DHCP/DNS/settings/updater
  modules as the Tk app, and both front ends read the same
  `~/.msat/settings.json`.
- Coverage: connection bar + credential validation, role detection
  and tab gating, all four tabs with their full toolbars, dialogs
  and context menus, Settings, idle disconnect, connection-lost
  clearing, and the update check — see the "Qt front end" section
  of [README.md](README.md) and the head of
  [docs/USER_GUIDE.md](docs/USER_GUIDE.md) for details and the few
  presentational differences.
- Tests: `tests/test_qt_ui.py` (headless, offscreen platform,
  fake backends).
- Not done here: the `.app` bundle build still packages the Tk
  front end, and the port is unreleased — `APP_VERSION` is
  unchanged.
