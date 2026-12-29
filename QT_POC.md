# MSAT — Qt proof of concept

A PySide6 (Qt) front end for MSAT, built to judge whether a full
port is worth doing. It lives on the `qt-poc` branch; the Tk app
on `main` is unchanged and remains the full application.

## What it is

The connection bar and the AD Users & Computers tab only:

- Connect with the same up-front credential validation as the Tk
  app (bind + validation search). A wrong password shows the same
  dialog, and afterwards the password text is left fully selected
  with focus in the field.
- AD tree browsing with lazy-loaded containers; the object list
  shows Name / Type / Description / Status / Locked, fed by the
  existing backend (including the effective lockout state from
  `msDS-User-Account-Control-Computed`).
- Recursive search from the selected container; clicking a result
  navigates to its container with the object selected.
- Unlock for a selected locked user.
- Disconnect (and a dropped connection) clears every shown value,
  exactly like the Tk app; the timeout notice goes in the status
  bar, highlighted.

Everything directory-related runs through the existing `msat`
backend package — no backend code was changed or copied.

## What it is not

DHCP, DNS and Directory Info tabs; user/group properties and all
other dialogs; create/edit/delete actions; role detection; the
settings dialog (the POC reads the same `~/.msat/settings.json`
the Tk app uses); the 15-minute idle disconnect; the in-app
updater; the `.app` bundle build. Those are port work, to be
scoped if the proof of concept is approved.

## Run it

```
./setup-qt.sh   # once: creates .venv, installs PySide6 + ldap3
./run-qt.sh
```
