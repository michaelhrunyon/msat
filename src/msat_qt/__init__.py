"""MSAT Qt front end.

A PySide6 front end over the existing, unchanged ``msat`` backend
(ldap_client, dhcp, dns, winrm_client, credentials, settings,
updater). It ports the full feature set of the Tk app
(``msat.app`` / ``msat.dialogs``): the connection bar with role
detection and tab gating, AD Users & Computers, DHCP, DNS,
Directory Info, the settings dialog, the idle disconnect and the
in-app update check. It lives on the `qt-poc` branch; the Tk app
on `main` is unchanged. See QT_POC.md and the README.
"""
