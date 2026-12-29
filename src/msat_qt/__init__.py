"""MSAT Qt proof of concept.

A PySide6 front end over the existing, unchanged ``msat`` backend
(ldap_client, credentials, settings). Scope is deliberately small:
the connection bar and the AD Users & Computers tab (browse,
recursive search, Locked column, Unlock). DHCP, DNS, Directory
Info, properties dialogs, the updater and the settings dialog are
NOT part of the proof of concept — the Tk app remains the full
application. See QT_POC.md.
"""
