"""Headless tests for the MSAT Qt front end (``msat_qt``).

Run with:  QT_QPA_PLATFORM=offscreen .venv/bin/python -m pytest tests/test_qt_ui.py

The backend is replaced with fakes: FakeADClient stands in for
ADClient, FakeDHCPManager / FakeDNSManager for the WinRM managers,
and role detection is monkeypatched per scenario. Modal message
boxes are recorded instead of shown.
"""

import os
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402

from PySide6.QtCore import Qt  # noqa: E402
from PySide6.QtTest import QTest  # noqa: E402
from PySide6.QtWidgets import QApplication, QMessageBox  # noqa: E402

import msat.updater as updater_module  # noqa: E402
from msat.ldap_client import (  # noqa: E402
    ADConnectionLostError, ADInvalidCredentialsError)
from msat.winrm_client import WinRMError  # noqa: E402

from msat_qt import dialogs as dlg_mod  # noqa: E402
from msat_qt import main_window as mw  # noqa: E402

ROOT = "DC=example,DC=local"
OU_IT = "OU=IT," + ROOT
OU_USERS = "OU=Users," + ROOT
USER1 = "CN=Alice," + OU_USERS
USER2 = "CN=Bob," + OU_USERS
GROUP1 = "CN=Admins," + OU_IT
PC1 = "CN=WS01," + OU_IT


def _row(dn, type_, name, sam="", description="", status="",
         locked=False, display_name=""):
    return {"dn": dn, "type": type_, "name": name, "sam": sam,
            "description": description, "status": status,
            "locked": locked, "display_name": display_name,
            "uac": 512, "group_type": 0, "attributes": {}}


CHILDREN = {
    ROOT: [
        _row(OU_IT, "ou", "IT"),
        _row(OU_USERS, "ou", "Users"),
    ],
    OU_IT: [
        _row(GROUP1, "group", "Admins", sam="admins"),
        _row(PC1, "computer", "WS01", status="Enabled"),
    ],
    OU_USERS: [
        _row(USER1, "user", "Alice", sam="alice", status="Enabled, Locked",
             locked=True, display_name="Alice A"),
        _row(USER2, "user", "Bob", sam="bob", status="Disabled"),
    ],
}

USER_ATTRS = {
    "displayName": {"values": ["Alice A"], "binary": False},
    "givenName": {"values": ["Alice"], "binary": False},
    "sn": {"values": ["A"], "binary": False},
    "sAMAccountName": {"values": ["alice"], "binary": False},
    "mail": {"values": ["alice@example.local"], "binary": False},
    "objectGUID": {"values": ["ab12cd"], "binary": True},
    "msDS-User-Account-Control-Computed": {"values": ["16"],
                                           "binary": False},
}

GROUP_ATTRS = {
    "displayName": {"values": ["Admins"], "binary": False},
    "description": {"values": ["IT admins"], "binary": False},
    "mail": {"values": ["admins@example.local"], "binary": False},
    "sAMAccountName": {"values": ["admins"], "binary": False},
    "groupType": {"values": ["-2147483646"], "binary": False},
    "distinguishedName": {"values": [GROUP1], "binary": False},
    "member": {"values": [USER1], "binary": False},
}

ROOT_DSE = {
    "defaultNamingContext": ROOT,
    "rootDomainNamingContext": ROOT,
    "configurationNamingContext": "CN=Configuration," + ROOT,
    "forestFunctionality": "7",
    "domainFunctionality": "7",
    "dnsHostName": "dc1.example.local",
    "namingContexts": [ROOT, "CN=Configuration," + ROOT],
}

SITES = [{"dn": "CN=Default-First-Site-Name,CN=Sites,CN=Configuration,"
          + ROOT, "name": "Default-First-Site-Name", "description": ""}]
SUBNETS = [{"dn": "CN=10.0.0.0/24,CN=Subnets,CN=Sites,CN=Configuration,"
            + ROOT, "name": "10.0.0.0/24", "site": SITES[0]["dn"],
            "description": "LAN", "location": ""}]
TRUSTS = [{"dn": "CN=other.local,CN=System," + ROOT, "name": "other.local",
           "flat_name": "OTHER", "direction": "Bidirectional",
           "trust_type": 2, "trust_attributes": 0}]

SCOPES = [{"ScopeId": "10.0.0.0", "Name": "Main",
           "SubnetMask": "255.255.255.0", "State": "Active",
           "StartRange": "10.0.0.10", "EndRange": "10.0.0.200",
           "LeaseDuration": "8.00:00:00"}]
LEASES = [{"IPAddress": "10.0.0.50", "HostName": "ws01",
           "ClientId": "00-11-22-33-44-55", "AddressState": "Active",
           "LeaseExpiryTime": "2026-01-01T00:00:00+00:00",
           "ClientType": "Dhcp"}]
RESERVATIONS = [{"IPAddress": "10.0.0.60", "Name": "printer",
                 "ClientId": "AA-BB-CC-DD-EE-FF",
                 "Description": "Office printer", "Type": "Dhcp"}]

ZONES = [{"ZoneName": "example.local", "ZoneType": "Primary",
          "IsDsIntegrated": True, "IsReverseLookupZone": False,
          "DynamicUpdate": "Secure"}]
RECORDS = [
    {"HostName": "www", "RecordType": "A", "Data": "10.0.0.5",
     "RemoveData": "10.0.0.5", "TTL": 3600.0, "TimeStamp": ""},
    {"HostName": "mail", "RecordType": "MX",
     "Data": "10 mail.example.local", "RemoveData": "mail.example.local",
     "TTL": 3600.0, "TimeStamp": ""},
]


class FakeADClient:
    """Stand-in for ADClient with canned data and call recording."""

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.calls = []
        self.bad_credentials = False
        self.fail_sites = None        # exception instance to raise
        self.fail_root_dse = None
        self.attrs = {USER1: USER_ATTRS, GROUP1: GROUP_ATTRS}

    def connect(self):
        pass

    def validate_connection(self):
        if self.bad_credentials:
            raise ADInvalidCredentialsError("bad credentials")

    def disconnect(self):
        self.calls.append(("disconnect",))

    def get_default_naming_context(self):
        return ROOT

    def get_configuration_naming_context(self):
        return "CN=Configuration," + ROOT

    def list_children(self, dn):
        return [dict(r) for r in CHILDREN.get(dn, [])]

    def _search(self, pool, query):
        q = query.lower()
        return [dict(r) for r in pool
                if q in r["name"].lower() or q in r["sam"].lower()]

    def search_objects(self, base_dn, query):
        pool = [r for rows in CHILDREN.values() for r in rows]
        return self._search(pool, query)

    def search_users(self, base_dn, query):
        pool = [r for rows in CHILDREN.values() for r in rows
                if r["type"] == "user"]
        return self._search(pool, query)

    def search_groups(self, base_dn, query):
        pool = [r for rows in CHILDREN.values() for r in rows
                if r["type"] == "group"]
        return self._search(pool, query)

    def get_object_attributes(self, dn):
        return self.attrs[dn]

    def resolve_members(self, member_dns):
        pool = {r["dn"]: r for rows in CHILDREN.values() for r in rows}
        return [dict(pool[dn]) for dn in member_dns if dn in pool]

    def get_root_dse(self):
        if self.fail_root_dse is not None:
            raise self.fail_root_dse
        return dict(ROOT_DSE)

    def list_sites(self):
        if self.fail_sites is not None:
            raise self.fail_sites
        return [dict(s) for s in SITES]

    def list_subnets(self):
        return [dict(s) for s in SUBNETS]

    def list_trusted_domains(self):
        return [dict(t) for t in TRUSTS]

    # -- writes: record and succeed -------------------------------------

    def create_user(self, ou, sam, given="", sn="", display="",
                    password=None, **kw):
        self.calls.append(("create_user", ou, sam, given, sn, display,
                           password, kw.get("must_change")))
        return "CN={},{}".format(sam, ou)

    def create_computer(self, ou, name, description=""):
        self.calls.append(("create_computer", ou, name, description))
        return "CN={},{}".format(name, ou)

    def create_group(self, ou, name, sam, group_type, description=""):
        self.calls.append(("create_group", ou, name, sam, group_type,
                           description))
        return "CN={},{}".format(name, ou)

    def enable_object(self, dn):
        self.calls.append(("enable_object", dn))

    def disable_object(self, dn):
        self.calls.append(("disable_object", dn))

    def unlock_user(self, dn):
        self.calls.append(("unlock_user", dn))

    def reset_password(self, dn, password, must_change=False):
        self.calls.append(("reset_password", dn, password, must_change))

    def add_group_member(self, group_dn, member_dn):
        self.calls.append(("add_group_member", group_dn, member_dn))

    def remove_group_member(self, group_dn, member_dn):
        self.calls.append(("remove_group_member", group_dn, member_dn))

    def delete_object(self, dn):
        self.calls.append(("delete_object", dn))

    def move_object(self, dn, new_parent):
        self.calls.append(("move_object", dn, new_parent))
        return dn

    def modify_object(self, dn, changes):
        self.calls.append(("modify_object", dn, changes))


class FakeWinRMClient:
    def __init__(self, host=None, username=None, password=None, port=None):
        self.host = host
        self.username = username
        self.password = password
        self.port = port


class FakeDHCPManager:
    instances = []

    def __init__(self, client):
        self.client = client
        self.calls = []
        FakeDHCPManager.instances.append(self)

    def list_scopes(self):
        return [dict(s) for s in SCOPES]

    def list_leases(self, scope_id):
        return [dict(x) for x in LEASES]

    def list_reservations(self, scope_id):
        return [dict(x) for x in RESERVATIONS]

    def list_superscopes(self):
        return []

    def add_reservation(self, *args):
        self.calls.append(("add_reservation",) + args)
        return True

    def update_reservation(self, *args, **kwargs):
        self.calls.append(("update_reservation", args, kwargs))
        return "updated"

    def remove_reservation(self, *args):
        self.calls.append(("remove_reservation",) + args)
        return True

    def remove_lease(self, *args):
        self.calls.append(("remove_lease",) + args)
        return True


class FakeDNSManager:
    instances = []

    def __init__(self, client):
        self.client = client
        self.calls = []
        FakeDNSManager.instances.append(self)

    def list_zones(self):
        return [dict(z) for z in ZONES]

    def list_records(self, zone):
        return [dict(r) for r in RECORDS]

    def add_a_record(self, *args):
        self.calls.append(("add_a_record",) + args)
        return True

    def add_cname_record(self, *args):
        self.calls.append(("add_cname_record",) + args)
        return True

    def add_ptr_record(self, *args):
        self.calls.append(("add_ptr_record",) + args)
        return True

    def add_mx_record(self, *args):
        self.calls.append(("add_mx_record",) + args)
        return True

    def update_record(self, *args):
        self.calls.append(("update_record",) + args)
        return True

    def remove_record(self, *args):
        self.calls.append(("remove_record",) + args)
        return True


class FakeDialog:
    """Stand-in for a modal dialog class: exec() is a no-op and the
    class-level ``result`` is what the handler reads afterwards."""

    result = None
    membership_changes = []
    last_instance = None

    def __init__(self, *args, **kwargs):
        self.args = args
        FakeDialog.last_instance = self

    def exec(self):
        return 0


@pytest.fixture(scope="session")
def qapp():
    app = QApplication.instance() or QApplication([])
    yield app


@pytest.fixture
def messages(monkeypatch):
    """Record QMessageBox calls; question() answers ``answer``."""
    box = {"calls": [], "answer": QMessageBox.StandardButton.Yes}

    def make(kind):
        def _fn(parent, title, text, *args, **kwargs):
            box["calls"].append((kind, title, text))
            if kind == "question":
                return box["answer"]
            return None
        return _fn

    for kind in ("information", "warning", "critical", "question"):
        monkeypatch.setattr(QMessageBox, kind, staticmethod(make(kind)))
    return box


SETTINGS = {"domain": "example.local", "servers": ["dc1", "dc2"],
            "default_server": "dc1"}


@pytest.fixture
def env(monkeypatch, qapp, messages):
    """A window wired to fakes. ``env.roles`` maps host -> roles dict
    (or an exception to raise from detection)."""
    state = {"roles": {"dc1": {"DNS": True, "DHCP": True},
                       "dc2": {"DNS": True, "DHCP": True}},
             "ad": FakeADClient(),
             "saved_settings": []}
    FakeDHCPManager.instances = []
    FakeDNSManager.instances = []

    monkeypatch.setattr(mw, "load_settings", lambda: dict(SETTINGS))

    def fake_save(settings, path=None):
        state["saved_settings"].append(settings)
        return settings
    monkeypatch.setattr(mw, "save_settings", fake_save)
    monkeypatch.setattr(mw, "ADClient", lambda **kw: state["ad"])
    monkeypatch.setattr(mw, "WinRMClient", FakeWinRMClient)
    monkeypatch.setattr(mw, "DHCPManager", FakeDHCPManager)
    monkeypatch.setattr(mw, "DNSManager", FakeDNSManager)

    def fake_detect(client):
        outcome = state["roles"].get(client.host)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome
    monkeypatch.setattr(mw, "detect_server_roles", fake_detect)
    # No network during tests, and no startup-check dialogs.
    monkeypatch.setattr(updater_module, "get_latest_release",
                        lambda: None)

    win = mw.QtMainWindow()
    win.show()
    qapp.processEvents()
    state["win"] = win
    yield state
    win.close()
    win.deleteLater()
    qapp.processEvents()


def connect(env, server="dc1"):
    win = env["win"]
    win.server_combo.setCurrentText(server)
    win.domain_edit.setText("example.local")
    win.username_edit.setText("admin")
    win.password_edit.setText("secret")
    win._connect()
    return win


def select_ad_row(win, dn):
    for r, row in enumerate(win._ad_display):
        if row["dn"] == dn:
            win.ad_table.selectRow(r)
            return r
    raise AssertionError("row not displayed: " + dn)


# ======================================================================
# Connect + role gating
# ======================================================================

def test_connect_all_roles(env):
    win = connect(env)
    assert win.ad_client is env["ad"]
    assert win.conn_status.text() == "Connected to dc1"
    # AD tree root + root list loaded.
    assert win.ad_tree.topLevelItemCount() == 1
    assert win.ad_table.rowCount() == 2
    # DNS enabled: all buttons on, no note.
    assert all(b.isEnabled() for b in win.dns_toolbar_buttons)
    assert win.dns_note.text() == ""
    # DHCP enabled on the connected server: picker hidden, note set.
    assert all(b.isEnabled() for b in win.dhcp_toolbar_buttons)
    assert win.dhcp_note.text() == "Managing DHCP on dc1."
    assert win.dhcp_server_frame.isHidden()
    # DHCP scopes were loaded during connect.
    assert win.dhcp_scopes.rowCount() == 1
    assert win.dns_zones.rowCount() == 1
    status = win.statusBar().currentMessage()
    assert status.startswith("Connected to dc1 (AD, Directory Info, "
                             "DNS, DHCP).")


def test_connect_dns_role_missing(env):
    env["roles"]["dc1"] = {"DNS": False, "DHCP": True}
    win = connect(env)
    assert win.ad_client is not None
    by_text = {b.text(): b for b in win.dns_toolbar_buttons}
    assert by_text["Refresh"].isEnabled()
    assert not by_text["Add Record"].isEnabled()
    assert not by_text["Edit Record"].isEnabled()
    assert not by_text["Remove Record"].isEnabled()
    assert "DNS Server role is not installed on dc1" in win.dns_note.text()
    assert not win._dns_search.entry.isEnabled()
    # DHCP unaffected; zones never loaded.
    assert win.dhcp_scopes.rowCount() == 1
    assert win.dns_zones.rowCount() == 0


def test_connect_dhcp_role_missing_everywhere(env):
    env["roles"]["dc1"] = {"DNS": True, "DHCP": False}
    env["roles"]["dc2"] = {"DNS": True, "DHCP": False}
    win = connect(env)
    by_text = {b.text(): b for b in win.dhcp_toolbar_buttons}
    assert by_text["Refresh"].isEnabled()
    assert not by_text["Add Reservation"].isEnabled()
    assert not by_text["Superscopes"].isEnabled()
    assert win.dhcp_note.text() == (
        "DHCP Server role is not installed on any configured "
        "server — DHCP tab disabled.")
    assert not win._dhcp_enabled


def test_connect_detection_failure_fallback(env):
    env["roles"]["dc1"] = WinRMError("unreachable")
    win = connect(env)
    # The connection still succeeds and every tab stays enabled.
    assert win.ad_client is not None
    assert all(b.isEnabled() for b in win.dns_toolbar_buttons)
    assert all(b.isEnabled() for b in win.dhcp_toolbar_buttons)
    assert "Role detection unavailable — tabs enabled." in \
        win.statusBar().currentMessage()
    # DHCP targets the connected server.
    assert win._dhcp_candidates == ["dc1"]
    assert win._ensure_dhcp() is not None
    assert FakeDHCPManager.instances[-1].client.host == "dc1"


def test_connect_dhcp_on_other_server(env):
    env["roles"]["dc1"] = {"DNS": True, "DHCP": False}
    env["roles"]["dc2"] = {"DNS": False, "DHCP": True}
    win = connect(env)
    assert win._dhcp_enabled
    assert win._dhcp_candidates == ["dc2"]
    # The picker is shown because the connected server has no DHCP
    # (isHidden, not isVisible: the DHCP tab page itself is not the
    # active tab, so nothing in it is "visible" on screen).
    assert not win.dhcp_server_frame.isHidden()
    assert win._ensure_dhcp() is not None
    assert FakeDHCPManager.instances[-1].client.host == "dc2"


def test_connect_wrong_password_selects_text(env, messages):
    env["ad"].bad_credentials = True
    win = env["win"]
    win.server_combo.setCurrentText("dc1")
    win.domain_edit.setText("example.local")
    win.username_edit.setText("admin")
    win.password_edit.setText("wrongpw")
    win._connect()
    assert win.ad_client is None
    assert ("critical", "Invalid credentials") in [
        (k, t) for k, t, _ in messages["calls"]]
    # The text stays, fully selected, with focus in the field.
    assert win.password_edit.text() == "wrongpw"
    assert win.password_edit.selectedText() == "wrongpw"
    assert win.password_edit.hasFocus()


def test_connect_missing_values(env, messages):
    win = env["win"]
    win._connect()
    assert win.ad_client is None
    assert any(k == "warning" for k, _t, _x in messages["calls"])


# ======================================================================
# AD tab: toolbar, actions, dialogs
# ======================================================================

def test_ad_toolbar_enablement(env):
    win = env["win"]
    # Disconnected: everything off.
    assert not any(b.isEnabled() for b in win.ad_toolbar_buttons)
    connect(env)
    plain = [b for b, (_t, _c, needs) in zip(
        win.ad_toolbar_buttons, win._ad_actions) if not needs]
    selection = win._ad_selection_buttons
    assert all(b.isEnabled() for b in plain)
    assert not any(b.isEnabled() for b in selection)
    # Browse into Users and select a row.
    win.ad_table.clearSelection()
    select_ad_row(win, OU_USERS)
    win._ad_on_table_double_clicked(
        win.ad_table.currentRow(), 0)  # drill into the OU
    assert win._ad_current_dn == OU_USERS
    select_ad_row(win, USER1)
    assert all(b.isEnabled() for b in selection)
    win.ad_table.clearSelection()
    win._ad_update_action_buttons()
    assert not any(b.isEnabled() for b in selection)


def _with_fake_dialog(monkeypatch, name, result):
    FakeDialog.result = result
    FakeDialog.membership_changes = []
    monkeypatch.setattr(mw, name, FakeDialog)


def test_ad_new_user(env, monkeypatch):
    win = connect(env)
    _with_fake_dialog(monkeypatch, "NewUserDialog", {
        "sam": "carol", "given": "Carol", "sn": "C",
        "display": "Carol C", "password": "Pw#12345",
        "ou": OU_USERS, "must_change": True})
    win._ad_new_user()
    assert ("create_user", OU_USERS, "carol", "Carol", "C", "Carol C",
            "Pw#12345", True) in env["ad"].calls


def test_ad_new_computer_and_group(env, monkeypatch):
    win = connect(env)
    _with_fake_dialog(monkeypatch, "NewComputerDialog", {
        "name": "WS02", "description": "desk", "ou": OU_IT})
    win._ad_new_computer()
    assert ("create_computer", OU_IT, "WS02", "desk") in env["ad"].calls
    _with_fake_dialog(monkeypatch, "NewGroupDialog", {
        "name": "Helpdesk", "sam": "helpdesk",
        "group_type": "Global security", "description": "", "ou": OU_IT})
    win._ad_new_group()
    assert ("create_group", OU_IT, "Helpdesk", "helpdesk",
            "Global security", "") in env["ad"].calls


def test_ad_enable_disable_unlock(env, messages):
    win = connect(env)
    select_ad_row(win, OU_USERS)
    win._ad_on_table_double_clicked(win.ad_table.currentRow(), 0)
    select_ad_row(win, USER2)
    win._ad_enable()
    assert ("enable_object", USER2) in env["ad"].calls
    # The post-action refresh clears the list selection (as in the
    # Tk app), so re-select before the next action.
    select_ad_row(win, USER2)
    win._ad_disable()  # question defaults to Yes
    assert ("disable_object", USER2) in env["ad"].calls
    select_ad_row(win, USER1)
    win._ad_unlock()
    assert ("unlock_user", USER1) in env["ad"].calls
    # Unlock on a group is refused with an info box, no backend call.
    win._ad_current_dn = OU_IT
    win._ad_refresh_list(OU_IT)
    select_ad_row(win, GROUP1)
    calls_before = list(env["ad"].calls)
    win._ad_unlock()
    assert env["ad"].calls == calls_before
    assert any(t == "Not applicable" for _k, t, _x in messages["calls"])


def test_ad_reset_password(env, monkeypatch):
    win = connect(env)
    select_ad_row(win, OU_USERS)
    win._ad_on_table_double_clicked(win.ad_table.currentRow(), 0)
    select_ad_row(win, USER1)
    _with_fake_dialog(monkeypatch, "ResetPasswordDialog",
                      {"password": "New#123", "must_change": True})
    win._ad_reset_password()
    assert ("reset_password", USER1, "New#123", True) in env["ad"].calls


def test_ad_add_to_group(env, monkeypatch):
    win = connect(env)
    select_ad_row(win, OU_USERS)
    win._ad_on_table_double_clicked(win.ad_table.currentRow(), 0)
    select_ad_row(win, USER1)
    _with_fake_dialog(monkeypatch, "AddToGroupDialog",
                      {"dn": GROUP1, "name": "Admins", "sam": "admins"})
    # The main window refers to the class through the dialogs module.
    monkeypatch.setattr(dlg_mod, "AddToGroupDialog", FakeDialog)
    win._ad_add_to_group()
    assert ("add_group_member", GROUP1, USER1) in env["ad"].calls


def test_ad_move(env, monkeypatch):
    win = connect(env)
    select_ad_row(win, OU_USERS)
    win._ad_on_table_double_clicked(win.ad_table.currentRow(), 0)
    select_ad_row(win, USER1)
    _with_fake_dialog(monkeypatch, "MoveObjectDialog",
                      {"destination_dn": OU_IT})
    win._ad_move()
    assert ("move_object", USER1, OU_IT) in env["ad"].calls


def test_ad_delete(env, messages):
    win = connect(env)
    select_ad_row(win, OU_USERS)
    win._ad_on_table_double_clicked(win.ad_table.currentRow(), 0)
    select_ad_row(win, USER2)
    messages["answer"] = QMessageBox.StandardButton.No
    win._ad_delete()
    assert not any(c[0] == "delete_object" for c in env["ad"].calls)
    messages["answer"] = QMessageBox.StandardButton.Yes
    select_ad_row(win, USER2)
    win._ad_delete()
    assert ("delete_object", USER2) in env["ad"].calls


def test_ad_user_properties(env, monkeypatch):
    win = connect(env)
    select_ad_row(win, OU_USERS)
    win._ad_on_table_double_clicked(win.ad_table.currentRow(), 0)
    select_ad_row(win, USER1)
    _with_fake_dialog(monkeypatch, "UserPropertiesDialog",
                      {"mail": ["alice@new.example.local"]})
    win._ad_properties()
    assert ("modify_object", USER1,
            {"mail": ["alice@new.example.local"]}) in env["ad"].calls
    # Cancelled (result None): no write-back.
    env["ad"].calls.clear()
    _with_fake_dialog(monkeypatch, "UserPropertiesDialog", None)
    win._ad_properties()
    assert not any(c[0] == "modify_object" for c in env["ad"].calls)


def test_ad_group_properties(env, monkeypatch):
    win = connect(env)
    win._ad_current_dn = OU_IT
    win._ad_refresh_list(OU_IT)
    select_ad_row(win, GROUP1)
    _with_fake_dialog(monkeypatch, "GroupPropertiesDialog", None)
    FakeDialog.membership_changes = [("added", "Alice")]
    win._ad_properties()
    assert not any(c[0] == "modify_object" for c in env["ad"].calls)
    assert "Added 'Alice' to the group." in \
        win.statusBar().currentMessage()


def test_ad_search_and_navigate(env):
    win = connect(env)
    win.ad_search.entry.setText("alice")
    win._ad_apply_filter()
    assert win._ad_search_results is not None
    assert [r["dn"] for r in win._ad_display] == [USER1]
    win._ad_on_table_clicked(0, 0)
    # Navigated to the containing OU with the object selected.
    assert win._ad_search_results is None
    assert win._ad_current_dn == OU_USERS
    assert win._row_at(win.ad_table.currentRow())["dn"] == USER1


def test_ad_connection_lost_clears(env):
    win = connect(env)
    env["ad"].list_children = lambda dn: (_ for _ in ()).throw(
        ADConnectionLostError("dropped"))
    win._ad_refresh_list(OU_USERS)
    assert win.ad_client is None
    assert win.ad_table.rowCount() == 0
    assert "Connection to the domain controller was closed" in \
        win.statusBar().currentMessage()
    assert win.statusBar().styleSheet() != ""


# ======================================================================
# Real dialog behaviour (no exec — fields are set, _on_ok is called)
# ======================================================================

@pytest.fixture
def dialog_parent(qapp):
    from PySide6.QtWidgets import QWidget
    parent = QWidget()
    yield parent
    parent.close()
    parent.deleteLater()


def test_new_user_dialog_collect(dialog_parent, messages):
    dlg = dlg_mod.NewUserDialog(dialog_parent, OU_USERS)
    dlg.sam.setText("dave")
    dlg.given.setText("Dave")
    dlg.sn.setText("D")
    dlg.display.setText("Dave D")
    dlg.password.setText("Pw#12345")
    dlg.confirm.setText("Pw#12345")
    dlg._on_ok()
    assert dlg.result["sam"] == "dave"
    assert dlg.result["ou"] == OU_USERS
    assert dlg.result["must_change"] is True
    # Password mismatch is refused.
    dlg2 = dlg_mod.NewUserDialog(dialog_parent, OU_USERS)
    dlg2.sam.setText("erin")
    dlg2.password.setText("a")
    dlg2.confirm.setText("b")
    dlg2._on_ok()
    assert dlg2.result is None
    # Illegal sAMAccountName characters are refused.
    dlg3 = dlg_mod.NewUserDialog(dialog_parent, OU_USERS)
    dlg3.sam.setText("bad name")
    dlg3.password.setText("x")
    dlg3.confirm.setText("x")
    dlg3._on_ok()
    assert dlg3.result is None


def test_reset_password_dialog(dialog_parent, messages):
    dlg = dlg_mod.ResetPasswordDialog(dialog_parent, "Alice")
    dlg.password.setText("New#123")
    dlg.confirm.setText("New#123")
    dlg._on_ok()
    assert dlg.result == {"password": "New#123", "must_change": False}


def test_add_to_group_dialog(dialog_parent, messages):
    groups = [{"dn": GROUP1, "name": "Admins", "sam": "admins"}]
    dlg = dlg_mod.AddToGroupDialog(dialog_parent, lambda q: groups)
    dlg.query.setText("adm")
    dlg._do_search()
    assert dlg.listbox.count() == 1
    dlg.listbox.setCurrentRow(0)
    dlg._on_ok()
    assert dlg.result == groups[0]


def test_member_picker_dialog(dialog_parent, messages):
    results = [{"dn": USER1, "name": "Alice", "sam": "alice",
                "type": "user"}]
    dlg = dlg_mod.MemberPickerDialog(dialog_parent, lambda q: results)
    dlg.query.setText("ali")
    dlg._do_search()
    dlg.listbox.setCurrentRow(0)
    dlg._on_ok()
    assert dlg.result == results[0]


def test_move_object_dialog(dialog_parent, messages):
    client = FakeADClient()
    dlg = dlg_mod.MoveObjectDialog(dialog_parent, client, ROOT, USER1,
                                   "Alice", "user", OU_USERS)
    # The root's containers are listed; nothing selected yet.
    assert not dlg._ok_button.isEnabled()
    root_item = dlg.tree.topLevelItem(0)
    assert root_item.childCount() == 2
    users_item = root_item.child(1)
    assert users_item.data(0, Qt.ItemDataRole.UserRole) == OU_USERS
    # Picking the current parent keeps Move disabled.
    dlg.tree.setCurrentItem(users_item)
    assert not dlg._ok_button.isEnabled()
    assert "current location" in dlg.dest_label.text()
    # Picking another OU enables it and collects the destination.
    it_item = root_item.child(0)
    dlg.tree.setCurrentItem(it_item)
    assert dlg._ok_button.isEnabled()
    dlg._on_ok()
    assert dlg.result == {"destination_dn": OU_IT}


def test_user_properties_dialog(dialog_parent, messages, monkeypatch):
    dlg = dlg_mod.UserPropertiesDialog(dialog_parent, "Alice",
                                       USER_ATTRS)
    # The lockout row reflects the computed attribute (16 = UF_LOCKOUT).
    assert dlg._lockout_entry.text() == "Yes"
    # sAMAccountName is read-only.
    assert not dlg._general_entries["sAMAccountName"].isEnabled()
    # Editing a General field produces exactly that change.
    dlg._general_entries["mail"].setText("alice@new.example.local")
    dlg._on_save()
    assert dlg.result == {"mail": ["alice@new.example.local"]}

    # Attribute Editor: a binary attribute is refused...
    dlg2 = dlg_mod.UserPropertiesDialog(dialog_parent, "Alice",
                                        USER_ATTRS)
    dlg2._edit_attribute("objectGUID")
    assert dlg2._values["objectGUID"] == ["ab12cd"]
    # ...and a normal edit updates the value and the General entry.
    class FakeEdit:
        outcome = "ok"
        values = ["alice@attr.example.local"]

        def __init__(self, *a, **k):
            pass

        def exec(self):
            return 1
    monkeypatch.setattr(dlg_mod, "EditAttributeDialog", FakeEdit)
    dlg2._edit_attribute("mail")
    assert dlg2._values["mail"] == ["alice@attr.example.local"]
    assert dlg2._general_entries["mail"].text() == \
        "alice@attr.example.local"
    dlg2._on_save()
    assert dlg2.result == {"mail": ["alice@attr.example.local"]}


def test_group_properties_dialog(dialog_parent, messages, monkeypatch):
    client = FakeADClient()
    members = client.resolve_members([USER1])
    dlg = dlg_mod.GroupPropertiesDialog(
        dialog_parent, "Admins", GROUP_ATTRS, client, ROOT, GROUP1,
        members)
    assert dlg._member_table.rowCount() == 1
    # Group type label comes from groupType.
    assert dlg._group_type_label() == "Global security"
    # Remove the member (confirmation defaults to Yes in the fixture).
    dlg._member_table.selectRow(0)
    dlg._on_remove_member()
    assert ("remove_group_member", GROUP1, USER1) in client.calls
    assert dlg.membership_changes == [("removed", "Alice A")]
    assert dlg._member_table.rowCount() == 0
    # Add a member back through the picker.
    class FakePicker:
        result = {"dn": USER1, "name": "Alice", "sam": "alice",
                  "type": "user", "display_name": "Alice A"}

        def __init__(self, *a, **k):
            pass

        def exec(self):
            return 1
    monkeypatch.setattr(dlg_mod, "MemberPickerDialog", FakePicker)
    dlg._on_add_member()
    assert ("add_group_member", GROUP1, USER1) in client.calls
    assert dlg.membership_changes[-1] == ("added", "Alice A")
    # Save: only the description change is in result; member never is.
    dlg._general_entries["description"].setText("New desc")
    dlg._on_save()
    assert dlg.result == {"description": ["New desc"]}


def test_reservation_dialogs(dialog_parent, messages):
    dlg = dlg_mod.AddReservationDialog(dialog_parent, "10.0.0.0")
    dlg.ip.setText("10.0.0.70")
    dlg.mac.setText("00:11:22:33:44:66")
    dlg.name.setText("laptop")
    dlg._on_ok()
    assert dlg.result == {"ip": "10.0.0.70", "mac": "00:11:22:33:44:66",
                          "name": "laptop", "description": ""}
    bad = dlg_mod.AddReservationDialog(dialog_parent, "10.0.0.0")
    bad.ip.setText("999.0.0.1")
    bad.mac.setText("00:11:22:33:44:66")
    bad.name.setText("x")
    bad._on_ok()
    assert bad.result is None
    edit = dlg_mod.EditReservationDialog(
        dialog_parent, "10.0.0.0",
        {"IPAddress": "10.0.0.60", "ClientId": "AA-BB-CC-DD-EE-FF",
         "Name": "printer", "Description": "Office printer"})
    assert edit.ip.text() == "10.0.0.60"
    assert edit.mac.text() == "AA-BB-CC-DD-EE-FF"
    edit._on_ok()
    assert edit.result["name"] == "printer"


def test_record_dialogs(dialog_parent, messages):
    add = dlg_mod.AddRecordDialog(dialog_parent, "example.local")
    # The name starts as the zone apex hint.
    assert add.name.text() == "@"
    add.name.setText("web")
    add.data.setText("10.0.0.9")
    add._on_ok()
    assert add.result == {"type": "A", "name": "web", "data": "10.0.0.9",
                          "preference": 10, "ttl": None}
    mx = dlg_mod.AddRecordDialog(dialog_parent, "example.local")
    mx.rtype.setCurrentText("MX")
    mx.name.setText("@")
    mx.data.setText("mail.example.local")
    mx.preference.setText("5")
    mx._on_ok()
    assert mx.result["preference"] == 5
    bad_ttl = dlg_mod.AddRecordDialog(dialog_parent, "example.local")
    bad_ttl.data.setText("10.0.0.9")
    bad_ttl.ttl.setText("-3")
    bad_ttl._on_ok()
    assert bad_ttl.result is None

    edit = dlg_mod.EditRecordDialog(dialog_parent, "example.local",
                                    RECORDS[1])
    # MX: the preference is split out of Data, the host is the data.
    assert edit.data.text() == "mail.example.local"
    assert edit.preference.text() == "10"
    edit._on_ok()
    assert edit.result == {"type": "MX", "name": "mail",
                           "data": "mail.example.local",
                           "preference": 10, "ttl": 3600}
    edit_a = dlg_mod.EditRecordDialog(dialog_parent, "example.local",
                                      RECORDS[0])
    assert edit_a.ttl.text() == "3600"


def test_settings_dialog_rules(dialog_parent, messages):
    current = {"domain": "example.local", "servers": ["dc1", "dc2"],
               "default_server": "dc2"}
    dlg = dlg_mod.SettingsDialog(dialog_parent, current)
    # The saved default is honoured while it is in the list.
    assert dlg.collect()["default_server"] == "dc2"
    # Removing the default falls back to the first entry.
    dlg._servers_list.setCurrentRow(1)
    dlg._remove_server()
    assert dlg._servers == ["dc1"]
    assert dlg.collect()["default_server"] == "dc1"
    # A duplicate add is ignored.
    dlg._new_entry.setText("dc1")
    dlg._add_server()
    assert dlg._servers == ["dc1"]
    # Adding a second server keeps the first as default.
    dlg._new_entry.setText("dc3")
    dlg._add_server()
    assert dlg.collect() == {"domain": "example.local",
                             "servers": ["dc1", "dc3"],
                             "default_server": "dc1"}
    # An empty list is refused.
    dlg._servers_list.setCurrentRow(0)
    dlg._remove_server()
    dlg._servers_list.setCurrentRow(0)
    dlg._remove_server()
    assert dlg._servers == []
    assert dlg.validate() is False
    dlg._on_ok()
    assert dlg.result is None


def test_update_dialog(dialog_parent, messages, monkeypatch):
    release = {"tag": "v9.9.9", "name": "v9.9.9", "body": "Notes here",
               "html_url": "https://example.invalid/release",
               "zip_url": "https://example.invalid/msat-v9.9.9.zip"}
    dlg = dlg_mod.UpdateDialog(dialog_parent, release, "1.8.16")
    assert "v9.9.9" in dlg.title_label.text()
    assert "1.8.16" in dlg.title_label.text()
    monkeypatch.setattr(
        updater_module, "download_release_zip",
        lambda url: "/tmp/msat-v9.9.9.zip" if url else None)
    dlg._on_download()
    assert "/tmp/msat-v9.9.9.zip" in dlg.status_label.text()
    # No zip asset: a clear message instead of a download attempt.
    release2 = dict(release, zip_url=None)
    dlg2 = dlg_mod.UpdateDialog(dialog_parent, release2, "1.8.16")
    dlg2._on_download()
    assert "no downloadable zip" in dlg2.status_label.text()


# ======================================================================
# DHCP / DNS tabs
# ======================================================================

def test_dhcp_tab_flow(env, monkeypatch, messages):
    win = connect(env)
    dhcp = FakeDHCPManager.instances[-1]
    assert win.dhcp_scopes.rowCount() == 1
    # Selecting the scope loads leases and reservations.
    win.dhcp_scopes.selectRow(0)
    assert win._dhcp_current_scope == "10.0.0.0"
    assert win.dhcp_leases.rowCount() == 1
    assert win.dhcp_reservations.rowCount() == 1
    # Add a reservation.
    _with_fake_dialog(monkeypatch, "AddReservationDialog", {
        "ip": "10.0.0.70", "mac": "00-11-22-33-44-66", "name": "laptop",
        "description": ""})
    win._dhcp_add_reservation()
    assert ("add_reservation", "10.0.0.0", "10.0.0.70",
            "00-11-22-33-44-66", "laptop", "") in dhcp.calls
    # Edit the existing reservation.
    win.dhcp_reservations.selectRow(0)
    _with_fake_dialog(monkeypatch, "EditReservationDialog", {
        "ip": "10.0.0.61", "mac": "AA-BB-CC-DD-EE-FF", "name": "printer2",
        "description": "New"})
    win._dhcp_edit_reservation()
    assert dhcp.calls[-1][0] == "update_reservation"
    args, kwargs = dhcp.calls[-1][1], dhcp.calls[-1][2]
    assert args[0] == "10.0.0.0" and args[1] == "AA-BB-CC-DD-EE-FF"
    assert kwargs["old_ip_address"] == "10.0.0.60"
    # Remove it (confirmation defaults to Yes).
    win.dhcp_reservations.selectRow(0)
    win._dhcp_remove_reservation()
    assert ("remove_reservation", "10.0.0.0",
            "AA-BB-CC-DD-EE-FF") in dhcp.calls
    # The search filter applies client-side.
    win._dhcp_search.entry.setText("nomatch")
    win._dhcp_apply_filter()
    assert win.dhcp_scopes.rowCount() == 0
    win._dhcp_search.entry.setText("")
    win._dhcp_apply_filter()
    assert win.dhcp_scopes.rowCount() == 1


def test_dns_tab_flow(env, monkeypatch, messages):
    win = connect(env)
    dns = FakeDNSManager.instances[-1]
    assert win.dns_zones.rowCount() == 1
    win.dns_zones.selectRow(0)
    assert win._dns_current_zone == "example.local"
    assert win.dns_records.rowCount() == 2
    # Add an A record.
    _with_fake_dialog(monkeypatch, "AddRecordDialog", {
        "type": "A", "name": "web", "data": "10.0.0.9",
        "preference": 10, "ttl": None})
    win._dns_add_record()
    assert ("add_a_record", "example.local", "web", "10.0.0.9",
            None) in dns.calls
    # Edit the MX record. (Rows display sorted A-Z by HostName,
    # so select by name, not by a fixed row.)
    for r in range(win.dns_records.rowCount()):
        if win.dns_records.item(r, 0).text() == "mail":
            win.dns_records.selectRow(r)
    _with_fake_dialog(monkeypatch, "EditRecordDialog", {
        "type": "MX", "name": "mail", "data": "mail2.example.local",
        "preference": 20, "ttl": 7200})
    win._dns_edit_record()
    assert ("update_record", "example.local", "mail", "MX",
            "mail.example.local", "mail2.example.local", 20,
            7200) in dns.calls
    # Remove the A record.
    for r in range(win.dns_records.rowCount()):
        if win.dns_records.item(r, 0).text() == "www":
            win.dns_records.selectRow(r)
    win._dns_remove_record()
    assert ("remove_record", "example.local", "www", "A",
            "10.0.0.5") in dns.calls


# ======================================================================
# Directory Info
# ======================================================================

def test_info_tab_render(env):
    win = connect(env)
    text = win.info_text.toPlainText()
    assert "Domain: " + ROOT in text
    assert "Server: dc1.example.local" in text
    assert win.info_sites.topLevelItemCount() == 1
    site_item = win.info_sites.topLevelItem(0)
    assert site_item.childCount() == 1  # the subnet hangs under its site
    assert win.info_trusts.rowCount() == 1


def test_info_tab_inline_failure(env, messages):
    win = connect(env)
    env["ad"].fail_sites = Exception("sites boom")
    result = win._info_refresh()
    assert result is not True
    text = win.info_text.toPlainText()
    assert "Sites/subnets/trusts unavailable: sites boom" in text
    # An explicit Refresh also surfaces the error dialog.
    assert any(k == "critical" and "sites boom" in x
               for k, _t, x in messages["calls"])


def test_info_tab_rootdse_failure_is_inline_only(env, messages):
    win = connect(env)
    messages["calls"].clear()
    env["ad"].fail_root_dse = Exception("dse boom")
    win._info_refresh()
    assert "RootDSE unavailable: dse boom" in \
        win.info_text.toPlainText()
    assert not any(k == "critical" for k, _t, _x in messages["calls"])


# ======================================================================
# Settings from the main window, updater, idle, disconnect
# ======================================================================

def test_open_settings_flow(env, monkeypatch):
    win = env["win"]
    _with_fake_dialog(monkeypatch, "SettingsDialog", {
        "domain": "example.local", "servers": ["dc9"],
        "default_server": "dc9"})
    win._open_settings()
    assert env["saved_settings"] == [{
        "domain": "example.local", "servers": ["dc9"],
        "default_server": "dc9"}]
    assert win.server_combo.currentText() == "dc9"
    assert "Settings saved" in win.statusBar().currentMessage()
    # Blocked while connected.
    connect(env)
    env["saved_settings"].clear()
    win._open_settings()
    assert env["saved_settings"] == []


def test_manual_update_check(env, monkeypatch, messages):
    win = env["win"]
    created = []

    class FakeUpdateDialog:
        def __init__(self, parent, release, current):
            created.append((release, current))

        def exec(self):
            return 0
    monkeypatch.setattr(mw, "UpdateDialog", FakeUpdateDialog)
    release = {"tag": "v9.9.9", "name": "v9.9.9", "body": "",
               "html_url": "", "zip_url": None}
    monkeypatch.setattr(updater_module, "get_latest_release",
                        lambda: release)
    win._manual_update_check()
    assert created and created[0][0]["tag"] == "v9.9.9"
    # Not newer: an informational message, no dialog.
    created.clear()
    monkeypatch.setattr(updater_module, "get_latest_release",
                        lambda: dict(release, tag="v0.0.1"))
    win._manual_update_check()
    assert created == []
    assert any("latest version" in x for _k, _t, x in messages["calls"])
    # Unreachable: manual reports it, the startup check stays silent.
    messages["calls"].clear()
    monkeypatch.setattr(updater_module, "get_latest_release",
                        lambda: None)
    win._manual_update_check()
    assert any("Could not reach GitHub" in x
               for _k, _t, x in messages["calls"])
    messages["calls"].clear()
    win._startup_update_check()
    assert messages["calls"] == []


def test_idle_disconnect(env, qapp):
    win = connect(env)
    win._idle_interval_ms = 60
    win._reset_idle_timer()
    # Poll rather than one fixed wait: in a full-suite run the
    # event queue can be deep enough to delay the timer's delivery.
    for _ in range(60):
        if win.ad_client is None:
            break
        QTest.qWait(50)
    assert win.ad_client is None
    assert win.password_edit.text() == ""
    assert "Disconnected after" in win.statusBar().currentMessage()
    assert win.statusBar().styleSheet() != ""


def test_disconnect_clears_all_tabs(env):
    win = connect(env)
    win.dhcp_scopes.selectRow(0)
    win.dns_zones.selectRow(0)
    assert win.info_text.toPlainText() != ""
    win._disconnect()
    assert win.ad_client is None
    assert win.ad_tree.topLevelItemCount() == 0
    assert win.ad_table.rowCount() == 0
    assert win.dhcp_scopes.rowCount() == 0
    assert win.dhcp_leases.rowCount() == 0
    assert win.dhcp_reservations.rowCount() == 0
    assert win.dns_zones.rowCount() == 0
    assert win.dns_records.rowCount() == 0
    assert win.info_text.toPlainText() == ""
    assert win.info_sites.topLevelItemCount() == 0
    assert win.info_trusts.rowCount() == 0
    assert win.password_edit.text() == ""
    assert win.conn_status.text() == "Not connected"
    assert not win.creds.is_set
    assert win.statusBar().currentMessage() == "Disconnected."


# ======================================================================
# Live-test fixes (Michael's Mac test, Dec 30 2026)
# ======================================================================

def test_ad_search_real_click_selects_object(env):
    """A genuine mouse click on a search result (press + release
    through the event loop, not a direct handler call) navigates
    to the containing OU with the object selected, current, and
    the list focused so the selection is plainly visible."""
    win = connect(env)
    win.ad_search.entry.setText("alice")
    win._ad_apply_filter()
    assert win._ad_search_results is not None
    rect = win.ad_table.visualRect(win.ad_table.model().index(0, 0))
    QTest.mouseClick(win.ad_table.viewport(), Qt.MouseButton.LeftButton,
                     pos=rect.center())
    QApplication.processEvents()
    assert win._ad_search_results is None
    assert win._ad_current_dn == OU_USERS
    row = win._row_at(win.ad_table.currentRow())
    assert row is not None and row["dn"] == USER1
    assert win.ad_table.hasFocus()


def test_dns_and_info_layouts_do_not_spread(env):
    """Regression: plain labels and the search row in the DNS and
    Info tab layouts grew to absorb the tabs' surplus height,
    pushing the content down the window (Michael's screenshots)."""
    win = connect(env)
    win.resize(1500, 1300)
    win.show()
    app = QApplication.instance()
    app.processEvents()
    idx = {win.tabs.tabText(i): i for i in range(win.tabs.count())}
    win.tabs.setCurrentIndex(idx["DNS"])
    app.processEvents()
    assert win.dns_note.height() < 40
    assert win._dns_search.height() < 40
    assert win.dns_zones.height() > 600
    win.tabs.setCurrentIndex(idx["Directory Info"])
    app.processEvents()
    assert win.info_text.geometry().y() < 120
    assert win.info_sites.height() > 400


def test_column_widths_ad_and_dhcp(env):
    win = connect(env)
    # AD list: Name wide, Locked narrow.
    assert win.ad_table.columnWidth(0) >= 250
    assert win.ad_table.columnWidth(4) <= 80
    # DHCP scopes: ScopeId wide, LeaseDuration (last column) narrow.
    assert win.dhcp_scopes.columnWidth(0) >= 140
    assert win.dhcp_scopes.columnWidth(6) <= 130


def test_dhcp_panels_in_vertical_splitter(env):
    win = connect(env)
    assert win.dhcp_vsplit.orientation() == Qt.Orientation.Vertical
    assert win.dhcp_vsplit.widget(0) is win.dhcp_scopes


def test_dhcp_reservation_context_menu(env, monkeypatch):
    win = connect(env)
    win.dhcp_scopes.selectRow(0)
    assert win.dhcp_reservations.rowCount() == 1
    # QMenu.exec is a Shiboken method and cannot be monkeypatched,
    # so the QMenu name in the window module is swapped for a
    # recording fake (the same pattern as the backend fakes).
    menus = []

    class FakeAction:
        def __init__(self, text, command):
            self._text = text
            self.command = command
            self._enabled = True

        def text(self):
            return self._text

        def setEnabled(self, enabled):
            self._enabled = enabled

        def isEnabled(self):
            return self._enabled

    class FakeMenu:
        def __init__(self, parent):
            self._actions = []
            menus.append(self)

        def addAction(self, text, command):
            action = FakeAction(text, command)
            self._actions.append(action)
            return action

        def actions(self):
            return list(self._actions)

        def exec(self, _pos):
            return None

    monkeypatch.setattr(mw, "QMenu", FakeMenu)
    rect = win.dhcp_reservations.visualRect(
        win.dhcp_reservations.model().index(0, 0))
    win._dhcp_on_reservation_right_click(rect.center())
    captured = [(a.text(), a.isEnabled()) for a in menus[-1].actions()]
    assert captured == [("Edit Reservation", True),
                        ("Remove Reservation", True)]
    # A right-click on empty space offers the actions disabled.
    empty = rect.center()
    empty.setY(rect.bottom() + 60)
    win._dhcp_on_reservation_right_click(empty)
    captured = [(a.text(), a.isEnabled()) for a in menus[-1].actions()]
    assert captured == [("Edit Reservation", False),
                        ("Remove Reservation", False)]


# ======================================================================
# Live-test round 2 (Michael's Mac test, Dec 30 2026)
# ======================================================================

def test_dhcp_remove_lease_flow(env):
    win = connect(env)
    dhcp = FakeDHCPManager.instances[-1]
    win.dhcp_scopes.selectRow(0)
    assert win.dhcp_leases.rowCount() == 1
    win.dhcp_leases.selectRow(0)
    win._dhcp_remove_lease()  # question() defaults to Yes
    assert ("remove_lease", "10.0.0.0", "00-11-22-33-44-55") in dhcp.calls
    assert "Removed lease 10.0.0.50." in win.statusBar().currentMessage()


def test_dhcp_lease_context_menu(env, monkeypatch):
    win = connect(env)
    win.dhcp_scopes.selectRow(0)
    assert win.dhcp_leases.rowCount() == 1
    menus = []

    class FakeAction:
        def __init__(self, text, command):
            self._text = text
            self.command = command
            self._enabled = True

        def text(self):
            return self._text

        def setEnabled(self, enabled):
            self._enabled = enabled

        def isEnabled(self):
            return self._enabled

    class FakeMenu:
        def __init__(self, parent):
            self._actions = []
            menus.append(self)

        def addAction(self, text, command):
            action = FakeAction(text, command)
            self._actions.append(action)
            return action

        def actions(self):
            return list(self._actions)

        def exec(self, _pos):
            return None

    monkeypatch.setattr(mw, "QMenu", FakeMenu)
    rect = win.dhcp_leases.visualRect(
        win.dhcp_leases.model().index(0, 0))
    win._dhcp_on_lease_right_click(rect.center())
    captured = [(a.text(), a.isEnabled()) for a in menus[-1].actions()]
    assert captured == [("Remove Lease", True)]
    empty = rect.center()
    empty.setY(rect.bottom() + 60)
    win._dhcp_on_lease_right_click(empty)
    captured = [(a.text(), a.isEnabled()) for a in menus[-1].actions()]
    assert captured == [("Remove Lease", False)]


def test_dhcp_ip_column_widths(env):
    win = connect(env)
    # Sized for a full IPv4 address (15 characters).
    assert win.dhcp_leases.columnWidth(0) == 125
    assert win.dhcp_reservations.columnWidth(0) == 125


def test_dns_columns_and_widths(env):
    win = connect(env)
    assert "TimeStamp" not in win.DNS_REC_COLS
    assert win.dns_records.columnCount() == len(win.DNS_REC_COLS)
    assert win.dns_zones.columnWidth(0) >= 190     # ZoneName
    assert win.dns_records.columnWidth(0) >= 190   # HostName


def test_reservation_dialogs_min_width(env):
    win = connect(env)
    add = dlg_mod.AddReservationDialog(win, "10.0.0.0")
    edit = dlg_mod.EditReservationDialog(
        win, "10.0.0.0", {"IPAddress": "10.0.0.60", "Name": "printer",
                         "ClientId": "AA-BB-CC-DD-EE-FF",
                         "Description": ""})
    assert add.minimumWidth() >= 500
    assert edit.minimumWidth() >= 500


def test_appearance_menu_and_persistence(env):
    win = connect(env)
    assert set(win._appearance_actions) == {"system", "light", "dark"}
    # The offscreen platform does not echo Qt's color scheme back,
    # so what is asserted here is the wiring and the persistence;
    # the visual switch itself is platform behavior, verified on
    # Michael's Mac.
    win._set_appearance("dark")
    assert win.saved_appearance() == "dark"
    assert win._appearance_actions["dark"].isChecked()
    win._set_appearance("light")
    assert win.saved_appearance() == "light"
    win._set_appearance("system")
    assert win.saved_appearance() == "system"
    assert win._appearance_actions["system"].isChecked()


def test_light_appearance_applies_polish_stylesheet(env):
    from PySide6.QtWidgets import QApplication
    win = connect(env)
    app = QApplication.instance()
    try:
        win._set_appearance("light")
        sheet = app.styleSheet()
        # Hairline gridlines + defined disabled-input borders.
        assert "gridline-color" in sheet
        assert "QLineEdit:disabled" in sheet
        win._set_appearance("dark")
        # Dark mode is pure native style: no stylesheet at all.
        assert app.styleSheet() == ""
    finally:
        win._set_appearance("system")
    assert app.styleSheet() == ""


def test_dns_zone_selection_survives_refresh(env, monkeypatch):
    three_zones = [
        {"ZoneName": "one.local", "ZoneType": "Primary",
         "IsDsIntegrated": True, "IsReverseLookupZone": False},
        {"ZoneName": "two.local", "ZoneType": "Primary",
         "IsDsIntegrated": True, "IsReverseLookupZone": False},
        {"ZoneName": "three.local", "ZoneType": "Forwarder",
         "IsDsIntegrated": False, "IsReverseLookupZone": False},
    ]
    monkeypatch.setattr(
        FakeDNSManager, "list_zones",
        lambda self: [dict(z) for z in three_zones])
    win = connect(env)
    assert win.dns_zones.rowCount() == 3
    # _dns_apply_filter refills the zones table on every zone
    # load; the clicked zone must still be selected afterwards.
    win.dns_zones.selectRow(1)
    assert win.dns_zones.currentRow() == 1
    assert win.dns_zones.selectedItems()
    win.dns_zones.selectRow(2)
    assert win.dns_zones.currentRow() == 2
    assert win.dns_zones.selectedItems()


def test_dhcp_scope_selection_survives_refresh(env):
    win = connect(env)
    win.dhcp_scopes.selectRow(0)
    assert win.dhcp_scopes.currentRow() == 0
    assert win.dhcp_scopes.selectedItems()


def test_zone_click_loads_records_exactly_once(env, monkeypatch):
    calls = []
    orig = FakeDNSManager.list_records

    def counting(self, zone):
        calls.append(zone)
        return orig(self, zone)
    monkeypatch.setattr(FakeDNSManager, "list_records", counting)
    win = connect(env)
    calls.clear()
    win.dns_zones.selectRow(0)
    # The selection re-assert after a zone load must not retrigger
    # the load (v7 looped forever on a real Mac: refill clears the
    # selection, re-selecting fired the handler again).
    assert len(calls) == 1


def test_scope_click_loads_leases_exactly_once(env, monkeypatch):
    calls = []
    orig = FakeDHCPManager.list_leases

    def counting(self, scope_id):
        calls.append(scope_id)
        return orig(self, scope_id)
    monkeypatch.setattr(FakeDHCPManager, "list_leases", counting)
    win = connect(env)
    calls.clear()
    win.dhcp_scopes.selectRow(0)
    assert len(calls) == 1


def test_info_functional_levels_named(env):
    win = connect(env)
    text = win.info_text.toPlainText()
    # Fixture rootDSE carries "7" for both: the Windows name is
    # shown with the raw value kept in parentheses.
    assert "Forest functionality: Windows Server 2016 (7)" in text
    assert "Domain functionality: Windows Server 2016 (7)" in text


def test_disconnect_leaves_no_current_cell(env):
    # The macOS accessibility warning on Disconnect came from
    # tables emptied while still holding a current cell; the end
    # state here is the checkable proxy (the AX bridge itself
    # does not exist in the offscreen test platform).
    win = connect(env)
    win.dns_zones.selectRow(0)
    win.dhcp_scopes.selectRow(0)
    assert win.dns_zones.currentItem() is not None
    win._disconnect()
    for table in (win.dns_zones, win.dns_records, win.dhcp_scopes,
                  win.dhcp_leases, win.dhcp_reservations,
                  win.ad_table, win.info_trusts):
        assert table.rowCount() == 0
        assert table.currentItem() is None
        assert table.currentRow() == -1


# -- column sorting -------------------------------------------------------

def _col_texts(table, col=0):
    return [table.item(r, col).text() for r in range(table.rowCount())]


def test_ad_list_defaults_to_a_z_and_header_flips(env):
    win = connect(env)
    names = _col_texts(win.ad_table)
    assert len(names) > 1
    assert names == sorted(names, key=mw._natural_key)
    # Select the last row, then flip the sort: the same object
    # must still be selected afterwards (by DN, not by row).
    last = win.ad_table.rowCount() - 1
    dn = win.ad_table.item(last, 0).data(Qt.ItemDataRole.UserRole)
    win.ad_table.selectRow(last)
    win.ad_table.horizontalHeader().sectionClicked.emit(0)
    flipped = _col_texts(win.ad_table)
    assert flipped == list(reversed(names))
    current = win.ad_table.currentItem()
    assert current is not None
    assert current.data(Qt.ItemDataRole.UserRole) == dn
    # Clicking again flips back.
    win.ad_table.horizontalHeader().sectionClicked.emit(0)
    assert _col_texts(win.ad_table) == names


def test_dhcp_leases_sort_ips_naturally(env, monkeypatch):
    leases = [
        {"IPAddress": "10.0.0.100", "HostName": "ws100",
         "ClientId": "00-00-00-00-00-64", "AddressState": "Active",
         "LeaseExpiryTime": "", "ClientType": "Dhcp"},
        {"IPAddress": "10.0.0.9", "HostName": "ws9",
         "ClientId": "00-00-00-00-00-09", "AddressState": "Active",
         "LeaseExpiryTime": "", "ClientType": "Dhcp"},
        {"IPAddress": "10.0.0.50", "HostName": "ws50",
         "ClientId": "00-00-00-00-00-32", "AddressState": "Active",
         "LeaseExpiryTime": "", "ClientType": "Dhcp"},
    ]
    monkeypatch.setattr(
        sys.modules[__name__], "LEASES", leases)
    win = connect(env)
    win.dhcp_scopes.selectRow(0)
    # A plain text sort would put .100 first; the natural sort
    # compares octets as numbers.
    assert _col_texts(win.dhcp_leases) == [
        "10.0.0.9", "10.0.0.50", "10.0.0.100"]


def test_dns_zone_sort_keeps_selection(env, monkeypatch):
    zones = [
        {"ZoneName": "zeta.local", "ZoneType": "Primary",
         "IsDsIntegrated": True, "IsReverseLookupZone": False,
         "DynamicUpdate": "Secure"},
        {"ZoneName": "alpha.local", "ZoneType": "Primary",
         "IsDsIntegrated": True, "IsReverseLookupZone": False,
         "DynamicUpdate": "Secure"},
        {"ZoneName": "mid.local", "ZoneType": "Primary",
         "IsDsIntegrated": True, "IsReverseLookupZone": False,
         "DynamicUpdate": "Secure"},
    ]
    monkeypatch.setattr(sys.modules[__name__], "ZONES", zones)
    win = connect(env)
    assert _col_texts(win.dns_zones) == [
        "alpha.local", "mid.local", "zeta.local"]
    win.dns_zones.selectRow(0)  # alpha
    assert win._dns_current_zone == "alpha.local"
    win.dns_zones.horizontalHeader().sectionClicked.emit(0)
    assert _col_texts(win.dns_zones) == [
        "zeta.local", "mid.local", "alpha.local"]
    # The loaded zone is still the selected row after the flip.
    assert win._dns_current_zone == "alpha.local"
    assert win.dns_zones.currentRow() == 2


def test_dhcp_scope_sort_survives_refresh(env, monkeypatch):
    scopes = [
        {"ScopeId": "10.0.1.0", "Name": "Branch", "SubnetMask": "255.255.255.0",
         "State": "Active", "StartRange": "10.0.1.10",
         "EndRange": "10.0.1.200", "LeaseDuration": "8.00:00:00"},
        {"ScopeId": "10.0.0.0", "Name": "Main", "SubnetMask": "255.255.255.0",
         "State": "Active", "StartRange": "10.0.0.10",
         "EndRange": "10.0.0.200", "LeaseDuration": "8.00:00:00"},
    ]
    monkeypatch.setattr(sys.modules[__name__], "SCOPES", scopes)
    win = connect(env)
    assert _col_texts(win.dhcp_scopes) == ["10.0.0.0", "10.0.1.0"]
    # Sort by Name (column 1), then flip to descending.
    win.dhcp_scopes.horizontalHeader().sectionClicked.emit(1)
    assert _col_texts(win.dhcp_scopes, 1) == ["Branch", "Main"]
    win.dhcp_scopes.horizontalHeader().sectionClicked.emit(1)
    assert _col_texts(win.dhcp_scopes, 1) == ["Main", "Branch"]
    # A data refresh keeps the chosen order.
    win._dhcp_refresh()
    assert _col_texts(win.dhcp_scopes, 1) == ["Main", "Branch"]


def test_launch_focus_is_username(env, qapp):
    win = env["win"]
    qapp.processEvents()
    assert qapp.focusWidget() is win.username_edit
