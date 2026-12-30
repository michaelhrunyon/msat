"""Tests for the AD LDAP client, using ldap3's MOCK_SYNC strategy.

Note: ldap3's mock cannot represent the rootDSE (an empty DN is
rejected), so get_root_dse() is tested by monkeypatching the client's
internal _search instead. Everything else runs against the mock.
"""

import pytest
from ldap3 import ALL, Connection, MOCK_SYNC, Server

from msat.ldap_client import (
    ADClient, ADConnectionError, ADError, encode_password, is_locked_out,
)

DOMAIN_DN = "DC=example,DC=local"
CONFIG_DN = "CN=Configuration,DC=example,DC=local"


def _stored_values(entry, attr):
    """Attribute values from a raw mock entry, decoded to str.

    ldap3's mock strategy stores values written via add/modify as
    bytes; values from the original add_entry calls stay as str.
    """
    values = entry.get(attr) or []
    return [v.decode("utf-8", "replace") if isinstance(v, bytes) else v
            for v in values]


def _build_mock_conn():
    server = Server("mock-dc", get_info=ALL)
    conn = Connection(server, user="cn=admin,dc=example,dc=local",
                      password="Secret123", client_strategy=MOCK_SYNC)
    add = conn.strategy.add_entry
    add("cn=admin,dc=example,dc=local",
        {"objectClass": ["person", "user"], "userPassword": "Secret123"})
    add(DOMAIN_DN, {"objectClass": ["domain", "top"], "dc": "example"})
    add("OU=IT," + DOMAIN_DN,
        {"objectClass": ["organizationalUnit", "top"], "ou": "IT",
         "name": "IT"})
    add("OU=Users," + DOMAIN_DN,
        {"objectClass": ["organizationalUnit", "top"], "ou": "Users",
         "name": "Users"})
    add("CN=System," + DOMAIN_DN,
        {"objectClass": ["container", "top"], "cn": "System"})
    add("CN=jdoe,OU=Users," + DOMAIN_DN,
        {"objectClass": ["top", "person", "organizationalUser", "user"],
         "sAMAccountName": "jdoe", "userAccountControl": "512",
         "lockoutTime": "0", "givenName": "John", "sn": "Doe",
         "displayName": "John Doe", "description": "Test user",
         "name": "John Doe", "mail": "jdoe@example.local",
         "proxyAddresses": ["SMTP:jdoe@example.local",
                            "smtp:jdoe@mail.example.local"],
         "objectGUID": [bytes(range(16))]})
    add("CN=locked,OU=Users," + DOMAIN_DN,
        {"objectClass": ["top", "person", "organizationalUser", "user"],
         "sAMAccountName": "locked", "userAccountControl": "512",
         "lockoutTime": "133000000000000000", "name": "Locked User"})
    add("CN=disabled,OU=Users," + DOMAIN_DN,
        {"objectClass": ["top", "person", "organizationalUser", "user"],
         "sAMAccountName": "disabled", "userAccountControl": "514",
         "lockoutTime": "0", "name": "Disabled User"})
    add("CN=WS01,OU=IT," + DOMAIN_DN,
        {"objectClass": ["top", "person", "organizationalUser", "user", "computer"],
         "sAMAccountName": "WS01$", "userAccountControl": "4096",
         "name": "WS01"})
    add("CN=Admins,OU=IT," + DOMAIN_DN,
        {"objectClass": ["top", "group"], "sAMAccountName": "Admins",
         "groupType": "-2147483646", "name": "Admins"})
    # Sites / subnets (Configuration partition).
    add("CN=Sites," + CONFIG_DN,
        {"objectClass": ["container", "top"], "cn": "Sites"})
    add("CN=Site1,CN=Sites," + CONFIG_DN,
        {"objectClass": ["site", "top"], "cn": "Site1",
         "description": "Main site"})
    add("CN=Subnets,CN=Sites," + CONFIG_DN,
        {"objectClass": ["container", "top"], "cn": "Subnets"})
    add("CN=192.168.1.0/24,CN=Subnets,CN=Sites," + CONFIG_DN,
        {"objectClass": ["subnet", "top"], "cn": "192.168.1.0/24",
         "siteObject": "CN=Site1,CN=Sites," + CONFIG_DN,
         "description": "Office LAN"})
    # Trusted domain.
    add("CN=TRUSTED,CN=System," + DOMAIN_DN,
        {"objectClass": ["trustedDomain", "top"], "cn": "TRUSTED",
         "flatName": "TRUSTED", "trustDirection": "3", "trustType": "2",
         "trustAttributes": "0"})
    return conn


@pytest.fixture
def client():
    conn = _build_mock_conn()
    ad = ADClient(connection=conn, domain="example.local")
    ad.connect()
    return ad


# -- helpers ---------------------------------------------------------------

def test_encode_password_is_quoted_utf16le():
    assert encode_password("Passw0rd!") == '"Passw0rd!"'.encode("utf-16-le")


def test_qualify_username():
    assert ADClient.qualify_username("michael", "example.local") == "michael@example.local"
    assert ADClient.qualify_username("michael@example.local", "example.local") == "michael@example.local"
    assert ADClient.qualify_username("EXAMPLE\\michael", "example.local") == "EXAMPLE\\michael"
    # A full DN is passed through unchanged.
    assert ADClient.qualify_username("cn=admin,dc=example,dc=local", "example.local") == \
        "cn=admin,dc=example,dc=local"


# -- connection / rootDSE ----------------------------------------------------

def test_connect_and_default_naming_context(client):
    # rootDSE is unavailable in the mock, so the domain DN is computed.
    assert client.connected
    assert client.get_default_naming_context() == DOMAIN_DN


def test_validate_connection_succeeds_on_searchable_connection(client):
    assert client.validate_connection() is True


def test_validate_connection_maps_invalid_credentials(client, monkeypatch):
    from msat.ldap_client import ADError, ADInvalidCredentialsError

    def failing_search(*a, **k):
        raise ADError("LDAP search failed: invalidCredentials")

    monkeypatch.setattr(client, "_search", failing_search)
    with pytest.raises(ADInvalidCredentialsError):
        client.validate_connection()


def test_validate_connection_other_errors_propagate(client, monkeypatch):
    from msat.ldap_client import ADError, ADInvalidCredentialsError

    def failing_search(*a, **k):
        raise ADError("LDAP search failed: operationsError")

    monkeypatch.setattr(client, "_search", failing_search)
    with pytest.raises(ADError) as excinfo:
        client.validate_connection()
    assert not isinstance(excinfo.value, ADInvalidCredentialsError)


def test_connect_wrong_password_raises_invalid_credentials():
    """bind() returns False (no exception) on a bad password; connect()
    must notice and raise ADInvalidCredentialsError, not 'connect'."""
    from msat.ldap_client import ADInvalidCredentialsError

    server = Server("mock-dc", get_info=ALL)
    conn = Connection(server, user="cn=admin,dc=example,dc=local",
                      password="WrongPassword", client_strategy=MOCK_SYNC)
    conn.strategy.add_entry(
        "cn=admin,dc=example,dc=local",
        {"objectClass": ["person", "user"], "userPassword": "Secret123"})
    ad = ADClient(server="mock-dc", domain="example.local",
                  username="admin", password="WrongPassword", connection=conn)
    with pytest.raises(ADInvalidCredentialsError):
        ad.connect()
    assert not ad.connected


def test_get_root_dse_parses_entries(client, monkeypatch):
    canned = [{"dn": "", "attributes": {
        "defaultNamingContext": [DOMAIN_DN],
        "configurationNamingContext": [CONFIG_DN],
        "rootDomainNamingContext": [DOMAIN_DN],
        "forestFunctionality": ["7"],
        "domainFunctionality": ["7"],
        "dnsHostName": ["dc1.example.local"],
        "namingContexts": [DOMAIN_DN, CONFIG_DN],
    }}]
    monkeypatch.setattr(client, "_search", lambda *a, **k: canned)
    root_dse = client.get_root_dse()
    assert root_dse["defaultNamingContext"] == DOMAIN_DN
    assert root_dse["forestFunctionality"] == "7"
    assert root_dse["dnsHostName"] == "dc1.example.local"
    # namingContexts stays a list (v1.8.5): the old code collapsed it
    # to its first element, so the Directory Info tab could only ever
    # show one naming context.
    assert root_dse["namingContexts"] == [DOMAIN_DN, CONFIG_DN]


def test_get_root_dse_naming_contexts_single_value_is_a_list(client,
                                                             monkeypatch):
    """A single naming context is still returned as a one-item list."""
    canned = [{"dn": "", "attributes": {
        "defaultNamingContext": [DOMAIN_DN],
        "namingContexts": [DOMAIN_DN],
    }}]
    monkeypatch.setattr(client, "_search", lambda *a, **k: canned)
    root_dse = client.get_root_dse()
    assert root_dse["namingContexts"] == [DOMAIN_DN]


def test_get_object_missing_raises(client):
    with pytest.raises(Exception):
        client.get_object("CN=nope," + DOMAIN_DN)


# -- browsing / searching ----------------------------------------------------

def test_list_children_of_domain(client):
    children = client.list_children(DOMAIN_DN)
    names = {c["name"] for c in children}
    assert {"IT", "Users", "System"} <= names
    types = {c["name"]: c["type"] for c in children}
    assert types["IT"] == "ou"
    assert types["System"] == "container"


def test_list_children_of_ou(client):
    children = client.list_children("OU=Users," + DOMAIN_DN)
    by_name = {c["name"]: c for c in children}
    assert by_name["John Doe"]["type"] == "user"
    assert by_name["John Doe"]["status"] == "Enabled"
    assert by_name["Locked User"]["status"] == "Enabled, Locked"
    assert by_name["Disabled User"]["status"] == "Disabled"
    # The parsed lockout flag feeds the list's "Locked" column.
    assert by_name["Locked User"]["locked"] is True
    assert by_name["John Doe"]["locked"] is False
    assert by_name["Disabled User"]["locked"] is False


def test_is_locked_out_helper():
    """lockoutTime non-zero means locked; '0' or missing means not."""
    locked = {"lockoutTime": {"values": ["133000000000000000"],
                              "binary": False}}
    assert is_locked_out(locked) is True
    unlocked = {"lockoutTime": {"values": ["0"], "binary": False}}
    assert is_locked_out(unlocked) is False
    assert is_locked_out({}) is False
    empty = {"lockoutTime": {"values": [], "binary": False}}
    assert is_locked_out(empty) is False
    # An integer value (as ldap3 may return it) works too.
    assert is_locked_out({"lockoutTime": {"values": [133000000000000000],
                                          "binary": False}}) is True


def _user_entry(**attrs):
    base = {"objectClass": ["top", "person", "user"],
            "name": ["Jane Doe"], "sAMAccountName": ["jdoe"],
            "userAccountControl": [512]}
    base.update(attrs)
    return {"dn": "CN=Jane Doe,OU=Users," + DOMAIN_DN, "attributes": base}


def test_locked_column_with_real_ad_datetime_lockout_time():
    """Regression: against a real DC the connection loads the schema
    (get_info=ALL), so ldap3 formats lockoutTime as a *datetime* via
    format_ad_timestamp — not as the integer string the mock returns.
    The old code ran int() on it, got 0, and reported every account
    as not locked (a locked account showed an empty Locked column
    while ADUC showed it locked). The datetime must be read as the
    FILETIME it encodes: after the 1601 epoch = locked, the epoch
    itself (raw 0) = not locked."""
    from ldap3.protocol.formatters.formatters import format_ad_timestamp
    locked_dt = format_ad_timestamp(b"133790000000000000")
    epoch_dt = format_ad_timestamp(b"0")
    entry = _user_entry(lockoutTime=[locked_dt])
    assert ADClient.entry_to_dict(entry)["locked"] is True
    assert ADClient.entry_to_dict(entry)["status"] == "Enabled, Locked"
    entry = _user_entry(lockoutTime=[epoch_dt])
    assert ADClient.entry_to_dict(entry)["locked"] is False


def test_locked_prefers_computed_attribute():
    """msDS-User-Account-Control-Computed (UF_LOCKOUT) is the
    effective lockout state and wins over raw lockoutTime. In
    particular, a stale lockoutTime left behind after the lockout
    expired (it is only cleared by a successful logon or an admin
    unlock) must NOT report the account as locked when the computed
    attribute says it is not."""
    from ldap3.protocol.formatters.formatters import format_ad_timestamp
    locked_dt = format_ad_timestamp(b"133790000000000000")
    # Computed says locked (512 + 16).
    entry = _user_entry(lockoutTime=[locked_dt],
                        **{"msDS-User-Account-Control-Computed": [528]})
    assert ADClient.entry_to_dict(entry)["locked"] is True
    # Computed says not locked (512) despite the stale lockoutTime.
    entry = _user_entry(lockoutTime=[locked_dt],
                        **{"msDS-User-Account-Control-Computed": [512]})
    assert ADClient.entry_to_dict(entry)["locked"] is False
    assert ADClient.entry_to_dict(entry)["status"] == "Enabled"


def test_is_locked_out_with_datetime_string_and_computed():
    """The Properties path stringifies values for display, so a
    lockoutTime datetime reaches is_locked_out as text — it must
    still be read correctly. The computed attribute, when present,
    decides."""
    from ldap3.protocol.formatters.formatters import format_ad_timestamp
    locked_str = str(format_ad_timestamp(b"133790000000000000"))
    epoch_str = str(format_ad_timestamp(b"0"))
    assert is_locked_out(
        {"lockoutTime": {"values": [locked_str], "binary": False}}) is True
    assert is_locked_out(
        {"lockoutTime": {"values": [epoch_str], "binary": False}}) is False
    computed = "msDS-User-Account-Control-Computed"
    assert is_locked_out(
        {computed: {"values": ["528"], "binary": False}}) is True
    assert is_locked_out(
        {computed: {"values": ["512"], "binary": False},
         "lockoutTime": {"values": [locked_str], "binary": False}}) is False


def test_computer_is_not_listed_as_user(client):
    children = client.list_children("OU=IT," + DOMAIN_DN)
    by_name = {c["name"]: c for c in children}
    assert by_name["WS01"]["type"] == "computer"
    assert by_name["Admins"]["type"] == "group"


def test_search_users_excludes_computers(client):
    results = client.search_users(DOMAIN_DN, "doe")
    assert [r["sam"] for r in results] == ["jdoe"]
    results = client.search_users(DOMAIN_DN, "WS01")
    assert results == []


def test_search_groups(client):
    results = client.search_groups(DOMAIN_DN, "Adm")
    assert [r["sam"] for r in results] == ["Admins"]


def test_search_objects_is_recursive_from_the_root(client):
    """search_objects (v1.8.9): a subtree search from the domain
    root finds objects living in OUs — the old AD-tab filter only
    saw the root's direct children, so it found nothing there."""
    results = client.search_objects(DOMAIN_DN, "doe")
    assert [r["sam"] for r in results] == ["jdoe"]
    # Computer and group, both in OU=IT, are found from the root too.
    results = client.search_objects(DOMAIN_DN, "WS01")
    assert [r["name"] for r in results] == ["WS01"]
    assert results[0]["type"] == "computer"
    results = client.search_objects(DOMAIN_DN, "Adm")
    assert [r["sam"] for r in results] == ["Admins"]
    # An OU itself matches by name.
    results = client.search_objects(DOMAIN_DN, "Users")
    assert [r["name"] for r in results] == ["Users"]
    assert results[0]["type"] == "ou"


def test_search_objects_is_scoped_to_the_selected_node(client):
    """The same search from OU=IT does not find the user in
    OU=Users; from OU=Users it does."""
    assert client.search_objects("OU=IT," + DOMAIN_DN, "doe") == []
    results = client.search_objects("OU=Users," + DOMAIN_DN, "doe")
    assert [r["sam"] for r in results] == ["jdoe"]


def test_broken_pipe_becomes_connection_lost(client, monkeypatch):
    """A dead DC connection (v1.8.9): a socket send/receive error or
    a server-terminated session becomes ADConnectionLostError with a
    plain message, instead of the raw "LDAP search failed: socket
    sending error[Errno 32] Broken pipe". Other LDAP failures stay
    plain ADError."""
    from ldap3.core.exceptions import (
        LDAPException, LDAPSessionTerminatedByServerError,
        LDAPSocketReceiveError, LDAPSocketSendError)
    from msat.ldap_client import ADConnectionLostError, ADError

    for err in (LDAPSocketSendError("socket sending error[Errno 32] Broken pipe"),
                LDAPSocketReceiveError("socket receiving error[Errno 104] Connection reset by peer"),
                LDAPSessionTerminatedByServerError("session terminated")):
        def failing_search(*a, **k):
            raise err
        monkeypatch.setattr(client.conn, "search", failing_search)
        with pytest.raises(ADConnectionLostError) as excinfo:
            client.search_users(DOMAIN_DN, "doe")
        assert "timed out or was dropped" in str(excinfo.value)
        assert "Broken pipe" not in str(excinfo.value)

    # A non-socket LDAP failure is not a lost connection.
    def failing_search_plain(*a, **k):
        raise LDAPException("operations error")
    monkeypatch.setattr(client.conn, "search", failing_search_plain)
    with pytest.raises(ADError) as excinfo:
        client.search_users(DOMAIN_DN, "doe")
    assert not isinstance(excinfo.value, ADConnectionLostError)
    assert "operations error" in str(excinfo.value)


def test_search_users_escapes_filter_chars_rfc4515(client, monkeypatch):
    """Search queries use RFC 4515 hex escapes (v1.8.5).

    The old code used backslash literals (\\(, \\), \\*, \\\\), which
    are not valid filter escapes and fail or misbehave against AD.
    """
    captured = {}

    def fake_search(base_dn, search_filter, attributes, scope=None):
        captured["filter"] = search_filter
        return []

    monkeypatch.setattr(client, "_search", fake_search)
    client.search_users(DOMAIN_DN, "Doe (x)*\\")
    search_filter = captured["filter"]
    assert "\\28" in search_filter  # (
    assert "\\29" in search_filter  # )
    assert "\\2a" in search_filter  # *
    assert "\\5c" in search_filter  # backslash
    assert "\\(" not in search_filter
    assert "\\)" not in search_filter
    assert "\\*" not in search_filter


def test_search_computers_and_groups_escape_filter_chars(client, monkeypatch):
    """The same RFC 4515 escaping applies to computer/group search."""
    captured = {}

    def fake_search(base_dn, search_filter, attributes, scope=None):
        captured["filter"] = search_filter
        return []

    monkeypatch.setattr(client, "_search", fake_search)
    client.search_computers(DOMAIN_DN, "WS(01)*")
    assert "\\28" in captured["filter"]
    assert "\\2a" in captured["filter"]
    client.search_groups(DOMAIN_DN, "Admins*")
    assert "\\2a" in captured["filter"]


def test_resolve_members_escapes_dn_with_escaped_comma(client, monkeypatch):
    """resolve_members escapes a DN containing an escaped comma (v1.8.5).

    A DN such as CN=Doe\\, John,... must have its backslash escaped
    as \\5c in the filter; the old hand-rolled escaper produced a
    literal backslash that broke the filter.
    """
    captured = {}
    dn = "CN=Doe\\, John,OU=Users," + DOMAIN_DN

    def fake_search(base_dn, search_filter, attributes, scope=None):
        captured["filter"] = search_filter
        return []

    monkeypatch.setattr(client, "_search", fake_search)
    client.resolve_members([dn])
    assert "distinguishedName=CN=Doe\\5c, John,OU=Users," + DOMAIN_DN \
        in captured["filter"]


def test_create_user_escapes_comma_in_display_name(client):
    """A display name with a comma is RDN-escaped in the DN (v1.8.5)."""
    dn = client.create_user("OU=Users," + DOMAIN_DN, "jdoe2",
                            given_name="John", sn="Doe",
                            display_name="Doe, John", password="Temp1234!")
    assert dn == "CN=Doe\\, John,OU=Users," + DOMAIN_DN
    created = client.get_object(dn)
    assert created["sam"] == "jdoe2"
    assert created["display_name"] == "Doe, John"


def test_create_computer_and_group_escape_comma_in_name(client):
    """Computer and group names with a comma are RDN-escaped too."""
    dn = client.create_computer("OU=IT," + DOMAIN_DN, "WS,02")
    assert dn == "CN=WS\\,02,OU=IT," + DOMAIN_DN
    assert client.get_object(dn)["type"] == "computer"
    dn = client.create_group("OU=IT," + DOMAIN_DN, "Help, Desk",
                             "HelpDesk2", "Global security")
    assert dn == "CN=Help\\, Desk,OU=IT," + DOMAIN_DN
    assert client.get_object(dn)["type"] == "group"


def test_create_user_with_must_change_sets_pwd_last_set(client):
    """create_user(must_change=True) sets pwdLastSet=0 in the same
    call (v1.8.5) — no second password write is needed."""
    dn = client.create_user("OU=Users," + DOMAIN_DN, "jsmith2",
                            given_name="Jane", sn="Smith",
                            display_name="Jane Smith", password="Temp1234!",
                            must_change=True)
    entry = client.conn.strategy.entries[dn]
    assert entry["unicodePwd"] == [encode_password("Temp1234!")]
    assert _stored_values(entry, "pwdLastSet") == ["0"]
    assert client.get_object(dn)["uac"] == 512


def test_create_user_rolls_back_when_password_fails(client, monkeypatch):
    """A post-add password failure deletes the new user object instead
    of leaving a disabled orphan (v1.8.6), so a retry does not fail
    with "object already exists"."""
    def _failing_password(self, dn, new_password):
        raise ADError("Reset password for {} failed: password does not "
                      "meet complexity requirements".format(dn))

    monkeypatch.setattr(ADClient, "set_password", _failing_password)
    dn = "CN=rollback1,OU=Users," + DOMAIN_DN
    with pytest.raises(ADError, match="complexity"):
        client.create_user("OU=Users," + DOMAIN_DN, "rollback1",
                           given_name="Roll", sn="Back", password="weak")
    assert dn not in client.conn.strategy.entries


def test_create_user_rolls_back_when_enable_fails(client, monkeypatch):
    """A failure in a later post-add step (enable) also rolls back
    (v1.8.6), even though the password was already written."""
    def _failing_uac(self, dn, uac):
        raise ADError("Set userAccountControl on {} failed".format(dn))

    monkeypatch.setattr(ADClient, "set_user_account_control", _failing_uac)
    dn = "CN=rollback3,OU=Users," + DOMAIN_DN
    with pytest.raises(ADError, match="userAccountControl"):
        client.create_user("OU=Users," + DOMAIN_DN, "rollback3",
                           given_name="Roll", sn="Back", password="Temp1234!")
    assert dn not in client.conn.strategy.entries


def test_create_user_rollback_failure_is_reported(client, monkeypatch):
    """If the rollback delete itself fails, the error says so (v1.8.6),
    so the admin knows a disabled orphan may exist."""
    def _failing_password(self, dn, new_password):
        raise ADError("Reset password for {} failed: complexity".format(dn))

    def _failing_delete(self, dn):
        raise ADError("Delete {} failed: access denied".format(dn))

    monkeypatch.setattr(ADClient, "set_password", _failing_password)
    monkeypatch.setattr(ADClient, "delete_object", _failing_delete)
    dn = "CN=rollback2,OU=Users," + DOMAIN_DN
    with pytest.raises(ADError) as excinfo:
        client.create_user("OU=Users," + DOMAIN_DN, "rollback2",
                           given_name="Roll", sn="Back", password="weak")
    assert "rollback also failed" in str(excinfo.value)
    assert "may remain in AD" in str(excinfo.value)
    # The orphan is still there — the delete failed.
    assert dn in client.conn.strategy.entries


def test_create_user_success_is_unaffected_by_rollback(client):
    """A successful create is unaffected by the rollback path (v1.8.6):
    all three post-add steps run and the object remains."""
    dn = client.create_user("OU=Users," + DOMAIN_DN, "okuser",
                            given_name="Ok", sn="User",
                            display_name="Ok User", password="Temp1234!",
                            must_change=True)
    assert client.get_object(dn)["uac"] == 512
    assert dn in client.conn.strategy.entries
    entry = client.conn.strategy.entries[dn]
    assert entry["unicodePwd"] == [encode_password("Temp1234!")]
    assert _stored_values(entry, "pwdLastSet") == ["0"]


def test_search_uses_paged_search_for_real_connections():
    """_search pages through a real (non-mock) connection (v1.8.5).

    A stub connection whose strategy is not MOCK_SYNC: paged_search
    is used with paged_size=500 and generator=False, and the raw
    response dicts are converted to the {'dn', 'attributes'} shape.
    Non-entry responses (e.g. searchResDone) are dropped.
    """
    from msat.ldap_client import ADClient

    class _FakePaged:
        def paged_search(self, base, search_filter, search_scope=None,
                         attributes=None, paged_size=100, generator=True):
            assert paged_size == 500
            assert generator is False
            assert search_filter == "(sAMAccountName=jdoe)"
            return [
                {"dn": "CN=jdoe,OU=Users,DC=example,DC=local",
                 "attributes": {"sAMAccountName": ["jdoe"],
                                "name": ["John Doe"]},
                 "type": "searchResEntry"},
                {"dn": "", "attributes": {}, "type": "searchResDone"},
            ]

    class _FakeExtend:
        def __init__(self):
            self.standard = _FakePaged()

    class _FakeStrategy:
        pass

    class _FakeConn:
        def __init__(self):
            self.strategy = _FakeStrategy()
            self.extend = _FakeExtend()
            self.result = {"result": 0, "description": "success"}

    ad = ADClient(domain="example.local")
    ad.conn = _FakeConn()
    ad._connected = True
    results = ad._search(DOMAIN_DN, "(sAMAccountName=jdoe)",
                         ["sAMAccountName", "name"])
    assert len(results) == 1  # the searchResDone entry is dropped
    assert results[0]["dn"] == "CN=jdoe,OU=Users,DC=example,DC=local"
    assert results[0]["attributes"]["sAMAccountName"] == ["jdoe"]


def test_search_paged_error_raises(client, monkeypatch):
    """A non-zero result code from the paged search raises ADError."""
    from msat.ldap_client import ADError

    class _FakePaged:
        def paged_search(self, *args, **kwargs):
            return []

    class _FakeExtend:
        def __init__(self):
            self.standard = _FakePaged()

    class _FakeStrategy:
        pass

    class _FakeConn:
        def __init__(self):
            self.strategy = _FakeStrategy()
            self.extend = _FakeExtend()
            self.result = {"result": 32, "description": "noSuchObject"}

    ad = ADClient(domain="example.local")
    ad.conn = _FakeConn()
    ad._connected = True
    with pytest.raises(ADError):
        ad._search(DOMAIN_DN, "(objectClass=*)", ["distinguishedName"])


def test_search_computers(client):
    results = client.search_computers(DOMAIN_DN, "WS0")
    assert [r["sam"] for r in results] == ["WS01$"]


# -- account state -------------------------------------------------------------

def test_disable_then_enable_user(client):
    dn = "CN=jdoe,OU=Users," + DOMAIN_DN
    client.disable_object(dn)
    assert client.get_object(dn)["uac"] == 514
    assert client.get_object(dn)["status"] == "Disabled"
    client.enable_object(dn)
    assert client.get_object(dn)["uac"] == 512
    assert client.get_object(dn)["status"] == "Enabled"


def test_disable_preserves_other_uac_bits(client):
    # 66048 = normal + password-never-expires; disabling must keep 65536.
    client.set_user_account_control("CN=jdoe,OU=Users," + DOMAIN_DN, 66048)
    client.disable_object("CN=jdoe,OU=Users," + DOMAIN_DN)
    assert client.get_object("CN=jdoe,OU=Users," + DOMAIN_DN)["uac"] == 66050


def test_unlock_user(client):
    dn = "CN=locked,OU=Users," + DOMAIN_DN
    client.unlock_user(dn)
    assert client.get_object(dn)["status"] == "Enabled"


def test_reset_password_sets_unicode_pwd_and_pwd_last_set(client):
    dn = "CN=jdoe,OU=Users," + DOMAIN_DN
    client.reset_password(dn, "NewPass123!", must_change=True)
    entry = client.conn.strategy.entries[dn]
    assert entry["unicodePwd"] == [encode_password("NewPass123!")]
    assert _stored_values(entry, "pwdLastSet") == ["0"]


# -- create / membership / delete ------------------------------------------------

def test_create_user_is_enabled_with_password(client):
    dn = client.create_user("OU=Users," + DOMAIN_DN, "jsmith",
                            given_name="Jane", sn="Smith",
                            display_name="Jane Smith", password="Temp1234!")
    created = client.get_object(dn)
    assert created["sam"] == "jsmith"
    assert created["uac"] == 512
    entry = client.conn.strategy.entries[dn]
    assert entry["unicodePwd"] == [encode_password("Temp1234!")]
    assert _stored_values(entry, "userPrincipalName") == ["jsmith@example.local"]


def test_create_user_without_password_stays_disabled(client):
    dn = client.create_user("OU=Users," + DOMAIN_DN, "nopass")
    assert client.get_object(dn)["uac"] == 514


def test_create_computer(client):
    dn = client.create_computer("OU=IT," + DOMAIN_DN, "WS02",
                                description="Front desk")
    created = client.get_object(dn)
    assert created["type"] == "computer"
    assert created["uac"] == 4096
    assert created["sam"] == "WS02$"


def test_create_group(client):
    dn = client.create_group("OU=IT," + DOMAIN_DN, "HelpDesk",
                             "HelpDesk", "Global security")
    entry = client.conn.strategy.entries[dn]
    assert _stored_values(entry, "groupType") == ["-2147483646"]


def test_group_membership_add_remove(client):
    group_dn = "CN=Admins,OU=IT," + DOMAIN_DN
    user_dn = "CN=jdoe,OU=Users," + DOMAIN_DN
    client.add_group_member(group_dn, user_dn)
    assert user_dn in _stored_values(
        client.conn.strategy.entries[group_dn], "member")
    client.remove_group_member(group_dn, user_dn)
    assert user_dn not in _stored_values(
        client.conn.strategy.entries[group_dn], "member")


def test_delete_object(client):
    dn = client.create_user("OU=Users," + DOMAIN_DN, "todelete", password="Temp1234!")
    client.delete_object(dn)
    assert dn not in client.conn.strategy.entries


# -- move object (v1.8.7) ------------------------------------------------------

def test_first_rdn_and_parent_dn():
    """DN parsing for a move: the first RDN verbatim, and the parent DN."""
    from msat.ldap_client import _first_rdn, parent_dn
    assert _first_rdn("CN=jdoe,OU=Users,DC=example,DC=local") == "CN=jdoe"
    # An escaped comma is part of the RDN, not a separator.
    assert _first_rdn("CN=Doe\\, John,OU=Users,DC=example,DC=local") == \
        "CN=Doe\\, John"
    # An escaped backslash before a comma: the comma IS a separator.
    assert _first_rdn("CN=Foo\\\\,OU=Users,DC=example,DC=local") == \
        "CN=Foo\\\\"
    assert _first_rdn("CN=single") == "CN=single"
    assert _first_rdn("") == ""
    assert parent_dn("CN=jdoe,OU=Users,DC=example,DC=local") == \
        "OU=Users,DC=example,DC=local"
    assert parent_dn("CN=Doe\\, John,OU=Users,DC=example,DC=local") == \
        "OU=Users,DC=example,DC=local"
    assert parent_dn("DC=example,DC=local") == "DC=local"
    assert parent_dn("CN=single") == ""
    assert parent_dn("") == ""


def test_move_object_moves_user_to_new_parent(client):
    """move_object issues a ModifyDN with the same RDN and the new superior."""
    old_dn = "CN=jdoe,OU=Users," + DOMAIN_DN
    new_dn = client.move_object(old_dn, "OU=IT," + DOMAIN_DN)
    assert new_dn == "CN=jdoe,OU=IT," + DOMAIN_DN
    # The entry is at the new DN and gone from the old one.
    assert client.get_object(new_dn)["sam"] == "jdoe"
    with pytest.raises(ADError):
        client.get_object(old_dn)


def test_move_object_same_parent_is_rejected(client):
    """Moving to the object's current parent is a no-op, rejected up front."""
    dn = "CN=jdoe,OU=Users," + DOMAIN_DN
    with pytest.raises(ADError, match="already in"):
        client.move_object(dn, "OU=Users," + DOMAIN_DN)
    # Case-insensitive: the same parent in different case is the same parent.
    with pytest.raises(ADError, match="already in"):
        client.move_object(dn, "ou=users,dc=example,dc=local")
    # The entry is untouched.
    assert client.get_object(dn)["sam"] == "jdoe"


def test_move_object_missing_object_raises(client):
    with pytest.raises(ADError):
        client.move_object("CN=ghost,OU=Users," + DOMAIN_DN,
                           "OU=IT," + DOMAIN_DN)


def test_move_object_preserves_rdn_with_escaped_comma(client):
    """A display name containing a comma keeps its escaped RDN on move."""
    dn = "CN=Doe\\, John,OU=Users," + DOMAIN_DN
    client.conn.strategy.add_entry(
        dn, {"objectClass": ["top", "person", "organizationalUser", "user"],
             "sAMAccountName": "doej", "name": "Doe, John"})
    new_dn = client.move_object(dn, "OU=IT," + DOMAIN_DN)
    assert new_dn == "CN=Doe\\, John,OU=IT," + DOMAIN_DN
    assert client.get_object(new_dn)["sam"] == "doej"
    with pytest.raises(ADError):
        client.get_object(dn)


def test_display_value_hex_for_binary():
    from msat.ldap_client import _display_value
    assert _display_value(bytes(range(16))) == (
        "000102030405060708090a0b0c0d0e0f", True)
    assert _display_value(b"abc") == ("abc", False)
    assert _display_value("plain") == ("plain", False)


def test_display_value_datetime_is_not_iterable():
    """ldap3 returns datetime objects for datetime-valued attributes.

    Regression test (v1.4): _display_value set text = value for a
    non-bytes value and then iterated it, raising TypeError:
    'datetime.datetime' object is not iterable, which crashed the
    Properties dialog on any user with whenCreated/whenChanged.
    """
    import datetime

    from msat.ldap_client import _display_value
    text, is_binary = _display_value(
        datetime.datetime(2024, 1, 15, 10, 30, 0))
    assert isinstance(text, str)
    assert "2024-01-15" in text
    assert is_binary is False


def test_get_object_attributes_with_datetime(client, monkeypatch):
    """get_object_attributes handles a datetime-valued attribute."""
    import datetime

    dn = "CN=jdoe,OU=Users," + DOMAIN_DN
    when = datetime.datetime(2024, 1, 15, 10, 30, 0)
    monkeypatch.setattr(client, "_search", lambda *a, **k: [{
        "dn": dn,
        "attributes": {"displayName": ["John Doe"],
                       "whenCreated": [when],
                       "whenChanged": [when]}}])
    attrs = client.get_object_attributes(dn)
    assert attrs["whenCreated"]["values"] == [str(when)]
    assert attrs["whenCreated"]["binary"] is False
    assert attrs["whenChanged"]["values"] == [str(when)]
    # Datetime values are plain display strings: every value is a str.
    for info in attrs.values():
        assert all(isinstance(v, str) for v in info["values"])


def test_get_object_attributes(client):
    attrs = client.get_object_attributes("CN=jdoe,OU=Users," + DOMAIN_DN)
    assert attrs["displayName"]["values"] == ["John Doe"]
    assert attrs["displayName"]["binary"] is False
    assert attrs["mail"]["values"] == ["jdoe@example.local"]
    assert attrs["proxyAddresses"]["values"] == [
        "SMTP:jdoe@example.local", "smtp:jdoe@mail.example.local"]
    # objectGUID is binary: shown as hex, flagged read-only.
    assert attrs["objectGUID"]["binary"] is True
    assert attrs["objectGUID"]["values"] == [
        "000102030405060708090a0b0c0d0e0f"]


def test_modify_object_replace_delete_create(client):
    dn = "CN=jdoe,OU=Users," + DOMAIN_DN
    client.modify_object(dn, {"title": ["Senior Analyst"],
                              "description": None,
                              "telephoneNumber": ["555-1234"]})
    attrs = client.get_object_attributes(dn)
    assert attrs["title"]["values"] == ["Senior Analyst"]
    assert "description" not in attrs  # DELETE removed it entirely
    assert attrs["telephoneNumber"]["values"] == ["555-1234"]
    # An empty change dict sends nothing and raises nothing.
    client.modify_object(dn, {})


# -- sites / subnets / trusts -----------------------------------------------------

def test_list_sites_and_subnets(client, monkeypatch):
    # The Configuration partition reads use the cached rootDSE; point
    # the client at the mock's configuration DN directly.
    monkeypatch.setattr(client, "_root_dse",
                        {"configurationNamingContext": CONFIG_DN})
    sites = client.list_sites()
    assert [s["name"] for s in sites] == ["Site1"]
    subnets = client.list_subnets()
    assert [s["name"] for s in subnets] == ["192.168.1.0/24"]
    assert subnets[0]["site"] == "CN=Site1,CN=Sites," + CONFIG_DN


def test_list_trusted_domains(client):
    trusts = client.list_trusted_domains()
    assert len(trusts) == 1
    assert trusts[0]["name"] == "TRUSTED"
    assert trusts[0]["direction"] == "Bidirectional"
    assert trusts[0]["trust_type"] == 2


def test_resolve_members(client, monkeypatch):
    """resolve_members maps DNs to display info in order, one search.

    Unresolvable DNs fall back to their RDN so the UI can still list
    them instead of dropping them silently.
    """
    jdoe_dn = "CN=jdoe,OU=Users," + DOMAIN_DN
    admins_dn = "CN=Admins,OU=IT," + DOMAIN_DN
    ghost_dn = "CN=Ghost,OU=Users," + DOMAIN_DN
    calls = []

    def fake_search(base_dn, search_filter, attributes, scope=None):
        calls.append((base_dn, search_filter))
        return [
            {"dn": jdoe_dn, "attributes": {
                "objectClass": ["top", "person", "organizationalUser", "user"],
                "name": ["John Doe"], "sAMAccountName": ["jdoe"],
                "displayName": ["John Doe"], "userAccountControl": ["512"],
                "lockoutTime": ["0"]}},
            {"dn": admins_dn, "attributes": {
                "objectClass": ["top", "group"],
                "name": ["Admins"], "sAMAccountName": ["Admins"],
                "groupType": ["-2147483646"]}},
        ]

    monkeypatch.setattr(client, "_search", fake_search)
    resolved = client.resolve_members([jdoe_dn, admins_dn, ghost_dn])
    assert len(resolved) == 3  # order preserved, nothing dropped
    assert resolved[0]["name"] == "John Doe"
    assert resolved[0]["sam"] == "jdoe"
    assert resolved[0]["type"] == "user"
    assert resolved[1]["name"] == "Admins"
    assert resolved[1]["type"] == "group"
    # Ghost cannot be resolved: RDN fallback, empty type.
    assert resolved[2]["name"] == "Ghost"
    assert resolved[2]["type"] == ""
    assert resolved[2]["dn"] == ghost_dn
    # A single search over the domain, naming each DN once.
    assert len(calls) == 1
    base, search_filter = calls[0]
    assert base == DOMAIN_DN
    assert "distinguishedName=" + jdoe_dn in search_filter
    assert "distinguishedName=" + admins_dn in search_filter
    assert "distinguishedName=" + ghost_dn in search_filter
    assert client.resolve_members([]) == []


# -- functional level names ----------------------------------------------

from msat.ldap_client import format_functional_level  # noqa: E402


def test_format_functional_level():
    assert format_functional_level(0) == "Windows 2000 (0)"
    assert format_functional_level("2") == "Windows Server 2003 (2)"
    assert format_functional_level(6) == "Windows Server 2012 R2 (6)"
    assert format_functional_level("7") == "Windows Server 2016 (7)"
    assert format_functional_level(10) == "Windows Server 2025 (10)"
    # 8 and 9 do not exist (no 2019/2022 level) and a future
    # level must come back raw, never as a guessed name.
    assert format_functional_level(8) == "8"
    assert format_functional_level(9) == "9"
    assert format_functional_level(11) == "11"
    assert format_functional_level("n/a") == "n/a"
    assert format_functional_level(None) == ""
