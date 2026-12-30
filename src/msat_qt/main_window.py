"""MSAT Qt front end — main window.

Tabs: AD Users & Computers, DHCP, DNS, Directory Info — the full
feature set of the Tk app (``msat.app``), ported to PySide6. One
global connection serves every tab: the connection bar collects
server / domain / username / password once, the password is held
in a single :class:`~msat.credentials.CredentialStore` (memory
only) and wiped on Disconnect and on exit.

All directory/DHCP/DNS work goes through the existing, unchanged
``msat`` backend (ADClient, DHCPManager, DNSManager, WinRMClient,
role detection, settings, updater). Backend calls are synchronous
on the UI thread, the same model as the Tk app — ldap3 is not
thread-safe in this codebase.
"""

import re

from PySide6.QtCore import QEvent, QSettings, QSignalBlocker, Qt, QTimer
from PySide6.QtGui import QAction, QActionGroup
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QComboBox, QHBoxLayout,
    QHeaderView, QLabel, QLineEdit, QMainWindow, QMenu, QMessageBox,
    QPushButton, QSizePolicy, QSplitter, QTableWidget,
    QTableWidgetItem, QTabWidget, QTextEdit, QTreeWidget,
    QTreeWidgetItem, QVBoxLayout, QWidget,
)

from msat import updater
from msat.constants import (
    APP_TITLE, APP_VERSION, DEFAULT_LDAPS_PORT, DEFAULT_WINRM_PORT,
    IDLE_DISCONNECT_MS,
)
from msat.credentials import CredentialStore
from msat.dhcp import DHCPManager
from msat.dns import DNSManager
from msat.ldap_client import (
    ADClient, ADConnectionLostError, ADInvalidCredentialsError,
    format_functional_level, parent_dn,
)
from msat.settings import load_settings, save_settings
from msat.winrm_client import WinRMClient, detect_server_roles

from . import dialogs
from .dialogs import (
    AddRecordDialog, AddReservationDialog, AddToGroupDialog,
    EditRecordDialog, EditReservationDialog, GroupPropertiesDialog,
    MoveObjectDialog, NewComputerDialog, NewGroupDialog, NewUserDialog,
    ResetPasswordDialog, SettingsDialog, UpdateDialog,
    UserPropertiesDialog,
)

CONTAINER_TYPES = ("ou", "container", "domain")
SEARCH_DEBOUNCE_MS = 150

# Subtle amber for important status-bar messages (light theme
# values; the text colour keeps it readable on a dark bar too).
IMPORTANT_STYLE = "background-color: #fff3cd; color: #664d03;"

# Light-appearance polish (Michael's live-test note): with the
# native style alone, light mode renders tables cold and stark —
# full black gridlines, pure-black text — and disabled input
# borders all but vanish, while dark mode looks polished. This
# small stylesheet is applied ONLY when the effective appearance
# is light: hairline gridlines, a soft near-black text colour,
# gentle row alternation and header, a macOS-blue selection, an
# explicit normal font weight (digits were rendering visibly
# heavier than letters), and a defined border on line edits,
# darker when disabled. Dark mode keeps the pure native look —
# no stylesheet at all.
LIGHT_MODE_QSS = """
QTableWidget {
    background: #ffffff;
    alternate-background-color: #f5f5f7;
    gridline-color: #dcdce0;
    color: #1d1d1f;
    font-weight: normal;
    selection-background-color: #0a84ff;
    selection-color: #ffffff;
}
QHeaderView::section {
    background: #f0f0f2;
    color: #1d1d1f;
    font-weight: normal;
    border: none;
    border-right: 1px solid #e0e0e3;
    border-bottom: 1px solid #cfcfd4;
    padding: 4px 6px;
}
QLineEdit {
    border: 1px solid #b9b9be;
    border-radius: 5px;
    padding: 2px 6px;
}
QLineEdit:disabled {
    border: 1px solid #9d9da3;
    background: #eeeef1;
    color: #6e6e73;
}
"""


def _dn_label(dn):
    """'OU=IT,DC=example,DC=local' -> 'IT'; 'DC=example,DC=local' -> 'example'."""
    if not dn:
        return ""
    first = dn.split(",", 1)[0]
    if "=" in first:
        return first.split("=", 1)[1].replace("\\,", ",")
    return first


def _dn_key(dn):
    """Comparison key for DNs: case-insensitive, and tolerant of
    spacing differences after commas (the same object can come
    back from a search and a container listing with cosmetically
    different DN strings)."""
    parts = [p.strip() for p in (dn or "").split(",")]
    return ",".join(parts).lower()


def _make_table(columns):
    """A read-only, row-selecting table with the given headers."""
    table = QTableWidget(0, len(columns))
    table.setHorizontalHeaderLabels(list(columns))
    table.setSelectionBehavior(
        QAbstractItemView.SelectionBehavior.SelectRows)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.setAlternatingRowColors(True)
    table.verticalHeader().setVisible(False)
    table.horizontalHeader().setStretchLastSection(True)
    return table


def _fill_table(table, rows, columns):
    """Fill a table from a list of dicts (keys = column names).

    Returns the row dicts in display order (the same list — the
    caller keeps it as the selection mapping).
    """
    table.setRowCount(0)
    for row in rows:
        r = table.rowCount()
        table.insertRow(r)
        for c, col in enumerate(columns):
            value = row.get(col, "")
            table.setItem(r, c, QTableWidgetItem(
                "" if value is None else str(value)))
    return rows


def _empty_table(table):
    """Empty a table that will STAY empty (a disconnect clear).

    The current cell and selection are dropped first, signal-
    blocked: on macOS, emptying a table that still has a current
    cell makes Qt's accessibility bridge ask the empty model for
    that cell — 'Cell requested for row 0 is out of bounds for
    table with 0 rows' on the console when Disconnect clears the
    tabs (Michael's live-test report).
    """
    with QSignalBlocker(table):
        table.clearSelection()
        table.setCurrentItem(None)
    table.setRowCount(0)


_NATURAL_SPLIT = re.compile(r"(\d+)")


def _natural_key(value):
    """Sort key for table columns: case-insensitive, with runs of
    digits compared as numbers — 'host9' sorts before 'host10',
    and 192.168.0.9 before 192.168.0.100 (the DHCP tables are
    mostly IP addresses, where a plain text sort puts .100
    before .99)."""
    text = "" if value is None else str(value)
    return tuple(
        (0, int(part)) if part.isdigit() else (1, part.casefold())
        for part in _NATURAL_SPLIT.split(text))


def _filter_rows(rows, columns, search_text):
    """Rows whose any displayed value contains the search text."""
    needle = (search_text or "").strip().lower()
    if not needle:
        return list(rows)
    out = []
    for row in rows:
        values = [row.get(col, "") for col in columns]
        if any(needle in str(v).lower() for v in values):
            out.append(row)
    return out


class _SearchRow(QWidget):
    """A 'Search:' label + debounced entry with a clear button."""

    def __init__(self, parent, on_change):
        super().__init__(parent)
        # One line tall, always: without this, a QVBoxLayout can
        # hand the row a share of the tab's surplus height (the
        # DNS/Info spreading bug Michael hit on his Mac).
        self.setSizePolicy(QSizePolicy.Policy.Preferred,
                           QSizePolicy.Policy.Fixed)
        self._on_change = on_change
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(QLabel("Search:"))
        self.entry = QLineEdit()
        self.entry.setClearButtonEnabled(True)
        self.entry.textChanged.connect(self._on_text_changed)
        layout.addWidget(self.entry)
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.setInterval(SEARCH_DEBOUNCE_MS)
        self._timer.timeout.connect(self._fire)

    def _on_text_changed(self, _text):
        self._timer.start()

    def _fire(self):
        self._on_change()

    def text(self):
        return self.entry.text()

    def clear(self):
        self._timer.stop()
        with QSignalBlocker(self.entry):
            self.entry.clear()

    def set_enabled(self, enabled):
        self.entry.setEnabled(enabled)


class QtMainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(APP_TITLE + " — Qt")
        self.resize(1280, 800)
        self.setMinimumSize(1200, 650)

        self.creds = CredentialStore()
        self.settings = load_settings()

        self.ad_client = None   # ADClient (LDAPS) — AD + Info tabs
        self.dhcp = None        # DHCPManager (WinRM) — server may differ
        self.dns = None         # DNSManager (WinRM, connected server)
        self._dhcp_server = None

        # Role detection state, per connection (cleared on
        # disconnect, re-run on every connect).
        self._roles = {}            # server -> {"DNS": bool, "DHCP": bool}
        self._roles_available = True
        self._dns_enabled = True
        self._dhcp_enabled = True
        self._dhcp_candidates = []
        self._role_notes = {}       # "dns"/"dhcp" -> why the tab is gated
        # Column sorting: table key -> [column index, ascending].
        # Tables always display in this order (default: first
        # column, A-Z); clicking a header flips or changes it.
        self._sort = {}

        self._build_menu()
        self._build_connection_bar()
        self._build_tabs()
        self.statusBar().showMessage("Ready.")
        # Launch focus goes to Username — the first thing typed
        # on every launch (Michael's live-test note: it was
        # landing on the Server combo instead).
        self.username_edit.setFocus()

        # Idle disconnect: any key press or mouse click anywhere in
        # the app resets the timer (installed on the application).
        self._idle_interval_ms = IDLE_DISCONNECT_MS
        self._idle_timer = QTimer(self)
        self._idle_timer.setSingleShot(True)
        self._idle_timer.timeout.connect(self._on_idle_timeout)
        app = self._qapp()
        if app is not None:
            app.installEventFilter(self)
            # In System appearance, follow the OS if it flips
            # between light and dark while the app is running.
            hints = app.styleHints()
            if hasattr(hints, "colorSchemeChanged"):
                hints.colorSchemeChanged.connect(
                    self._on_system_scheme_changed)

        self._set_connected(False)

        # Deferred update check: the window appears first, then the
        # check runs. Silent unless a newer release exists. Kept so
        # any check (and close) can cancel it.
        self._startup_check_timer = QTimer(self)
        self._startup_check_timer.setSingleShot(True)
        self._startup_check_timer.timeout.connect(
            self._startup_update_check)
        self._startup_check_timer.start(2000)

    @staticmethod
    def _qapp():
        from PySide6.QtWidgets import QApplication
        return QApplication.instance()

    # -- menu bar / updates ---------------------------------------------

    APPEARANCE_KEY = "appearance"
    APPEARANCES = (("system", "System"), ("light", "Light"),
                   ("dark", "Dark"))

    @staticmethod
    def saved_appearance():
        """The persisted appearance choice: system / light / dark."""
        value = QSettings("MSAT", "MSAT").value(
            QtMainWindow.APPEARANCE_KEY, "system")
        return value if value in ("system", "light", "dark") \
            else "system"

    @staticmethod
    def apply_appearance(name):
        """Apply an appearance choice to the running app.

        "system" clears the override so the app follows the OS;
        light/dark set Qt's color scheme, which the native macOS
        style honors for windows and controls alike. When the
        EFFECTIVE appearance is light, a small polish stylesheet
        is applied as well (see LIGHT_MODE_QSS); dark and
        dark-system run with no stylesheet.
        """
        app = QApplication.instance()
        if app is None:
            return
        schemes = {"light": Qt.ColorScheme.Light,
                   "dark": Qt.ColorScheme.Dark}
        hints = app.styleHints()
        if name in schemes:
            hints.setColorScheme(schemes[name])
            effective = schemes[name]
        else:
            hints.setColorScheme(Qt.ColorScheme.Unknown)
            # The platform reports the scheme the OS is using.
            effective = hints.colorScheme()
        app.setStyleSheet(
            LIGHT_MODE_QSS if effective == Qt.ColorScheme.Light
            else "")

    def _build_menu(self):
        """Menu bar: View (appearance) and Help (update check)."""
        view_menu = self.menuBar().addMenu("View")
        appearance_menu = view_menu.addMenu("Appearance")
        self._appearance_actions = {}
        group = QActionGroup(self)
        group.setExclusive(True)
        current = self.saved_appearance()
        for name, label in self.APPEARANCES:
            action = QAction(label, self)
            action.setCheckable(True)
            action.setChecked(current == name)
            action.triggered.connect(
                lambda _checked=False, n=name: self._set_appearance(n))
            group.addAction(action)
            appearance_menu.addAction(action)
            self._appearance_actions[name] = action
        help_menu = self.menuBar().addMenu("Help")
        help_menu.addAction("Check for Updates…",
                            self._manual_update_check)

    def _set_appearance(self, name):
        QSettings("MSAT", "MSAT").setValue(self.APPEARANCE_KEY, name)
        action = self._appearance_actions.get(name)
        if action is not None and not action.isChecked():
            # Keep the menu's check mark on the active choice even
            # when the change did not come from the menu itself.
            action.setChecked(True)
        self.apply_appearance(name)
        self.set_status("Appearance: {}.".format(name.capitalize()))

    def _on_system_scheme_changed(self, _scheme):
        """The OS flipped light/dark: in System appearance,
        re-apply so the light polish stylesheet follows."""
        if self.saved_appearance() == "system":
            self.apply_appearance("system")

    def _cancel_startup_check(self):
        if getattr(self, "_startup_check_timer", None) is not None:
            self._startup_check_timer.stop()

    def _startup_update_check(self):
        """Automatic check shortly after launch (silent unless an
        update is found)."""
        self._check_for_updates(manual=False)

    def _manual_update_check(self):
        """Help → Check for Updates… — always says what it found."""
        self._check_for_updates(manual=True)

    def _check_for_updates(self, manual=False):
        """Check GitHub Releases for a newer MSAT version.

        Automatic checks are completely silent unless a newer
        release is found. A manual check always reports. One short
        synchronous request on the UI thread — no background threads.
        """
        self._cancel_startup_check()
        release = updater.get_latest_release()
        if release is None:
            if manual:
                QMessageBox.information(
                    self, "Check for Updates",
                    "Could not reach GitHub to check for updates.\n"
                    "Check your connection and try again.")
            return
        if not updater.is_newer(release["tag"], APP_VERSION):
            if manual:
                QMessageBox.information(
                    self, "Check for Updates",
                    "You have the latest version (v{}).".format(
                        APP_VERSION))
            return
        dlg = UpdateDialog(self, release, APP_VERSION)
        dlg.exec()

    # -- layout -----------------------------------------------------------

    def _build_connection_bar(self):
        bar = QWidget()
        layout = QHBoxLayout(bar)
        layout.setContentsMargins(8, 6, 8, 6)

        layout.addWidget(QLabel("Server:"))
        self.server_combo = QComboBox()
        self.server_combo.setEditable(True)
        self.server_combo.addItems(self.settings["servers"])
        self.server_combo.setCurrentText(self.settings["default_server"])
        self.server_combo.setMinimumWidth(140)
        layout.addWidget(self.server_combo)

        layout.addWidget(QLabel("Domain:"))
        self.domain_edit = QLineEdit(self.settings["domain"])
        self.domain_edit.setMinimumWidth(130)
        layout.addWidget(self.domain_edit)

        layout.addWidget(QLabel("Username:"))
        self.username_edit = QLineEdit()
        self.username_edit.setMinimumWidth(120)
        layout.addWidget(self.username_edit)

        layout.addWidget(QLabel("Password:"))
        self.password_edit = QLineEdit()
        self.password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_edit.setMinimumWidth(120)
        self.password_edit.returnPressed.connect(self._on_password_return)
        layout.addWidget(self.password_edit)

        self.connect_btn = QPushButton("Connect")
        self.connect_btn.setDefault(True)
        self.connect_btn.clicked.connect(self._connect)
        layout.addWidget(self.connect_btn)

        self.disconnect_btn = QPushButton("Disconnect")
        self.disconnect_btn.clicked.connect(self._disconnect)
        layout.addWidget(self.disconnect_btn)

        self.settings_btn = QPushButton("Settings…")
        self.settings_btn.clicked.connect(self._open_settings)
        layout.addWidget(self.settings_btn)

        self.conn_status = QLabel("Not connected")
        layout.addWidget(self.conn_status)
        layout.addStretch()

        central = QWidget()
        central_layout = QVBoxLayout(central)
        central_layout.setContentsMargins(0, 0, 0, 0)
        central_layout.setSpacing(0)
        central_layout.addWidget(bar)
        self._central_layout = central_layout
        self.setCentralWidget(central)

    def _build_tabs(self):
        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_ad_tab(), "AD Users && Computers")
        self.tabs.addTab(self._build_dhcp_tab(), "DHCP")
        self.tabs.addTab(self._build_dns_tab(), "DNS")
        self.tabs.addTab(self._build_info_tab(), "Directory Info")
        self._central_layout.addWidget(self.tabs)

    # -- status -------------------------------------------------------------

    def set_status(self, message, important=False):
        """Set the status bar text; ``important`` highlights the bar
        with a subtle amber background."""
        bar = self.statusBar()
        bar.setStyleSheet(IMPORTANT_STYLE if important else "")
        bar.showMessage(message)

    def _error(self, exc):
        """Report an operation failure.

        A dead LDAP connection is not just an error to report: the
        session is over, so return to the login-ready state and say
        so plainly, instead of leaving the app looking connected.
        """
        if isinstance(exc, ADConnectionLostError) \
                and self.ad_client is not None:
            self._ad_connection_lost()
            return
        QMessageBox.critical(self, "Error", str(exc))
        self.set_status("Error: {}".format(exc))

    def _ad_connection_lost(self):
        """The DC closed the LDAP connection: disconnect and clear
        every tab, with the notice in the highlighted status bar —
        no modal popup."""
        self._disconnect()
        self.set_status(
            "Connection to the domain controller was closed. "
            "Please reconnect.", important=True)
        self.password_edit.setFocus()

    # -- connection -----------------------------------------------------------

    def _on_password_return(self):
        """Enter in the password field acts like clicking Connect."""
        if self.ad_client is not None:
            return
        self._connect()

    def _connect(self):
        if self.ad_client is not None:
            return
        server = self.server_combo.currentText().strip()
        domain = self.domain_edit.text().strip() or self.settings["domain"]
        username = self.username_edit.text().strip()
        password = self.password_edit.text()
        if not server or not username or not password:
            QMessageBox.warning(
                self, "Missing value",
                "Server, username and password are required.")
            return
        self.creds.set(server, domain, username, password,
                       DEFAULT_LDAPS_PORT)
        # The LDAP bind is the credential check, and a search right
        # after it proves the credentials are actually usable.
        # Validate up front; a failure aborts the connect before
        # anything is marked connected.
        client = ADClient(server=server, domain=domain,
                          username=username, password=password,
                          port=DEFAULT_LDAPS_PORT)
        try:
            client.connect()
            client.validate_connection()
        except ADInvalidCredentialsError:
            self._fail_connect(
                "Invalid credentials",
                "Invalid credentials — the username or password is "
                "incorrect. Check your credentials and try again.",
                "Connection failed: invalid credentials",
                select_password=True)
            return
        except Exception as exc:  # noqa: BLE001 - shown to the user
            self._fail_connect("Connection failed", str(exc),
                               "Connection failed")
            return
        self.ad_client = client
        # WinRM managers share the global credentials. Their
        # sessions are lazy — nothing goes on the wire until the
        # first command runs.
        self.dns = DNSManager(WinRMClient(host=server, username=username,
                                          password=password,
                                          port=DEFAULT_WINRM_PORT))
        self.dhcp = None
        self._dhcp_server = None
        # Role detection: gate the DNS/DHCP tabs on the roles
        # actually installed. AD and Directory Info are always
        # enabled (a successful LDAP bind means AD DS is present).
        self._roles = {}
        self._roles_available = True
        self._dns_enabled = True
        self._dhcp_enabled = True
        self._dhcp_candidates = []
        self._role_notes = {}
        roles = self._detect_roles(server)
        if roles is None:
            # Detection itself failed (WinRM down, auth, timeout).
            # Do NOT break the connection and do NOT disable tabs:
            # fall back to all tabs enabled, DHCP targeting the
            # connected server, and say so in the status bar.
            self._roles_available = False
            self._dhcp_candidates = [server]
            with QSignalBlocker(self.dhcp_server_combo):
                self.dhcp_server_combo.setCurrentText(server)
        else:
            self._dns_enabled = roles["DNS"]
            if not roles["DNS"]:
                self._role_notes["dns"] = (
                    "DNS Server role is not installed on {} — "
                    "DNS tab disabled.".format(server))
            self._discover_dhcp()
        self._sync_dhcp_server_row()
        self._set_connected(True)
        # Populate the AD tree root (children load when expanded)
        # and show the root container's objects.
        root_dn = client.get_default_naming_context()
        self._root_dn = root_dn
        self._ad_current_dn = root_dn
        self._build_tree_root(domain)
        # Load the enabled tabs' data. A tab that fails here must
        # NOT pop a modal dialog — the AD connection itself is fine,
        # and the failure is reported in the status bar instead.
        loads = []
        if self._dhcp_enabled:
            loads.append(("DHCP", self._dhcp_refresh(quiet=True)))
        if self._dns_enabled:
            loads.append(("DNS", self._dns_refresh(quiet=True)))
        loads.append(("Directory Info", self._info_refresh(quiet=True)))
        failures = []
        for label, result in loads:
            if result is not True:
                failures.append("{}: {}".format(label, result))
        enabled = ["AD", "Directory Info"]
        if self._dns_enabled:
            enabled.append("DNS")
        if self._dhcp_enabled:
            enabled.append("DHCP")
        status = "Connected to {} ({}).".format(server, ", ".join(enabled))
        if not self._roles_available:
            status += " Role detection unavailable — tabs enabled."
        for note in self._role_notes.values():
            status += " " + note
        if failures:
            status += " Some tabs failed to load — " + \
                      "; ".join(failures) + \
                      ". Use the tab's Refresh to retry."
        self.set_status(status)

    def _fail_connect(self, title, message, status_message,
                      select_password=False):
        """Leave the app cleanly disconnected and say why.

        With ``select_password`` (a wrong-password failure), the
        password text is left in place but fully selected, with
        focus in the field — in Qt that is just setFocus +
        selectAll, and it sticks.
        """
        self.creds.clear()
        self.ad_client = None
        self.dns = None
        self.dhcp = None
        self._dhcp_server = None
        self._clear_ad_views()
        self._set_connected(False)
        self.conn_status.setText(status_message)
        self.set_status(status_message)
        QMessageBox.critical(self, title, message)
        if select_password:
            self.password_edit.setFocus()
            self.password_edit.selectAll()

    def _disconnect(self):
        """Disconnect and clear every tab (the Tk app's
        _global_disconnect). Safe to call when already disconnected."""
        if self.ad_client is not None:
            self.ad_client.disconnect()
            self.ad_client = None
        self.dhcp = None
        self._dhcp_server = None
        self.dns = None
        self.creds.clear()
        # Wipe the password from the UI as well as the store.
        self.password_edit.clear()
        # Role detection is per-connection: forget it all.
        self._roles = {}
        self._roles_available = True
        self._dns_enabled = True
        self._dhcp_enabled = True
        self._dhcp_candidates = []
        self._role_notes = {}
        self._set_connected(False)
        self._clear_ad_views()
        self._dhcp_search.clear()
        _empty_table(self.dhcp_scopes)
        _empty_table(self.dhcp_leases)
        _empty_table(self.dhcp_reservations)
        self._dhcp_current_scope = None
        self._dhcp_scopes_rows = []
        self._dhcp_leases_rows = []
        self._dhcp_reservations_rows = []
        self._dhcp_display = {"scopes": [], "leases": [], "reservations": []}
        self._dns_search.clear()
        _empty_table(self.dns_zones)
        _empty_table(self.dns_records)
        self._dns_current_zone = None
        self._dns_zones_rows = []
        self._dns_records_rows = []
        self._dns_display = {"zones": [], "records": []}
        self.info_text.clear()
        self.info_sites.clear()
        _empty_table(self.info_trusts)
        self._sync_dhcp_server_row()
        self.set_status("Disconnected.")

    def _clear_ad_views(self):
        self.ad_tree.clear()
        _empty_table(self.ad_table)
        self._root_dn = None
        self._ad_current_dn = None
        self._ad_rows = []
        self._ad_display = []
        self._ad_search_results = None
        self._just_navigated_dn = None
        self.ad_search.clear()

    def _set_connected(self, connected):
        """Enable/disable the global bar and every tab's toolbar."""
        for widget in (self.server_combo, self.domain_edit,
                       self.username_edit, self.password_edit):
            widget.setEnabled(not connected)
        self.connect_btn.setEnabled(not connected)
        self.disconnect_btn.setEnabled(connected)
        self.conn_status.setText(
            "Connected to {}".format(
                self.server_combo.currentText().strip())
            if connected else "Not connected")
        for btn in (self._ad_plain_buttons + self.dhcp_toolbar_buttons +
                    self.dns_toolbar_buttons + [self.info_refresh_btn]):
            btn.setEnabled(connected)
        for search in (self.ad_search, self._dhcp_search, self._dns_search):
            search.set_enabled(connected)
        # Role gating overrides the plain connected/disconnected
        # state: a tab whose role is missing stays gated even though
        # the app is connected.
        self._apply_role_gating()
        self._ad_update_action_buttons()
        # Idle disconnect: arm the timer on connect, cancel it on
        # disconnect.
        if connected:
            self._reset_idle_timer()
        else:
            self._idle_timer.stop()

    def closeEvent(self, event):  # noqa: N802 - Qt naming
        self._cancel_startup_check()
        self._idle_timer.stop()
        if self.ad_client is not None:
            self.ad_client.disconnect()
        self.creds.clear()
        super().closeEvent(event)

    # -- settings -------------------------------------------------------------

    def _open_settings(self):
        """Edit the connection defaults (domain, servers).

        Saves to ``~/.msat/settings.json`` (never credentials), then
        refreshes the connection bar and the DHCP tab. Blocked while
        connected.
        """
        if self.ad_client is not None:
            QMessageBox.information(
                self, "Settings",
                "Disconnect first, then change Settings.")
            return
        dlg = SettingsDialog(self, self.settings)
        dlg.exec()
        if dlg.result is None:
            return
        self.settings = save_settings(dlg.result)
        self._apply_settings_to_bar()
        self._update_dhcp_labels()
        self.set_status("Settings saved to ~/.msat/settings.json.")

    def _apply_settings_to_bar(self):
        """Refresh the connection bar from the current settings."""
        with QSignalBlocker(self.server_combo):
            self.server_combo.clear()
            self.server_combo.addItems(self.settings["servers"])
            self.server_combo.setCurrentText(
                self.settings["default_server"])
        self.domain_edit.setText(self.settings["domain"])

    # -- idle disconnect ---------------------------------------------------------

    def eventFilter(self, obj, event):  # noqa: N802 - Qt naming
        """Any key press or mouse click resets the idle timer."""
        if event.type() in (QEvent.Type.KeyPress,
                            QEvent.Type.MouseButtonPress):
            self._reset_idle_timer()
        return super().eventFilter(obj, event)

    def _reset_idle_timer(self):
        """(Re)arm the idle-disconnect timer. Only while connected."""
        self._idle_timer.stop()
        if self.ad_client is not None:
            self._idle_timer.start(self._idle_interval_ms)

    def _on_idle_timeout(self):
        """No user activity for the idle interval: disconnect and
        clear every tab, exactly like clicking Disconnect. The
        notice is the highlighted status bar, and the focus lands
        in the password field for a quick reconnect."""
        if self.ad_client is None:
            return
        self._disconnect()
        self.set_status(
            "Disconnected after {} minutes without activity. "
            "Please reconnect.".format(self._idle_interval_ms // 60000),
            important=True)
        self.password_edit.setFocus()

    # -- role detection and tab gating -------------------------------------------

    def _detect_roles(self, server, refresh=False):
        """Detect the DNS/DHCP roles on one server (cached per connection).

        Returns ``{"DNS": bool, "DHCP": bool}``, or None when
        detection fails on that server. A None here never raises —
        the caller decides the fallback. ``refresh=True`` re-probes
        instead of using the cached result.
        """
        if not refresh and server in self._roles:
            return self._roles[server]
        client = WinRMClient(host=server, username=self.creds.username,
                             password=self.creds.password,
                             port=DEFAULT_WINRM_PORT)
        try:
            roles = detect_server_roles(client)
        except Exception:  # noqa: BLE001 - detection failure is a fallback
            return None
        self._roles[server] = roles
        return roles

    def _discover_dhcp(self, refresh=False):
        """Find the servers with the DHCP role, connected server first.

        Sets ``_dhcp_candidates``, ``_dhcp_enabled`` and the DHCP
        role note. Returns True when at least one server has the
        DHCP role. Fast path: when the connected server itself has
        the DHCP role, it IS the DHCP server, so probing the other
        configured servers is skipped (they would never be shown in
        the picker anyway, and an offline one would stall the UI).
        """
        server = self.server_combo.currentText().strip()
        roles = self._detect_roles(server, refresh=refresh)
        if roles is not None and roles["DHCP"]:
            self._dhcp_candidates = [server]
            self._dhcp_enabled = True
            self._role_notes.pop("dhcp", None)
            with QSignalBlocker(self.dhcp_server_combo):
                self.dhcp_server_combo.setCurrentText(server)
            return True
        ordered = [s for s in self.settings["servers"] if s != server]
        candidates = []
        for cand in ordered:
            roles = self._detect_roles(cand, refresh=refresh)
            if roles is not None and roles["DHCP"]:
                candidates.append(cand)
        self._dhcp_candidates = candidates
        if candidates:
            self._dhcp_enabled = True
            self._role_notes.pop("dhcp", None)
            chosen = server if server in candidates else candidates[0]
            with QSignalBlocker(self.dhcp_server_combo):
                self.dhcp_server_combo.setCurrentText(chosen)
            return True
        self._dhcp_enabled = False
        self._role_notes["dhcp"] = (
            "DHCP Server role is not installed on any configured "
            "server — DHCP tab disabled.")
        return False

    def _apply_role_gating(self):
        """Enable/disable the DNS and DHCP tabs from role detection.

        AD and Directory Info are always enabled (LDAP). A tab whose
        role is missing has its tools disabled and shows a note
        naming the server and the missing role; its Refresh button
        stays enabled so the role can be re-checked. When not
        connected, the notes are cleared. When detection was
        unavailable, every tab is enabled.
        """
        connected = self.ad_client is not None
        if connected and not self._dns_enabled:
            self.dns_note.setText(self._role_notes.get("dns", ""))
            for btn in self.dns_toolbar_buttons:
                btn.setEnabled(btn.text() == "Refresh")
            self._dns_search.set_enabled(False)
        elif connected:
            self.dns_note.setText("")
            for btn in self.dns_toolbar_buttons:
                btn.setEnabled(True)
            self._dns_search.set_enabled(True)
        else:
            self.dns_note.setText("")
        if connected and not self._dhcp_enabled:
            self.dhcp_note.setText(self._role_notes.get("dhcp", ""))
            for btn in self.dhcp_toolbar_buttons:
                btn.setEnabled(btn.text() == "Refresh")
            self._dhcp_search.set_enabled(False)
        elif connected:
            self._update_dhcp_labels()
            for btn in self.dhcp_toolbar_buttons:
                btn.setEnabled(True)
            self._dhcp_search.set_enabled(True)
        else:
            self.dhcp_note.setText("")

    # -- DHCP server selection -------------------------------------------------

    def _sync_dhcp_server_row(self):
        """Show the DHCP server picker only when the connected
        server is not the DHCP server being managed."""
        connected = self.ad_client is not None
        server = self.server_combo.currentText().strip()
        if (connected and self._dhcp_enabled and self._dhcp_candidates
                and server not in self._dhcp_candidates):
            with QSignalBlocker(self.dhcp_server_combo):
                self.dhcp_server_combo.clear()
                self.dhcp_server_combo.addItems(self._dhcp_candidates)
                if self.dhcp_server_combo.currentText() \
                        not in self._dhcp_candidates:
                    self.dhcp_server_combo.setCurrentText(
                        self._dhcp_candidates[0])
            self.dhcp_server_frame.setVisible(True)
        else:
            self.dhcp_server_frame.setVisible(False)
            if server in self._dhcp_candidates:
                with QSignalBlocker(self.dhcp_server_combo):
                    self.dhcp_server_combo.setCurrentText(server)

    def _ensure_dhcp(self):
        """(Re)create the DHCP manager for the effective DHCP server.

        Returns the manager, or None when not connected or when no
        server was detected to have the DHCP role.
        """
        if (self.ad_client is None or not self._dhcp_enabled
                or not self._dhcp_candidates):
            return None
        server = self.dhcp_server_combo.currentText().strip()
        if server not in self._dhcp_candidates:
            server = self.server_combo.currentText().strip()
            if server not in self._dhcp_candidates:
                server = self._dhcp_candidates[0]
            with QSignalBlocker(self.dhcp_server_combo):
                self.dhcp_server_combo.setCurrentText(server)
        if self.dhcp is not None and self._dhcp_server == server:
            return self.dhcp
        self.dhcp = DHCPManager(WinRMClient(
            host=server, username=self.creds.username,
            password=self.creds.password, port=DEFAULT_WINRM_PORT))
        self._dhcp_server = server
        return self.dhcp

    def _dhcp_on_server_change(self):
        if self.ad_client is None:
            return
        self._ensure_dhcp()
        self._dhcp_refresh()
        self._update_dhcp_labels()

    def _update_dhcp_labels(self):
        """Rebuild the DHCP note/picker from role detection.

        The text is built from the servers detected to have the DHCP
        role, never a hardcoded hostname. Before connection the note
        is empty and the picker keeps the configured servers list.
        """
        if self.ad_client is None:
            self.dhcp_note.setText("")
            return
        if not self._dhcp_enabled:
            self.dhcp_note.setText(self._role_notes.get("dhcp", ""))
            return
        server = self._dhcp_server or \
            self.dhcp_server_combo.currentText().strip()
        self.dhcp_note.setText(
            "Managing DHCP on {}.".format(server) if server else "")
        with QSignalBlocker(self.dhcp_server_combo):
            current = self.dhcp_server_combo.currentText()
            self.dhcp_server_combo.clear()
            self.dhcp_server_combo.addItems(self._dhcp_candidates)
            self.dhcp_server_combo.setCurrentText(current)

    # ======================================================================
    # AD Users & Computers
    # ======================================================================

    AD_COLS = ("Name", "Type", "Description", "Status", "Locked")

    # -- column sorting (AD / DHCP / DNS tables) ----------------
    #
    # Sorting is applied to the DATA before a refill, never with
    # the table widget's own sorting: the selection handlers index
    # the display lists by row, so widget order and list order
    # must never diverge. Default order is the first column, A-Z
    # (Michael's live-test request); clicking a header flips the
    # direction or moves the sort to that column.

    def _sort_state(self, key):
        return self._sort.setdefault(key, [0, True])

    def _sorted_rows(self, key, rows, columns, value_of=None):
        col, ascending = self._sort_state(key)
        col_name = columns[col]
        if value_of is None:
            def value_of(row, name):
                return row.get(name, "")
        return sorted(
            rows,
            key=lambda row: _natural_key(value_of(row, col_name)),
            reverse=not ascending)

    def _wire_sorting(self, key, table):
        header = table.horizontalHeader()
        header.setSectionsClickable(True)
        header.setSortIndicatorShown(True)
        header.setSortIndicator(0, Qt.SortOrder.AscendingOrder)
        header.sectionClicked.connect(
            lambda idx, k=key, t=table:
                self._on_header_clicked(k, t, idx))

    def _on_header_clicked(self, key, table, idx):
        state = self._sort_state(key)
        if state[0] == idx:
            state[1] = not state[1]
        else:
            state[0], state[1] = idx, True
        table.horizontalHeader().setSortIndicator(
            idx, Qt.SortOrder.AscendingOrder if state[1]
            else Qt.SortOrder.DescendingOrder)
        # Refill through the owning tab's normal filter pass (it
        # applies the new order), then restore the selection the
        # refill destroyed.
        if key == "ad":
            row = self._row_at(self.ad_table.currentRow())
            dn = row["dn"] if row is not None else None
            self._ad_apply_filter()
            if dn:
                for r in range(self.ad_table.rowCount()):
                    item = self.ad_table.item(r, 0)
                    if item is not None and item.data(
                            Qt.ItemDataRole.UserRole) == dn:
                        with QSignalBlocker(self.ad_table):
                            self.ad_table.selectRow(r)
                        break
        elif key == "dhcp_scopes":
            self._dhcp_apply_filter()
            self._dhcp_reselect_scope()
        elif key in ("dhcp_leases", "dhcp_reservations"):
            client_id = self._dhcp_selected_client_id(key)
            self._dhcp_apply_filter()
            self._dhcp_reselect_by_client_id(key, client_id)
        elif key == "dns_zones":
            self._dns_apply_filter()
            self._dns_reselect_zone()
        elif key == "dns_records":
            self._dns_apply_filter()

    def _dhcp_selected_client_id(self, key):
        rows = self._dhcp_display[
            "leases" if key == "dhcp_leases" else "reservations"]
        table = (self.dhcp_leases if key == "dhcp_leases"
                 else self.dhcp_reservations)
        r = table.currentRow()
        if 0 <= r < len(rows):
            return rows[r].get("ClientId")
        return None

    def _dhcp_reselect_by_client_id(self, key, client_id):
        if not client_id:
            return
        rows = self._dhcp_display[
            "leases" if key == "dhcp_leases" else "reservations"]
        table = (self.dhcp_leases if key == "dhcp_leases"
                 else self.dhcp_reservations)
        for r, row in enumerate(rows):
            if row.get("ClientId") == client_id:
                with QSignalBlocker(table):
                    table.selectRow(r)
                break

    def _dhcp_reselect_scope(self):
        """Re-assert the current scope's row selection after a
        refill destroyed it (signal-blocked: an unblocked
        selectRow would fire the selection handler and reload the
        scope in a loop)."""
        if not self._dhcp_current_scope:
            return
        for r, row in enumerate(self._dhcp_display["scopes"]):
            if row.get("ScopeId") == self._dhcp_current_scope:
                with QSignalBlocker(self.dhcp_scopes):
                    self.dhcp_scopes.selectRow(r)
                break

    def _dns_reselect_zone(self):
        """Same as _dhcp_reselect_scope, for the zones table."""
        if not self._dns_current_zone:
            return
        for r, row in enumerate(self._dns_display["zones"]):
            if row.get("ZoneName") == self._dns_current_zone:
                with QSignalBlocker(self.dns_zones):
                    self.dns_zones.selectRow(r)
                break

    def _build_ad_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        # (label, handler, needs_selection). The "needs selection"
        # buttons act on the selected list row; the others work on
        # the current container (New…) or need nothing (Refresh).
        # The right-click context menu is built from this same list,
        # so the two can never drift apart.
        ad_actions = [
            ("New User", self._ad_new_user, False),
            ("New Computer", self._ad_new_computer, False),
            ("New Group", self._ad_new_group, False),
            ("Enable", self._ad_enable, True),
            ("Disable", self._ad_disable, True),
            ("Unlock", self._ad_unlock, True),
            ("Reset Password", self._ad_reset_password, True),
            ("Add to Group", self._ad_add_to_group, True),
            ("Move...", self._ad_move, True),
            ("Properties", self._ad_properties, True),
            ("Delete", self._ad_delete, True),
            ("Refresh", self._ad_refresh, False),
        ]
        self._ad_actions = ad_actions
        toolbar = QHBoxLayout()
        self.ad_toolbar_buttons = []
        self._ad_plain_buttons = []
        self._ad_selection_buttons = []
        for text, command, needs_selection in ad_actions:
            btn = QPushButton(text)
            btn.clicked.connect(command)
            btn.setEnabled(False)
            toolbar.addWidget(btn)
            self.ad_toolbar_buttons.append(btn)
            if needs_selection:
                self._ad_selection_buttons.append(btn)
            else:
                self._ad_plain_buttons.append(btn)
        toolbar.addStretch()
        layout.addLayout(toolbar)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        self.ad_tree = QTreeWidget()
        self.ad_tree.setHeaderHidden(True)
        self.ad_tree.itemExpanded.connect(self._ad_on_tree_expand)
        self.ad_tree.itemSelectionChanged.connect(self._ad_on_tree_select)
        splitter.addWidget(self.ad_tree)

        right = QWidget()
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(0, 0, 0, 0)
        # Search sits on its own row above the object list: an empty
        # box browses the current container; text runs a recursive
        # subtree search from the selected node (see _ad_apply_filter).
        self.ad_search = _SearchRow(right, self._ad_apply_filter)
        right_layout.addWidget(self.ad_search)
        self.ad_table = _make_table(list(self.AD_COLS))
        self._wire_sorting("ad", self.ad_table)
        self.ad_table.cellClicked.connect(self._ad_on_table_clicked)
        self.ad_table.cellDoubleClicked.connect(
            self._ad_on_table_double_clicked)
        self.ad_table.itemSelectionChanged.connect(
            self._ad_update_action_buttons)
        self.ad_table.setContextMenuPolicy(
            Qt.ContextMenuPolicy.CustomContextMenu)
        self.ad_table.customContextMenuRequested.connect(
            self._ad_on_table_right_click)
        # Column sizing: Name wide enough for real object names,
        # Locked narrow (it only ever holds "Yes"), Description
        # takes whatever space is left.
        ad_header = self.ad_table.horizontalHeader()
        ad_header.setStretchLastSection(False)
        ad_header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.ad_table.setColumnWidth(0, 280)   # Name
        self.ad_table.setColumnWidth(1, 110)   # Type
        self.ad_table.setColumnWidth(3, 110)   # Status
        self.ad_table.setColumnWidth(4, 64)    # Locked
        right_layout.addWidget(self.ad_table)
        splitter.addWidget(right)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 3)
        layout.addWidget(splitter)

        self._root_dn = None
        self._ad_current_dn = None
        self._ad_rows = []            # canonical rows for the container
        self._ad_display = []         # row dicts behind the table rows
        self._ad_search_results = None  # None = browse mode
        self._just_navigated_dn = None
        return tab

    # -- AD tree -----------------------------------------------------------

    def _build_tree_root(self, root_label):
        self.ad_tree.clear()
        root = QTreeWidgetItem([root_label or _dn_label(self._root_dn)])
        root.setData(0, Qt.ItemDataRole.UserRole, self._root_dn)
        self.ad_tree.addTopLevelItem(root)
        self._ad_populate_tree_item(root)
        root.setExpanded(True)
        with QSignalBlocker(self.ad_tree):
            self.ad_tree.setCurrentItem(root)
        self._ad_refresh_list(self._root_dn)

    def _ad_populate_tree_item(self, item, children=None):
        """Replace an item's placeholder with its container children.

        ``children`` may be a list already fetched for this DN —
        passing it avoids a second LDAP query for the same DN.
        """
        dn = item.data(0, Qt.ItemDataRole.UserRole)
        item.takeChildren()
        if children is None:
            try:
                children = self.ad_client.list_children(dn)
            except Exception as exc:  # noqa: BLE001 - shown to the user
                # Put the placeholder back so the user can retry by
                # collapsing and re-expanding the node.
                item.addChild(QTreeWidgetItem(["Loading…"]))
                self._error(exc)
                return
        for child in children:
            if child["type"] not in CONTAINER_TYPES:
                continue
            node = QTreeWidgetItem([_dn_label(child["dn"])])
            node.setData(0, Qt.ItemDataRole.UserRole, child["dn"])
            node.addChild(QTreeWidgetItem(["Loading…"]))  # placeholder
            item.addChild(node)

    @staticmethod
    def _tree_item_has_placeholder(item):
        return item.childCount() == 1 and \
            item.child(0).data(0, Qt.ItemDataRole.UserRole) is None

    def _ad_on_tree_expand(self, item):
        if self.ad_client is None:
            return
        if self._tree_item_has_placeholder(item):
            self._ad_populate_tree_item(item)

    def _ad_ensure_tree_children(self, item, children=None):
        """Populate a tree item's children if it still has a placeholder."""
        if item is not None and self._tree_item_has_placeholder(item):
            self._ad_populate_tree_item(item, children)

    def _ad_on_tree_select(self):
        if self._ad_suppress_tree_select:
            self._ad_suppress_tree_select = False
            return
        self._just_navigated_dn = None
        item = self.ad_tree.currentItem()
        if item is None or self.ad_client is None:
            return
        dn = item.data(0, Qt.ItemDataRole.UserRole)
        if not dn:
            return
        self._ad_current_dn = dn
        # Selecting a node also loads its tree children (a click on
        # the disclosure triangle selects the node too). The list
        # fetch just got this DN's children; hand them over so the
        # tree does not run the same query twice. On a list failure
        # the placeholder stays for a retry.
        children = self._ad_refresh_list(dn)
        if children is not None:
            self._ad_ensure_tree_children(item, children)

    _ad_suppress_tree_select = False

    def _ad_reveal_in_tree(self, target_dn):
        """Expand/select the tree path from the root to target_dn.

        Returns True when the node is selected. The programmatic
        selection is made with _ad_suppress_tree_select set, so the
        select handler does not reload a list that was just loaded.
        """
        if self.ad_client is None or not target_dn or not self._root_dn:
            return False
        chain = []
        dn = target_dn
        while dn and dn.lower() != self._root_dn.lower():
            chain.append(dn)
            dn = parent_dn(dn)
        if not dn:
            return False  # target is not under the domain root
        chain.reverse()
        item = self.ad_tree.topLevelItem(0)
        if item is None:
            return False
        for next_dn in chain:
            self._ad_ensure_tree_children(item)
            if self.ad_client is None:  # connection lost mid-walk
                return False
            found = None
            for i in range(item.childCount()):
                child = item.child(i)
                child_dn = child.data(0, Qt.ItemDataRole.UserRole)
                if child_dn and child_dn.lower() == next_dn.lower():
                    found = child
                    break
            if found is None:
                return False
            item = found
            item.setExpanded(True)
        current = self.ad_tree.currentItem()
        if current is not item:
            self._ad_suppress_tree_select = True
            self.ad_tree.setCurrentItem(item)
        self.ad_tree.scrollToItem(item)
        return True

    # -- AD list -----------------------------------------------------------

    @staticmethod
    def _ad_row_values(child):
        """Display values for one list row.

        "Locked" is its own column so a locked-out account is
        identifiable at a glance ("Yes"); blank otherwise.
        """
        locked = "Yes" if child.get("locked") else ""
        return {"Name": child["name"],
                "Type": child["type"].capitalize(),
                "Description": child["description"],
                "Status": child["status"],
                "Locked": locked}

    def _ad_fill_table(self, rows):
        rows = self._sorted_rows(
            "ad", list(rows), self.AD_COLS,
            value_of=lambda child, name:
                self._ad_row_values(child)[name])
        self._ad_display = list(rows)
        self.ad_table.setRowCount(0)
        for child in rows:
            values = self._ad_row_values(child)
            r = self.ad_table.rowCount()
            self.ad_table.insertRow(r)
            for c, col in enumerate(self.AD_COLS):
                cell = QTableWidgetItem(values[col])
                if c == 0:
                    cell.setData(Qt.ItemDataRole.UserRole, child["dn"])
                self.ad_table.setItem(r, c, cell)
        self._ad_update_action_buttons()

    def _ad_refresh_list(self, dn):
        """Load the list for ``dn``; returns the children (None on failure)."""
        if self.ad_client is None:
            return None
        try:
            children = self.ad_client.list_children(dn)
        except Exception as exc:  # noqa: BLE001 - shown to the user
            self._error(exc)
            return None
        # Keep the full list in memory; the search box works from it
        # (browse mode) or re-searches (search mode).
        self._ad_rows = children
        self._ad_apply_filter()
        return children

    def _ad_apply_filter(self):
        """Repopulate the object list.

        Empty search: the current container's children. Non-empty:
        a recursive (subtree) LDAP search from the selected node,
        shown as-is — the LDAP search already matched the query, so
        re-filtering client-side would drop rows whose
        sAMAccountName matched but whose displayed name does not
        contain the text.
        """
        if self.ad_client is None:
            return
        search_text = (self.ad_search.text() or "").strip()
        if search_text:
            base_dn = (self._ad_current_dn or self._root_dn
                       or self.ad_client.get_default_naming_context())
            try:
                results = self.ad_client.search_objects(base_dn,
                                                        search_text)
            except Exception as exc:  # noqa: BLE001 - status bar, not modal
                # A search is a background filter, not an explicit
                # action: report the failure in the status bar, not
                # a modal dialog. Except a dead connection: that ends
                # the session, so it goes through _error — and there
                # is nothing left to display, so stop here.
                if isinstance(exc, ADConnectionLostError):
                    self._error(exc)
                    return
                self.set_status("Search failed: {}".format(exc))
                results = []
            self._ad_search_results = results
            self._ad_fill_table(results)
        else:
            self._ad_search_results = None
            self._ad_fill_table(self._ad_rows)

    def _ad_update_action_buttons(self):
        """Enable/disable the AD buttons that need a list selection.

        New User / Computer / Group work on the current container
        and Refresh needs nothing, so they follow the plain
        connected state (set by _set_connected). The rest act on the
        selected list row, so they are disabled when nothing is
        selected — the same rule the context menu mirrors.
        """
        connected = self.ad_client is not None
        has_selection = bool(self.ad_table.selectedIndexes()) and \
            self._row_at(self.ad_table.currentRow()) is not None
        enabled = connected and has_selection
        for btn in self._ad_selection_buttons:
            btn.setEnabled(enabled)

    def _row_at(self, r):
        if 0 <= r < len(self._ad_display):
            return self._ad_display[r]
        return None

    def _ad_selected(self):
        """(dn, name, type) of the selected list row, or None."""
        row = self._row_at(self.ad_table.currentRow())
        if row is None:
            QMessageBox.information(self, "Nothing selected",
                                    "Select an object in the list first.")
            return None
        return row["dn"], row["name"], row["type"].lower()

    def _ad_on_table_clicked(self, r, _c):
        self._ad_update_action_buttons()
        if self._ad_search_results is None:
            # A plain browse click means any earlier search
            # navigation is finished business.
            self._just_navigated_dn = None
            return
        row = self._row_at(r)
        if row is not None:
            self._ad_navigate_to_result(row)

    def _ad_on_table_double_clicked(self, r, _c):
        # When the first click of a double-click navigated out of
        # search mode, the table was refilled under the cursor: the
        # row index no longer names the object the user clicked.
        # The navigated-to object (selected by the navigation) is
        # the real target in that case.
        row = None
        if self._just_navigated_dn:
            target = self._just_navigated_dn
            self._just_navigated_dn = None
            for candidate in self._ad_display:
                if _dn_key(candidate["dn"]) == _dn_key(target):
                    row = candidate
                    break
        if row is None:
            row = self._row_at(r)
        if row is None:
            return
        obj_type = row["type"].lower()
        # Double-clicking a user or group opens its Properties.
        if obj_type in ("user", "group"):
            self._ad_properties()
            return
        # Only containers can be drilled into.
        if obj_type not in CONTAINER_TYPES:
            return
        # Navigate the list into the container, whether or not it
        # is already present in the tree, and keep the tree in sync
        # when the node is there.
        self._ad_current_dn = row["dn"]
        self._ad_refresh_list(row["dn"])
        self._ad_reveal_in_tree(row["dn"])

    def _ad_navigate_to_result(self, row):
        """Move the list (and tree) to the container holding a
        search result, with the object selected — the same
        behaviour as the Tk app's search navigation."""
        if self.ad_client is None:
            return
        dn = row["dn"]
        if row["type"].lower() in CONTAINER_TYPES:
            target_dn = dn
        else:
            target_dn = parent_dn(dn)
        if not target_dn:
            return
        # Clear the search before refreshing: _ad_apply_filter
        # switches back to browse mode on an empty search, so the
        # list shows the target's children.
        self.ad_search.clear()
        self._ad_search_results = None
        self._ad_current_dn = target_dn
        self._ad_refresh_list(target_dn)
        self._ad_reveal_in_tree(target_dn)
        self._just_navigated_dn = dn
        if dn != target_dn:
            for r, item_row in enumerate(self._ad_display):
                if _dn_key(item_row["dn"]) == _dn_key(dn):
                    self.ad_table.setCurrentCell(r, 0)
                    self.ad_table.selectRow(r)
                    item = self.ad_table.item(r, 0)
                    if item is not None:
                        # The object may sit far down a large
                        # container's list: bring it into view, or
                        # the selection exists but cannot be seen.
                        self.ad_table.scrollToItem(item)
                    break
            # The list takes focus so the selection renders in the
            # active palette (an unfocused table shows it muted).
            self.ad_table.setFocus()
        self._ad_update_action_buttons()

    def _ad_on_table_right_click(self, pos):
        """Right-click on the object list: select the row under the
        cursor (or clear the selection on empty space), then show
        the context menu — the same actions as the toolbar, with
        the same enabled states."""
        row_index = self.ad_table.rowAt(pos.y())
        if row_index >= 0:
            self.ad_table.selectRow(row_index)
        else:
            self.ad_table.clearSelection()
            self.ad_table.setCurrentItem(None)
        self._ad_update_action_buttons()
        menu = QMenu(self)
        for (text, command, _needs), btn in zip(
                self._ad_actions, self.ad_toolbar_buttons):
            action = menu.addAction(text, command)
            action.setEnabled(btn.isEnabled())
        menu.exec(self.ad_table.viewport().mapToGlobal(pos))

    # -- AD actions ----------------------------------------------------------

    def _ad_refresh(self):
        if self.ad_client is None or self._ad_current_dn is None:
            return
        self._ad_refresh_list(self._ad_current_dn)
        self.set_status("Refreshed.")

    def _ad_refresh_after_action(self):
        """Refresh the current view after a mutation: re-run the
        search in search mode, reload the container otherwise."""
        if self._ad_search_results is not None:
            self._ad_apply_filter()
        elif self._ad_current_dn:
            self._ad_refresh_list(self._ad_current_dn)

    def _ad_new_user(self):
        if self.ad_client is None:
            return
        dlg = NewUserDialog(self, self._ad_current_dn or "")
        dlg.exec()
        if not dlg.result:
            return
        data = dlg.result
        try:
            # must_change goes straight into create_user, which sets
            # pwdLastSet = 0 after the password.
            self.ad_client.create_user(
                data["ou"], data["sam"], data["given"], data["sn"],
                data["display"], data["password"],
                must_change=data["must_change"])
        except Exception as exc:  # noqa: BLE001
            self._error(exc)
            return
        self._ad_refresh_after_action()
        self.set_status("Created user {}.".format(data["sam"]))

    def _ad_new_computer(self):
        if self.ad_client is None:
            return
        dlg = NewComputerDialog(self, self._ad_current_dn or "")
        dlg.exec()
        if not dlg.result:
            return
        data = dlg.result
        try:
            self.ad_client.create_computer(data["ou"], data["name"],
                                           data["description"])
        except Exception as exc:  # noqa: BLE001
            self._error(exc)
            return
        self._ad_refresh_after_action()
        self.set_status("Created computer {}.".format(data["name"]))

    def _ad_new_group(self):
        if self.ad_client is None:
            return
        dlg = NewGroupDialog(self, self._ad_current_dn or "")
        dlg.exec()
        if not dlg.result:
            return
        data = dlg.result
        try:
            self.ad_client.create_group(data["ou"], data["name"],
                                        data["sam"], data["group_type"],
                                        data["description"])
        except Exception as exc:  # noqa: BLE001
            self._error(exc)
            return
        self._ad_refresh_after_action()
        self.set_status("Created group {}.".format(data["name"]))

    def _ad_enable(self):
        sel = self._ad_selected()
        if not sel:
            return
        dn, name, obj_type = sel
        if obj_type not in ("user", "computer"):
            QMessageBox.information(
                self, "Not applicable",
                "Only users and computers can be enabled.")
            return
        try:
            self.ad_client.enable_object(dn)
        except Exception as exc:  # noqa: BLE001
            self._error(exc)
            return
        self._ad_refresh_after_action()
        self.set_status("Enabled {}.".format(name))

    def _ad_disable(self):
        sel = self._ad_selected()
        if not sel:
            return
        dn, name, obj_type = sel
        if obj_type not in ("user", "computer"):
            QMessageBox.information(
                self, "Not applicable",
                "Only users and computers can be disabled.")
            return
        if QMessageBox.question(
                self, "Disable", "Disable {}?".format(name)) != \
                QMessageBox.StandardButton.Yes:
            return
        try:
            self.ad_client.disable_object(dn)
        except Exception as exc:  # noqa: BLE001
            self._error(exc)
            return
        self._ad_refresh_after_action()
        self.set_status("Disabled {}.".format(name))

    def _ad_unlock(self):
        sel = self._ad_selected()
        if not sel:
            return
        dn, name, obj_type = sel
        if obj_type != "user":
            QMessageBox.information(
                self, "Not applicable", "Only users can be unlocked.")
            return
        try:
            self.ad_client.unlock_user(dn)
        except Exception as exc:  # noqa: BLE001
            self._error(exc)
            return
        self._ad_refresh_after_action()
        self.set_status("Unlocked {}.".format(name))

    def _ad_reset_password(self):
        sel = self._ad_selected()
        if not sel:
            return
        dn, name, obj_type = sel
        if obj_type != "user":
            QMessageBox.information(
                self, "Not applicable",
                "Only user passwords can be reset here.")
            return
        dlg = ResetPasswordDialog(self, name)
        dlg.exec()
        if not dlg.result:
            return
        try:
            self.ad_client.reset_password(dn, dlg.result["password"],
                                          dlg.result["must_change"])
        except Exception as exc:  # noqa: BLE001
            self._error(exc)
            return
        self.set_status("Password reset for {}.".format(name))

    def _ad_add_to_group(self):
        sel = self._ad_selected()
        if not sel or self.ad_client is None:
            return
        dn, name, obj_type = sel
        if obj_type not in ("user", "computer"):
            QMessageBox.information(
                self, "Not applicable",
                "Only users and computers can be added to a group.")
            return
        base_dn = self.ad_client.get_default_naming_context()
        dlg = dialogs.AddToGroupDialog(
            self, lambda q: self.ad_client.search_groups(base_dn, q))
        dlg.exec()
        if not dlg.result:
            return
        group = dlg.result
        try:
            self.ad_client.add_group_member(group["dn"], dn)
        except Exception as exc:  # noqa: BLE001
            self._error(exc)
            return
        self.set_status("Added {} to group {}.".format(name,
                                                       group["name"]))

    def _ad_move(self):
        """Move the selected leaf object to another OU.

        Only users, computers and groups can be moved — moving a
        container or OU (a whole subtree) is out of scope.
        """
        sel = self._ad_selected()
        if not sel:
            return
        dn, name, obj_type = sel
        if obj_type not in ("user", "computer", "group"):
            QMessageBox.information(
                self, "Not applicable",
                "Only users, computers and groups can be moved. "
                "Containers and OUs cannot be moved.")
            return
        base_dn = self.ad_client.get_default_naming_context()
        dlg = MoveObjectDialog(self, self.ad_client, base_dn, dn, name,
                               obj_type, parent_dn(dn))
        dlg.exec()
        if not dlg.result:
            return
        dest_dn = dlg.result["destination_dn"]
        try:
            self.ad_client.move_object(dn, dest_dn)
        except Exception as exc:  # noqa: BLE001
            self._error(exc)
            return
        self._ad_refresh_after_action()
        self.set_status("Moved {} to {}.".format(name, dest_dn))

    def _ad_properties(self):
        """Open the Properties dialog for the selected user or group."""
        sel = self._ad_selected()
        if not sel or self.ad_client is None:
            return
        dn, name, obj_type = sel
        if obj_type == "user":
            self._ad_user_properties(dn, name)
        elif obj_type == "group":
            self._ad_group_properties(dn, name)
        else:
            QMessageBox.information(
                self, "Not applicable",
                "Select a user or group first.")

    def _ad_user_properties(self, dn, name):
        """Open the User Properties dialog and write back its changes."""
        try:
            attributes = self.ad_client.get_object_attributes(dn)
        except Exception as exc:  # noqa: BLE001
            self._error(exc)
            return
        dlg = UserPropertiesDialog(self, name, attributes)
        dlg.exec()
        if not dlg.result:
            return
        try:
            self.ad_client.modify_object(dn, dlg.result)
        except Exception as exc:  # noqa: BLE001
            self._error(exc)
            return
        self._ad_refresh_after_action()
        self.set_status("Updated {}.".format(name))

    def _ad_group_properties(self, dn, name):
        """Open the Group Properties dialog and write back its changes.

        Membership changes are applied immediately inside the dialog;
        only the General/Attribute Editor attribute changes are
        written back here.
        """
        try:
            attributes = self.ad_client.get_object_attributes(dn)
            member_dns = (attributes.get("member") or {}).get("values") or []
            members = self.ad_client.resolve_members(member_dns)
        except Exception as exc:  # noqa: BLE001
            self._error(exc)
            return
        base_dn = self.ad_client.get_default_naming_context()
        dlg = GroupPropertiesDialog(self, name, attributes,
                                    self.ad_client, base_dn, dn, members)
        dlg.exec()
        if dlg.result:
            try:
                self.ad_client.modify_object(dn, dlg.result)
            except Exception as exc:  # noqa: BLE001
                self._error(exc)
                return
        if dlg.result or dlg.membership_changes:
            self._ad_refresh_after_action()
            parts = []
            if dlg.result:
                parts.append("Updated {}.".format(name))
            for action, label in dlg.membership_changes:
                parts.append("{} '{}' {} the group.".format(
                    "Added" if action == "added" else "Removed", label,
                    "to" if action == "added" else "from"))
            self.set_status(" ".join(parts))

    def _ad_delete(self):
        sel = self._ad_selected()
        if not sel:
            return
        dn, name, _obj_type = sel
        if QMessageBox.question(
                self, "Delete",
                "Delete {}?\n{}\n\nThis cannot be undone.".format(
                    name, dn)) != QMessageBox.StandardButton.Yes:
            return
        try:
            self.ad_client.delete_object(dn)
        except Exception as exc:  # noqa: BLE001
            self._error(exc)
            return
        self._ad_refresh_after_action()
        self.set_status("Deleted {}.".format(name))

    # ======================================================================
    # DHCP
    # ======================================================================

    DHCP_SCOPE_COLS = ("ScopeId", "Name", "SubnetMask", "State",
                       "StartRange", "EndRange", "LeaseDuration")
    DHCP_LEASE_COLS = ("IPAddress", "HostName", "ClientId", "AddressState",
                       "LeaseExpiryTime", "ClientType")
    DHCP_RES_COLS = ("IPAddress", "Name", "ClientId", "Description", "Type")

    def _build_dhcp_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        self.dhcp_note = QLabel("")
        note_font = self.dhcp_note.font()
        note_font.setItalic(True)
        self.dhcp_note.setFont(note_font)
        self.dhcp_note.setSizePolicy(QSizePolicy.Policy.Preferred,
                                     QSizePolicy.Policy.Maximum)
        layout.addWidget(self.dhcp_note)
        # Shown only when the connected server has no DHCP role:
        # pick which detected DHCP server to manage. Hidden
        # otherwise — DHCP then uses the connected server.
        self.dhcp_server_frame = QWidget()
        picker_layout = QHBoxLayout(self.dhcp_server_frame)
        picker_layout.setContentsMargins(0, 0, 0, 0)
        self.dhcp_picker_label = QLabel("DHCP server:")
        picker_layout.addWidget(self.dhcp_picker_label)
        self.dhcp_server_combo = QComboBox()
        self.dhcp_server_combo.setEditable(False)
        self.dhcp_server_combo.addItems(self.settings["servers"])
        self.dhcp_server_combo.setCurrentText(
            self.settings["default_server"])
        self.dhcp_server_combo.currentTextChanged.connect(
            lambda _t: self._dhcp_on_server_change())
        picker_layout.addWidget(self.dhcp_server_combo)
        picker_layout.addStretch()
        self.dhcp_server_frame.setVisible(False)
        layout.addWidget(self.dhcp_server_frame)

        toolbar = QHBoxLayout()
        self.dhcp_toolbar_buttons = []
        for text, command in (
                ("Refresh", lambda: self._dhcp_refresh()),
                ("Add Reservation", self._dhcp_add_reservation),
                ("Edit Reservation", self._dhcp_edit_reservation),
                ("Remove Reservation", self._dhcp_remove_reservation),
                ("Remove Lease", self._dhcp_remove_lease),
                ("Superscopes", self._dhcp_superscopes)):
            btn = QPushButton(text)
            btn.clicked.connect(command)
            btn.setEnabled(False)
            toolbar.addWidget(btn)
            self.dhcp_toolbar_buttons.append(btn)
        toolbar.addStretch()
        layout.addLayout(toolbar)

        # One search box filters scopes, leases and reservations.
        self._dhcp_search = _SearchRow(tab, self._dhcp_apply_filter)
        layout.addWidget(self._dhcp_search)

        # Scopes above, leases/reservations below, in a vertical
        # splitter so the boundary can be dragged without resizing
        # the window.
        self.dhcp_vsplit = QSplitter(Qt.Orientation.Vertical)
        self.dhcp_scopes = _make_table(self.DHCP_SCOPE_COLS)
        self._wire_sorting("dhcp_scopes", self.dhcp_scopes)
        self.dhcp_scopes.itemSelectionChanged.connect(
            self._dhcp_on_scope_select)
        # ScopeId wide enough for the full address, LeaseDuration
        # narrow; Name takes whatever space is left.
        scope_header = self.dhcp_scopes.horizontalHeader()
        scope_header.setStretchLastSection(False)
        scope_header.setSectionResizeMode(
            1, QHeaderView.ResizeMode.Stretch)
        for col, width in ((0, 150), (2, 120), (3, 80), (4, 130),
                           (5, 130), (6, 110)):
            self.dhcp_scopes.setColumnWidth(col, width)
        self.dhcp_vsplit.addWidget(self.dhcp_scopes)

        paned = QSplitter(Qt.Orientation.Horizontal)
        lease_frame = QWidget()
        lease_layout = QVBoxLayout(lease_frame)
        lease_layout.setContentsMargins(0, 0, 0, 0)
        lease_layout.addWidget(QLabel("Leases"))
        self.dhcp_leases = _make_table(self.DHCP_LEASE_COLS)
        self._wire_sorting("dhcp_leases", self.dhcp_leases)
        # An IPv4 address is at most 15 characters; size the
        # column for it instead of letting it truncate.
        self.dhcp_leases.setColumnWidth(0, 125)
        self.dhcp_leases.setContextMenuPolicy(
            Qt.ContextMenuPolicy.CustomContextMenu)
        self.dhcp_leases.customContextMenuRequested.connect(
            self._dhcp_on_lease_right_click)
        lease_layout.addWidget(self.dhcp_leases)
        paned.addWidget(lease_frame)
        res_frame = QWidget()
        res_layout = QVBoxLayout(res_frame)
        res_layout.setContentsMargins(0, 0, 0, 0)
        res_layout.addWidget(QLabel("Reservations"))
        self.dhcp_reservations = _make_table(self.DHCP_RES_COLS)
        self._wire_sorting("dhcp_reservations", self.dhcp_reservations)
        self.dhcp_reservations.setColumnWidth(0, 125)  # IPAddress
        self.dhcp_reservations.cellDoubleClicked.connect(
            lambda _r, _c: self._dhcp_edit_reservation())
        self.dhcp_reservations.setContextMenuPolicy(
            Qt.ContextMenuPolicy.CustomContextMenu)
        self.dhcp_reservations.customContextMenuRequested.connect(
            self._dhcp_on_reservation_right_click)
        res_layout.addWidget(self.dhcp_reservations)
        paned.addWidget(res_frame)
        self.dhcp_vsplit.addWidget(paned)
        self.dhcp_vsplit.setStretchFactor(0, 3)
        self.dhcp_vsplit.setStretchFactor(1, 2)
        layout.addWidget(self.dhcp_vsplit, 1)

        self._dhcp_current_scope = None
        # Canonical rows; the search box filters the displayed
        # tables from these without a new WinRM query.
        self._dhcp_scopes_rows = []
        self._dhcp_leases_rows = []
        self._dhcp_reservations_rows = []
        self._dhcp_display = {"scopes": [], "leases": [], "reservations": []}
        return tab

    def _dhcp_apply_filter(self):
        """Repopulate scopes, leases and reservations from the
        loaded rows, applying the search text."""
        search = self._dhcp_search.text()
        self._dhcp_display["scopes"] = _fill_table(
            self.dhcp_scopes,
            self._sorted_rows(
                "dhcp_scopes",
                _filter_rows(self._dhcp_scopes_rows, self.DHCP_SCOPE_COLS,
                             search),
                self.DHCP_SCOPE_COLS),
            self.DHCP_SCOPE_COLS)
        self._dhcp_display["leases"] = _fill_table(
            self.dhcp_leases,
            self._sorted_rows(
                "dhcp_leases",
                _filter_rows(self._dhcp_leases_rows, self.DHCP_LEASE_COLS,
                             search),
                self.DHCP_LEASE_COLS),
            self.DHCP_LEASE_COLS)
        self._dhcp_display["reservations"] = _fill_table(
            self.dhcp_reservations,
            self._sorted_rows(
                "dhcp_reservations",
                _filter_rows(self._dhcp_reservations_rows,
                             self.DHCP_RES_COLS, search),
                self.DHCP_RES_COLS),
            self.DHCP_RES_COLS)

    def _dhcp_refresh(self, quiet=False):
        if self.ad_client is not None and not self._dhcp_enabled:
            # The role was missing — re-run discovery in case it was
            # installed since. If a DHCP server is found now, the tab
            # is enabled and loading continues below.
            if self._discover_dhcp(refresh=True):
                self._sync_dhcp_server_row()
                self._apply_role_gating()
                self.set_status(
                    "DHCP Server role detected — DHCP tab enabled.")
            else:
                self.set_status(self._role_notes.get(
                    "dhcp", "DHCP Server role is not installed."))
                if not quiet:
                    QMessageBox.information(
                        self, "DHCP role not installed",
                        self._role_notes.get("dhcp", ""))
                return self._role_notes.get(
                    "dhcp", "DHCP Server role is not installed.")
        dhcp = self._ensure_dhcp()
        if dhcp is None:
            return True
        try:
            scopes = dhcp.list_scopes()
        except Exception as exc:  # noqa: BLE001
            if quiet:
                self.set_status(
                    "DHCP scope list failed: {} (see DHCP tab)".format(exc))
                return exc
            self._error(exc)
            return exc
        self._dhcp_scopes_rows = scopes
        self._dhcp_apply_filter()
        self.set_status("Loaded {} DHCP scope(s).".format(len(scopes)))
        return True

    def _dhcp_refresh_scope(self, scope_id):
        """Reload the leases and reservations for one scope.

        Uses the scope id directly — not the table selection — so a
        refresh after an add/edit/remove still works when a search
        filter is active (filtering rebuilds the tables and wipes
        the selection). Also sets ``_dhcp_current_scope``.
        """
        if not scope_id:
            return
        dhcp = self._ensure_dhcp()
        if dhcp is None:
            return
        self._dhcp_current_scope = scope_id
        # Paint the scope row's new highlight before the blocking
        # WinRM calls, so the click registers immediately; the
        # wait cursor then covers the load itself.
        self.dhcp_scopes.repaint()
        QApplication.processEvents()
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            try:
                leases = dhcp.list_leases(scope_id)
                reservations = dhcp.list_reservations(scope_id)
            except Exception as exc:  # noqa: BLE001
                self._error(exc)
                return
            self._dhcp_leases_rows = leases
            self._dhcp_reservations_rows = reservations
            self._dhcp_apply_filter()
            # Re-assert the scope row's selection, matching the
            # DNS zone behaviour: a loaded scope stays visibly
            # selected.
            self._dhcp_reselect_scope()
            self.set_status(
                "Scope {}: {} lease(s), {} reservation(s).".format(
                    scope_id, len(leases), len(reservations)))
        finally:
            QApplication.restoreOverrideCursor()

    def _dhcp_on_reservation_right_click(self, pos):
        """Right-click on the reservations table: select the row
        under the cursor, then offer the reservation actions —
        the same handlers as the toolbar buttons."""
        row_index = self.dhcp_reservations.rowAt(pos.y())
        if row_index >= 0:
            self.dhcp_reservations.selectRow(row_index)
        else:
            self.dhcp_reservations.clearSelection()
            self.dhcp_reservations.setCurrentItem(None)
        has_reservation = self._dhcp_selected_reservation() is not None
        menu = QMenu(self)
        edit_action = menu.addAction("Edit Reservation",
                                     self._dhcp_edit_reservation)
        edit_action.setEnabled(has_reservation)
        remove_action = menu.addAction("Remove Reservation",
                                       self._dhcp_remove_reservation)
        remove_action.setEnabled(has_reservation)
        menu.exec(self.dhcp_reservations.viewport().mapToGlobal(pos))

    def _dhcp_on_scope_select(self):
        r = self.dhcp_scopes.currentRow()
        if r < 0 or r >= len(self._dhcp_display["scopes"]):
            return
        scope_id = self._dhcp_display["scopes"][r].get("ScopeId", "")
        self._dhcp_refresh_scope(scope_id)

    def _dhcp_selected_reservation(self):
        r = self.dhcp_reservations.currentRow()
        if r < 0 or r >= len(self._dhcp_display["reservations"]):
            return None
        return self._dhcp_display["reservations"][r]

    def _dhcp_selected_lease(self):
        r = self.dhcp_leases.currentRow()
        if r < 0 or r >= len(self._dhcp_display["leases"]):
            return None
        return self._dhcp_display["leases"][r]

    def _dhcp_add_reservation(self):
        dhcp = self._ensure_dhcp()
        if dhcp is None or not self._dhcp_current_scope:
            QMessageBox.information(self, "No scope selected",
                                    "Select a scope first.")
            return
        dlg = AddReservationDialog(self, self._dhcp_current_scope)
        dlg.exec()
        if not dlg.result:
            return
        data = dlg.result
        try:
            dhcp.add_reservation(self._dhcp_current_scope, data["ip"],
                                 data["mac"], data["name"],
                                 data["description"])
        except Exception as exc:  # noqa: BLE001
            self._error(exc)
            return
        self._dhcp_refresh_scope(self._dhcp_current_scope)
        self.set_status("Added reservation {} ({}).".format(
            data["ip"], data["name"]))

    def _dhcp_edit_reservation(self):
        dhcp = self._ensure_dhcp()
        if dhcp is None or not self._dhcp_current_scope:
            QMessageBox.information(self, "No scope selected",
                                    "Select a scope first.")
            return
        row = self._dhcp_selected_reservation()
        if row is None:
            QMessageBox.information(self, "Nothing selected",
                                    "Select a reservation first.")
            return
        reservation = {"IPAddress": row.get("IPAddress", ""),
                       "Name": row.get("Name", ""),
                       "ClientId": row.get("ClientId", ""),
                       "Description": row.get("Description", "")}
        dlg = EditReservationDialog(self, self._dhcp_current_scope,
                                    reservation)
        dlg.exec()
        if not dlg.result:
            return
        data = dlg.result
        try:
            # The old values go along so a failed MAC-change
            # re-create can roll the old reservation back (see
            # DHCPManager.update_reservation).
            outcome = dhcp.update_reservation(
                self._dhcp_current_scope, reservation["ClientId"],
                data["ip"], data["mac"], data["name"],
                data["description"],
                old_ip_address=reservation["IPAddress"],
                old_name=reservation["Name"],
                old_description=reservation["Description"])
        except Exception as exc:  # noqa: BLE001
            self._error(exc)
            return
        self._dhcp_refresh_scope(self._dhcp_current_scope)
        if outcome == "recreated":
            self.set_status(
                "Recreated reservation {} ({}) with the new MAC "
                "{}.".format(data["ip"], data["name"], data["mac"]))
        else:
            self.set_status("Updated reservation {} ({}).".format(
                data["ip"], data["name"]))

    def _dhcp_remove_reservation(self):
        dhcp = self._ensure_dhcp()
        if dhcp is None or not self._dhcp_current_scope:
            QMessageBox.information(self, "No scope selected",
                                    "Select a scope first.")
            return
        row = self._dhcp_selected_reservation()
        if row is None:
            QMessageBox.information(self, "Nothing selected",
                                    "Select a reservation first.")
            return
        ip = row.get("IPAddress", "")
        name = row.get("Name", "")
        mac = row.get("ClientId", "")
        if QMessageBox.question(
                self, "Remove Reservation",
                "Remove reservation {} ({})?".format(ip, name)) != \
                QMessageBox.StandardButton.Yes:
            return
        try:
            dhcp.remove_reservation(self._dhcp_current_scope, mac)
        except Exception as exc:  # noqa: BLE001
            self._error(exc)
            return
        self._dhcp_refresh_scope(self._dhcp_current_scope)
        self.set_status("Removed reservation {}.".format(ip))

    def _dhcp_remove_lease(self):
        dhcp = self._ensure_dhcp()
        if dhcp is None or not self._dhcp_current_scope:
            QMessageBox.information(self, "No scope selected",
                                    "Select a scope first.")
            return
        row = self._dhcp_selected_lease()
        if row is None:
            QMessageBox.information(self, "Nothing selected",
                                    "Select a lease first.")
            return
        ip = row.get("IPAddress", "")
        host = row.get("HostName", "")
        client_id = row.get("ClientId", "")
        if QMessageBox.question(
                self, "Remove Lease",
                "Remove the lease for {} ({})?\n\n"
                "This deletes the lease record from the DHCP "
                "server. The device keeps its current address "
                "until it next renews, then takes whatever address "
                "the server offers.".format(ip, host)) != \
                QMessageBox.StandardButton.Yes:
            return
        try:
            dhcp.remove_lease(self._dhcp_current_scope, client_id)
        except Exception as exc:  # noqa: BLE001
            self._error(exc)
            return
        self._dhcp_refresh_scope(self._dhcp_current_scope)
        self.set_status("Removed lease {}.".format(ip))

    def _dhcp_on_lease_right_click(self, pos):
        """Right-click on the leases table: select the row under
        the cursor, then offer Remove Lease."""
        row_index = self.dhcp_leases.rowAt(pos.y())
        if row_index >= 0:
            self.dhcp_leases.selectRow(row_index)
        else:
            self.dhcp_leases.clearSelection()
            self.dhcp_leases.setCurrentItem(None)
        has_lease = self._dhcp_selected_lease() is not None
        menu = QMenu(self)
        remove_action = menu.addAction("Remove Lease",
                                       self._dhcp_remove_lease)
        remove_action.setEnabled(has_lease)
        menu.exec(self.dhcp_leases.viewport().mapToGlobal(pos))

    def _dhcp_superscopes(self):
        dhcp = self._ensure_dhcp()
        if dhcp is None:
            return
        try:
            superscopes = dhcp.list_superscopes()
        except Exception as exc:  # noqa: BLE001
            self._error(exc)
            return
        if not superscopes:
            QMessageBox.information(self, "Superscopes",
                                    "No superscopes on this server.")
            return
        lines = ["{}: {}".format(s.get("Name"), s.get("ScopeIds"))
                 for s in superscopes]
        QMessageBox.information(self, "Superscopes", "\n".join(lines))

    # ======================================================================
    # DNS
    # ======================================================================

    DNS_ZONE_COLS = ("ZoneName", "ZoneType", "IsDsIntegrated",
                     "IsReverseLookupZone", "DynamicUpdate")
    DNS_REC_COLS = ("HostName", "RecordType", "Data", "TTL")

    def _build_dns_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        # Note shown when the DNS role is missing on the connected
        # server (role detection); empty when the tab is enabled.
        self.dns_note = QLabel("")
        note_font = self.dns_note.font()
        note_font.setItalic(True)
        self.dns_note.setFont(note_font)
        self.dns_note.setSizePolicy(QSizePolicy.Policy.Preferred,
                                    QSizePolicy.Policy.Maximum)
        layout.addWidget(self.dns_note)
        toolbar = QHBoxLayout()
        self.dns_toolbar_buttons = []
        for text, command in (
                ("Refresh", lambda: self._dns_refresh()),
                ("Add Record", self._dns_add_record),
                ("Edit Record", self._dns_edit_record),
                ("Remove Record", self._dns_remove_record)):
            btn = QPushButton(text)
            btn.clicked.connect(command)
            btn.setEnabled(False)
            toolbar.addWidget(btn)
            self.dns_toolbar_buttons.append(btn)
        toolbar.addStretch()
        layout.addLayout(toolbar)

        # One search box filters zones and records.
        self._dns_search = _SearchRow(tab, self._dns_apply_filter)
        layout.addWidget(self._dns_search)

        paned = QSplitter(Qt.Orientation.Horizontal)
        self.dns_zones = _make_table(self.DNS_ZONE_COLS)
        self._wire_sorting("dns_zones", self.dns_zones)
        self.dns_zones.itemSelectionChanged.connect(
            self._dns_on_zone_select)
        # ZoneName wide enough for reverse-lookup zone names;
        # ZoneType takes the slack.
        zone_header = self.dns_zones.horizontalHeader()
        zone_header.setStretchLastSection(False)
        zone_header.setSectionResizeMode(
            1, QHeaderView.ResizeMode.Stretch)
        self.dns_zones.setColumnWidth(0, 200)   # ZoneName
        self.dns_zones.setColumnWidth(2, 105)   # IsDsIntegrated
        self.dns_zones.setColumnWidth(3, 125)   # IsReverseLookupZone
        paned.addWidget(self.dns_zones)
        self.dns_records = _make_table(self.DNS_REC_COLS)
        self._wire_sorting("dns_records", self.dns_records)
        self.dns_records.cellDoubleClicked.connect(
            lambda _r, _c: self._dns_edit_record())
        # HostName wide, Data takes the slack (the TimeStamp
        # column was dropped — it earned its space poorly).
        record_header = self.dns_records.horizontalHeader()
        record_header.setStretchLastSection(False)
        record_header.setSectionResizeMode(
            2, QHeaderView.ResizeMode.Stretch)
        self.dns_records.setColumnWidth(0, 200)   # HostName
        self.dns_records.setColumnWidth(1, 100)   # RecordType
        self.dns_records.setColumnWidth(3, 70)    # TTL
        paned.addWidget(self.dns_records)
        paned.setStretchFactor(0, 1)
        paned.setStretchFactor(1, 2)
        layout.addWidget(paned, 1)

        self._dns_current_zone = None
        # Canonical rows; the search box filters the displayed
        # tables from these without a new WinRM query.
        self._dns_zones_rows = []
        self._dns_records_rows = []
        self._dns_display = {"zones": [], "records": []}
        return tab

    def _dns_apply_filter(self):
        """Repopulate zones and records from the loaded rows,
        applying the search text."""
        search = self._dns_search.text()
        self._dns_display["zones"] = _fill_table(
            self.dns_zones,
            self._sorted_rows(
                "dns_zones",
                _filter_rows(self._dns_zones_rows, self.DNS_ZONE_COLS,
                             search),
                self.DNS_ZONE_COLS),
            self.DNS_ZONE_COLS)
        self._dns_display["records"] = _fill_table(
            self.dns_records,
            self._sorted_rows(
                "dns_records",
                _filter_rows(self._dns_records_rows, self.DNS_REC_COLS,
                             search),
                self.DNS_REC_COLS),
            self.DNS_REC_COLS)

    def _dns_refresh(self, quiet=False):
        if self.dns is None:
            return True
        if self.ad_client is not None and not self._dns_enabled:
            # The role was missing — re-check the connected server
            # in case it was installed since.
            server = self.server_combo.currentText().strip()
            roles = self._detect_roles(server, refresh=True)
            if roles is not None and roles["DNS"]:
                self._dns_enabled = True
                self._role_notes.pop("dns", None)
                self._apply_role_gating()
                self.set_status(
                    "DNS Server role detected — DNS tab enabled.")
            else:
                self.set_status(self._role_notes.get(
                    "dns", "DNS Server role is not installed."))
                if not quiet:
                    QMessageBox.information(
                        self, "DNS role not installed",
                        self._role_notes.get("dns", ""))
                return self._role_notes.get(
                    "dns", "DNS Server role is not installed.")
        try:
            zones = self.dns.list_zones()
        except Exception as exc:  # noqa: BLE001
            if quiet:
                self.set_status(
                    "DNS zone list failed: {} (see DNS tab)".format(exc))
                return exc
            self._error(exc)
            return exc
        self._dns_zones_rows = zones
        self._dns_apply_filter()
        self.set_status("Loaded {} DNS zone(s).".format(len(zones)))
        return True

    def _dns_refresh_zone(self, zone):
        """Reload the records for one zone.

        Uses the zone name directly — not the table selection — so
        a refresh after an add/edit/remove still works when a
        search filter is active. Also sets ``_dns_current_zone``.
        """
        if not zone or self.dns is None:
            return
        self._dns_current_zone = zone
        # Paint the zone row's new highlight before the blocking
        # WinRM call, so the click registers immediately; the
        # wait cursor then covers the load itself.
        self.dns_zones.repaint()
        QApplication.processEvents()
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            try:
                records = self.dns.list_records(zone)
            except Exception as exc:  # noqa: BLE001
                self._error(exc)
                return
            self._dns_records_rows = records
            self._dns_apply_filter()
            # Re-assert the zone row's selection: the refresh
            # must never leave the clicked zone looking unselected
            # (Michael's live-test note — the highlight was
            # inconsistent after a zone loaded).
            self._dns_reselect_zone()
            self.set_status("Zone {}: {} record(s).".format(
                zone, len(records)))
        finally:
            QApplication.restoreOverrideCursor()

    def _dns_on_zone_select(self):
        r = self.dns_zones.currentRow()
        if r < 0 or r >= len(self._dns_display["zones"]) or self.dns is None:
            return
        zone = self._dns_display["zones"][r].get("ZoneName", "")
        self._dns_refresh_zone(zone)

    def _dns_selected_record(self):
        r = self.dns_records.currentRow()
        if r < 0 or r >= len(self._dns_display["records"]):
            return None
        return self._dns_display["records"][r]

    def _dns_add_record(self):
        if self.dns is None or not self._dns_current_zone:
            QMessageBox.information(self, "No zone selected",
                                    "Select a zone first.")
            return
        dlg = AddRecordDialog(self, self._dns_current_zone)
        dlg.exec()
        if not dlg.result:
            return
        data = dlg.result
        zone = self._dns_current_zone
        try:
            if data["type"] == "A":
                self.dns.add_a_record(zone, data["name"], data["data"],
                                      data["ttl"])
            elif data["type"] == "CNAME":
                self.dns.add_cname_record(zone, data["name"],
                                          data["data"], data["ttl"])
            elif data["type"] == "PTR":
                self.dns.add_ptr_record(zone, data["name"], data["data"],
                                        data["ttl"])
            elif data["type"] == "MX":
                self.dns.add_mx_record(zone, data["name"], data["data"],
                                       data["preference"], data["ttl"])
        except Exception as exc:  # noqa: BLE001
            self._error(exc)
            return
        self._dns_refresh_zone(self._dns_current_zone)
        self.set_status("Added {} record {} in {}.".format(
            data["type"], data["name"], zone))

    def _dns_edit_record(self):
        if self.dns is None or not self._dns_current_zone:
            QMessageBox.information(self, "No zone selected",
                                    "Select a zone first.")
            return
        rec = self._dns_selected_record()
        if rec is None:
            QMessageBox.information(self, "Nothing selected",
                                    "Select a record first.")
            return
        if (rec.get("RecordType") or "").upper() not in (
                "A", "AAAA", "CNAME", "PTR", "MX", "TXT"):
            QMessageBox.information(
                self, "Cannot edit record",
                "Editing {} records is not supported.".format(
                    rec.get("RecordType")))
            return
        dlg = EditRecordDialog(self, self._dns_current_zone, rec)
        dlg.exec()
        if not dlg.result:
            return
        data = dlg.result
        zone = self._dns_current_zone
        try:
            self.dns.update_record(zone, rec.get("HostName"),
                                   rec.get("RecordType"),
                                   rec.get("RemoveData"),
                                   data["data"], data.get("preference"),
                                   data.get("ttl"))
        except Exception as exc:  # noqa: BLE001
            self._error(exc)
            return
        self._dns_refresh_zone(self._dns_current_zone)
        self.set_status("Updated {} record {} in {}.".format(
            rec.get("RecordType"), rec.get("HostName"), zone))

    def _dns_remove_record(self):
        if self.dns is None or not self._dns_current_zone:
            QMessageBox.information(self, "No zone selected",
                                    "Select a zone first.")
            return
        rec = self._dns_selected_record()
        if rec is None:
            QMessageBox.information(self, "Nothing selected",
                                    "Select a record first.")
            return
        if QMessageBox.question(
                self, "Remove Record",
                "Remove {} record '{}' ({}) from {}?".format(
                    rec.get("RecordType"), rec.get("HostName"),
                    rec.get("Data"), self._dns_current_zone)) != \
                QMessageBox.StandardButton.Yes:
            return
        try:
            self.dns.remove_record(self._dns_current_zone,
                                   rec.get("HostName"),
                                   rec.get("RecordType"),
                                   rec.get("RemoveData"))
        except Exception as exc:  # noqa: BLE001
            self._error(exc)
            return
        self._dns_refresh_zone(self._dns_current_zone)
        self.set_status("Removed {} record {}.".format(
            rec.get("RecordType"), rec.get("HostName")))

    # ======================================================================
    # Directory Info (sites, trusts, forest data — read-only)
    # ======================================================================

    def _build_info_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        toolbar = QHBoxLayout()
        self.info_refresh_btn = QPushButton("Refresh")
        self.info_refresh_btn.clicked.connect(lambda: self._info_refresh())
        self.info_refresh_btn.setEnabled(False)
        toolbar.addWidget(self.info_refresh_btn)
        toolbar.addStretch()
        layout.addLayout(toolbar)

        forest_label = QLabel("Forest / Domain")
        forest_label.setSizePolicy(QSizePolicy.Policy.Preferred,
                                   QSizePolicy.Policy.Maximum)
        layout.addWidget(forest_label)
        self.info_text = QTextEdit()
        self.info_text.setReadOnly(True)
        self.info_text.setMaximumHeight(170)
        layout.addWidget(self.info_text)

        paned = QSplitter(Qt.Orientation.Horizontal)
        sites_frame = QWidget()
        sites_layout = QVBoxLayout(sites_frame)
        sites_layout.setContentsMargins(0, 0, 0, 0)
        sites_layout.addWidget(QLabel("Sites & Subnets"))
        self.info_sites = QTreeWidget()
        self.info_sites.setHeaderHidden(True)
        sites_layout.addWidget(self.info_sites)
        paned.addWidget(sites_frame)
        trusts_frame = QWidget()
        trusts_layout = QVBoxLayout(trusts_frame)
        trusts_layout.setContentsMargins(0, 0, 0, 0)
        trusts_layout.addWidget(QLabel("Trusted Domains"))
        self.info_trusts = _make_table(["Name", "Direction", "Type"])
        trusts_layout.addWidget(self.info_trusts)
        paned.addWidget(trusts_frame)
        layout.addWidget(paned, 1)
        return tab

    def _info_refresh(self, quiet=False):
        if self.ad_client is None:
            return True
        # Each source is loaded independently: a failure in one must
        # not abort the others. A rootDSE failure is noted in the
        # info text (never a modal); a sites/subnets/trusts failure
        # is also noted inline, and on an explicit Refresh it
        # additionally shows the error dialog. During connect
        # (quiet=True) nothing here pops a dialog.
        root_dse, root_dse_error = {}, None
        try:
            root_dse = self.ad_client.get_root_dse()
        except Exception as exc:  # noqa: BLE001
            root_dse_error = exc
        sites, subnets, trusts = [], [], []
        load_error = None
        for setter, loader in (("sites", self.ad_client.list_sites),
                               ("subnets", self.ad_client.list_subnets),
                               ("trusts",
                                self.ad_client.list_trusted_domains)):
            try:
                result = loader()
            except Exception as exc:  # noqa: BLE001
                if load_error is None:
                    load_error = exc
                continue
            if setter == "sites":
                sites = result
            elif setter == "subnets":
                subnets = result
            else:
                trusts = result
        lines = []
        for label, key in (("Domain", "defaultNamingContext"),
                           ("Root domain", "rootDomainNamingContext"),
                           ("Configuration",
                            "configurationNamingContext"),
                           ("Forest functionality", "forestFunctionality"),
                           ("Domain functionality",
                            "domainFunctionality"),
                           ("Server", "dnsHostName")):
            value = root_dse.get(key)
            if value is not None:
                if key in ("forestFunctionality",
                           "domainFunctionality"):
                    value = format_functional_level(value)
                lines.append("{}: {}".format(label, value))
        naming = root_dse.get("namingContexts")
        if naming:
            if isinstance(naming, list):
                lines.append(
                    "Naming contexts: {}".format(", ".join(naming)))
            else:
                lines.append("Naming contexts: {}".format(naming))
        if root_dse_error is not None:
            lines.append("RootDSE unavailable: {}".format(root_dse_error))
        if load_error is not None:
            lines.append(
                "Sites/subnets/trusts unavailable: {}".format(load_error))
        self.info_text.setPlainText(
            "\n".join(lines) or "(no forest data returned)")

        self.info_sites.clear()
        site_items = {}
        for site in sites:
            item = QTreeWidgetItem([site["name"]])
            item.setData(0, Qt.ItemDataRole.UserRole, site["dn"])
            site_items[site["dn"]] = item
            self.info_sites.addTopLevelItem(item)
        for subnet in subnets:
            label = subnet["name"]
            if subnet.get("description"):
                label += " — {}".format(subnet["description"])
            parent = site_items.get(subnet.get("site") or "")
            node = QTreeWidgetItem([label])
            if parent is not None:
                parent.addChild(node)
            else:
                self.info_sites.addTopLevelItem(node)

        self.info_trusts.setRowCount(0)
        for trust in trusts:
            r = self.info_trusts.rowCount()
            self.info_trusts.insertRow(r)
            for c, value in enumerate((trust.get("name", ""),
                                       trust.get("direction", ""),
                                       trust.get("trust_type", ""))):
                self.info_trusts.setItem(
                    r, c, QTableWidgetItem(
                        "" if value is None else str(value)))
        first_error = root_dse_error or load_error
        if first_error is None:
            self.set_status(
                "Loaded directory info: {} site(s), {} subnet(s), "
                "{} trust(s).".format(len(sites), len(subnets),
                                      len(trusts)))
            return True
        # A dead LDAP connection ends the session wherever it is
        # discovered — including here. Route it through _error on
        # an explicit refresh only; during connect the failure is
        # reported in the connect status instead.
        if not quiet and isinstance(first_error, ADConnectionLostError):
            self._error(first_error)
            return first_error
        if not quiet and load_error is not None:
            self._error(load_error)
        self.set_status(
            "Directory info partly unavailable: {}".format(first_error))
        return first_error
