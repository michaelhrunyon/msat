"""Qt proof-of-concept main window: connection bar + AD tab.

Everything directory-related goes through the existing backend
(``msat.ldap_client.ADClient``), exactly as the Tk app does —
including credential validation at connect time and the effective
lockout state the backend computes. The LDAP calls are synchronous
on the UI thread, the same model as the Tk app (ldap3 is not
thread-safe in this codebase).
"""

from PySide6.QtCore import QSignalBlocker, Qt, QTimer
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QHBoxLayout, QLabel, QLineEdit,
    QMainWindow, QMessageBox, QPushButton, QSplitter, QTableWidget,
    QTableWidgetItem, QTabWidget, QTreeWidget, QTreeWidgetItem,
    QVBoxLayout, QWidget,
)

from msat.constants import APP_TITLE, DEFAULT_LDAPS_PORT
from msat.credentials import CredentialStore
from msat.ldap_client import (
    ADClient, ADConnectionLostError, ADInvalidCredentialsError,
    parent_dn,
)
from msat.settings import load_settings

CONTAINER_TYPES = ("ou", "container", "domain")
SEARCH_DEBOUNCE_MS = 150

# Subtle amber for important status-bar messages (light theme
# values; the text colour keeps it readable on a dark bar too).
IMPORTANT_STYLE = "background-color: #fff3cd; color: #664d03;"


def _domain_label(root_dn):
    """'DC=example,DC=local' -> 'example.local' for the tree root."""
    parts = [p.split("=", 1)[1] for p in root_dn.split(",")
             if p.strip().lower().startswith("dc=")]
    return ".".join(parts) if parts else root_dn


class QtMainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(APP_TITLE + " — Qt proof of concept")
        self.resize(1280, 800)

        self.settings = load_settings()
        self.creds = CredentialStore()
        self.ad_client = None
        self._root_dn = None
        self._current_dn = None
        self._rows = []            # dicts behind the table rows
        self._search_mode = False

        self._build_connection_bar()
        self._build_tabs()
        self.statusBar().showMessage("Ready.")
        self._set_connected(False)

    # -- layout --------------------------------------------------------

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
        self.password_edit.returnPressed.connect(self._connect)
        layout.addWidget(self.password_edit)

        self.connect_btn = QPushButton("Connect")
        self.connect_btn.setDefault(True)
        self.connect_btn.clicked.connect(self._connect)
        layout.addWidget(self.connect_btn)

        self.disconnect_btn = QPushButton("Disconnect")
        self.disconnect_btn.clicked.connect(self._disconnect)
        layout.addWidget(self.disconnect_btn)

        self.conn_status = QLabel("Not connected")
        layout.addWidget(self.conn_status)
        layout.addStretch()

        # The connection bar sits above the tab widget.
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
        # Placeholder so the POC's scope is visible in the product:
        # these tabs exist in the Tk app and are not ported yet.
        placeholder = QLabel(
            "DHCP, DNS and Directory Info are not part of the "
            "proof of concept.")
        placeholder.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.tabs.addTab(placeholder, "DHCP / DNS / Directory Info")
        self.tabs.setTabEnabled(1, False)
        self._central_layout.addWidget(self.tabs)

    def _build_ad_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)

        splitter = QSplitter(Qt.Orientation.Horizontal)

        self.ad_tree = QTreeWidget()
        self.ad_tree.setHeaderHidden(True)
        self.ad_tree.itemExpanded.connect(self._on_tree_expand)
        self.ad_tree.itemSelectionChanged.connect(self._on_tree_select)
        splitter.addWidget(self.ad_tree)

        right = QWidget()
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(0, 0, 0, 0)

        search_row = QHBoxLayout()
        search_row.addWidget(QLabel("Search:"))
        self.search_edit = QLineEdit()
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.setPlaceholderText(
            "Search the subtree below the selected container")
        self.search_edit.textChanged.connect(self._on_search_changed)
        search_row.addWidget(self.search_edit)
        self.unlock_btn = QPushButton("Unlock")
        self.unlock_btn.clicked.connect(self._unlock_selected)
        search_row.addWidget(self.unlock_btn)
        right_layout.addLayout(search_row)

        self.ad_table = QTableWidget(0, 5)
        self.ad_table.setHorizontalHeaderLabels(
            ["Name", "Type", "Description", "Status", "Locked"])
        self.ad_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows)
        self.ad_table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers)
        self.ad_table.setAlternatingRowColors(True)
        self.ad_table.verticalHeader().setVisible(False)
        self.ad_table.horizontalHeader().setStretchLastSection(True)
        self.ad_table.cellClicked.connect(self._on_table_clicked)
        self.ad_table.cellDoubleClicked.connect(
            self._on_table_double_clicked)
        self.ad_table.itemSelectionChanged.connect(
            self._update_unlock_btn)
        right_layout.addWidget(self.ad_table)

        splitter.addWidget(right)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 3)
        layout.addWidget(splitter)

        self._search_timer = QTimer(self)
        self._search_timer.setSingleShot(True)
        self._search_timer.setInterval(SEARCH_DEBOUNCE_MS)
        self._search_timer.timeout.connect(self._apply_search)
        return tab

    # -- status --------------------------------------------------------

    def set_status(self, message, important=False):
        bar = self.statusBar()
        bar.setStyleSheet(IMPORTANT_STYLE if important else "")
        bar.showMessage(message)

    # -- connection ----------------------------------------------------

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
        self.creds.set(server, domain, username, password,
                       DEFAULT_LDAPS_PORT)
        self._root_dn = client.get_default_naming_context()
        self._current_dn = self._root_dn
        self._set_connected(True)
        self.conn_status.setText("Connected to {}".format(server))
        self.set_status("Connected to {}.".format(server))
        self._build_tree_root()

    def _fail_connect(self, title, message, status_message,
                      select_password=False):
        """Stay cleanly disconnected and say why. With
        select_password, the password text is left in place but
        fully selected with focus in the field — in Qt that is just
        setFocus + selectAll, and it sticks."""
        self.creds.clear()
        self.ad_client = None
        self._set_connected(False)
        self.conn_status.setText(status_message)
        self.set_status(status_message)
        QMessageBox.critical(self, title, message)
        if select_password:
            self.password_edit.setFocus()
            self.password_edit.selectAll()

    def _disconnect(self):
        if self.ad_client is not None:
            self.ad_client.disconnect()
        self._clear_session()
        self.set_status("Disconnected.")

    def _connection_lost(self):
        """The DC closed the connection: clear everything, exactly
        like Disconnect, and say so in the highlighted status bar."""
        self._clear_session()
        self.set_status(
            "Connection to the domain controller was closed. "
            "Please reconnect.", important=True)
        self.password_edit.setFocus()

    def _clear_session(self):
        self.ad_client = None
        self.creds.clear()
        self._root_dn = None
        self._current_dn = None
        self._rows = []
        self._search_mode = False
        self.ad_tree.clear()
        self.ad_table.setRowCount(0)
        with QSignalBlocker(self.search_edit):
            self.search_edit.clear()
        self.password_edit.clear()
        self.conn_status.setText("Not connected")
        self._set_connected(False)

    def _set_connected(self, connected):
        for widget in (self.server_combo, self.domain_edit,
                       self.username_edit, self.password_edit):
            widget.setEnabled(not connected)
        self.connect_btn.setEnabled(not connected)
        self.disconnect_btn.setEnabled(connected)
        self.tabs.setTabEnabled(0, connected)
        self._update_unlock_btn()

    def closeEvent(self, event):  # noqa: N802 - Qt naming
        if self.ad_client is not None:
            self.ad_client.disconnect()
        self.creds.clear()
        super().closeEvent(event)

    # -- AD tree ---------------------------------------------------------

    def _build_tree_root(self):
        self.ad_tree.clear()
        root = QTreeWidgetItem([_domain_label(self._root_dn)])
        root.setData(0, Qt.ItemDataRole.UserRole, self._root_dn)
        self.ad_tree.addTopLevelItem(root)
        self._populate_tree_item(root)
        root.setExpanded(True)
        with QSignalBlocker(self.ad_tree):
            self.ad_tree.setCurrentItem(root)
        self._load_list(self._root_dn)

    def _populate_tree_item(self, item):
        """Replace an item's placeholder with its real container
        children (each given a placeholder of its own)."""
        dn = item.data(0, Qt.ItemDataRole.UserRole)
        item.takeChildren()
        try:
            children = self.ad_client.list_children(dn)
        except ADConnectionLostError:
            self._connection_lost()
            return
        except Exception as exc:  # noqa: BLE001 - shown to the user
            self.set_status(str(exc))
            return
        for child in children:
            if child["type"] not in CONTAINER_TYPES:
                continue
            node = QTreeWidgetItem([child["name"]])
            node.setData(0, Qt.ItemDataRole.UserRole, child["dn"])
            node.addChild(QTreeWidgetItem([""]))  # placeholder
            item.addChild(node)

    def _on_tree_expand(self, item):
        # Populate only while the item still holds just a
        # placeholder child (one child with no DN of its own).
        if item.childCount() == 1 and \
                item.child(0).data(0, Qt.ItemDataRole.UserRole) is None:
            self._populate_tree_item(item)

    def _on_tree_select(self):
        item = self.ad_tree.currentItem()
        if item is None or self.ad_client is None:
            return
        dn = item.data(0, Qt.ItemDataRole.UserRole)
        if dn and dn != self._current_dn:
            self._current_dn = dn
            if not self._search_mode:
                self._load_list(dn)

    def _reveal_in_tree(self, target_dn):
        """Expand/select the tree path from the root to target_dn.
        Returns the tree item, or None if it cannot be found."""
        chain = []
        dn = target_dn
        while dn and dn.lower() != self._root_dn.lower():
            chain.append(dn)
            dn = parent_dn(dn)
        chain.reverse()
        item = self.ad_tree.topLevelItem(0)
        if item is None:
            return None
        for next_dn in chain:
            if item.childCount() == 1 and \
                    item.child(0).data(0, Qt.ItemDataRole.UserRole) is None:
                self._populate_tree_item(item)
                if self.ad_client is None:  # connection lost mid-walk
                    return None
            found = None
            for i in range(item.childCount()):
                child = item.child(i)
                child_dn = child.data(0, Qt.ItemDataRole.UserRole)
                if child_dn and child_dn.lower() == next_dn.lower():
                    found = child
                    break
            if found is None:
                return None
            item = found
            item.setExpanded(True)
        with QSignalBlocker(self.ad_tree):
            self.ad_tree.setCurrentItem(item)
        self.ad_tree.scrollToItem(item)
        return item

    # -- AD list ---------------------------------------------------------

    def _fill_table(self, rows):
        self._rows = rows
        self.ad_table.setRowCount(0)
        for row in rows:
            r = self.ad_table.rowCount()
            self.ad_table.insertRow(r)
            values = [row["name"], row["type"], row["description"],
                      row["status"], "Yes" if row["locked"] else ""]
            for c, value in enumerate(values):
                cell = QTableWidgetItem(value)
                if c == 0:
                    cell.setData(Qt.ItemDataRole.UserRole, row["dn"])
                self.ad_table.setItem(r, c, cell)
        self._update_unlock_btn()

    def _load_list(self, dn):
        if self.ad_client is None:
            return
        try:
            rows = self.ad_client.list_children(dn)
        except ADConnectionLostError:
            self._connection_lost()
            return
        except Exception as exc:  # noqa: BLE001 - shown to the user
            self.set_status(str(exc))
            return
        self._search_mode = False
        self._fill_table(rows)

    def _on_search_changed(self, _text):
        if self.ad_client is not None:
            self._search_timer.start()

    def _apply_search(self):
        if self.ad_client is None:
            return
        text = self.search_edit.text().strip()
        if not text:
            self._search_mode = False
            if self._current_dn:
                self._load_list(self._current_dn)
            return
        base_dn = self._current_dn or self._root_dn
        try:
            rows = self.ad_client.search_objects(base_dn, text)
        except ADConnectionLostError:
            self._connection_lost()
            return
        except Exception as exc:  # noqa: BLE001 - status bar only
            self.set_status(str(exc))
            return
        self._search_mode = True
        self._fill_table(rows)

    def _row_at(self, r):
        if 0 <= r < len(self._rows):
            return self._rows[r]
        return None

    def _on_table_clicked(self, r, _c):
        if not self._search_mode:
            return
        row = self._row_at(r)
        if row is not None:
            self._navigate_to_result(row)

    def _on_table_double_clicked(self, r, _c):
        row = self._row_at(r)
        if row is None:
            return
        if row["type"] in CONTAINER_TYPES:
            self._navigate_to_result(row)
        elif not self._search_mode:
            self.set_status(
                "Properties dialogs are not part of the proof of "
                "concept.")

    def _navigate_to_result(self, row):
        """Move the browse view to a search result's container (or
        into it, for a container result), with the object selected
        — the same behaviour as the Tk app's search."""
        dn = row["dn"]
        if row["type"] in CONTAINER_TYPES:
            target_dn, select_dn = dn, None
        else:
            target_dn, select_dn = parent_dn(dn), dn
        with QSignalBlocker(self.search_edit):
            self.search_edit.clear()
        self._search_mode = False
        self._search_timer.stop()
        if self._reveal_in_tree(target_dn) is None:
            self.set_status("Could not locate {} in the tree.".format(dn))
            return
        self._current_dn = target_dn
        self._load_list(target_dn)
        if select_dn:
            for r, item_row in enumerate(self._rows):
                if item_row["dn"].lower() == select_dn.lower():
                    self.ad_table.selectRow(r)
                    break

    # -- actions ---------------------------------------------------------

    def _update_unlock_btn(self):
        enabled = False
        if self.ad_client is not None:
            r = self.ad_table.currentRow()
            row = self._row_at(r)
            enabled = bool(row and row["type"] == "user"
                           and row["locked"])
        self.unlock_btn.setEnabled(enabled)

    def _unlock_selected(self):
        row = self._row_at(self.ad_table.currentRow())
        if row is None or self.ad_client is None:
            return
        try:
            self.ad_client.unlock_user(row["dn"])
        except ADConnectionLostError:
            self._connection_lost()
            return
        except Exception as exc:  # noqa: BLE001 - shown to the user
            QMessageBox.critical(self, "Unlock failed", str(exc))
            return
        self.set_status("Unlocked {}.".format(row["name"]))
        # Refresh the view so the Locked column reflects it.
        if self._search_mode:
            self._apply_search()
        elif self._current_dn:
            self._load_list(self._current_dn)
