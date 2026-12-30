"""Modal dialogs for the MSAT Qt front end (all QDialogs).

Every dialog follows the same pattern as the Tk dialogs in
``msat.dialogs``: build it, ``exec()`` it, then read ``dlg.result``
(``None`` when cancelled). Validation happens in the dialog and
mirrors the Tk validation messages; server-side errors are reported
by the caller with a message box.
"""

import webbrowser

from PySide6.QtCore import Qt, QTimer, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDialog, QHBoxLayout, QLabel, QLineEdit,
    QListWidget, QMessageBox, QPlainTextEdit, QPushButton, QTableWidget,
    QTableWidgetItem, QTabWidget, QTreeWidget, QTreeWidgetItem,
    QVBoxLayout, QWidget, QAbstractItemView,
)

from msat import updater
from msat.dhcp import normalize_mac, validate_ipv4
from msat.dns import validate_ipv6
from msat.ldap_client import GROUP_TYPES, is_locked_out

CONTAINER_TYPES = ("ou", "container", "domain")


def _dn_label(dn):
    """'OU=IT,DC=example,DC=local' -> 'IT'; 'DC=example,DC=local' -> 'example'."""
    if not dn:
        return ""
    first = dn.split(",", 1)[0]
    if "=" in first:
        return first.split("=", 1)[1].replace("\\,", ",")
    return first


class DialogBase(QDialog):
    """Base class: modal dialog with OK / Cancel and a ``result``."""

    def __init__(self, parent, title, ok_text="OK"):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setModal(True)
        self.result = None
        self._ok_text = ok_text
        self._layout = QVBoxLayout(self)
        self.body = QVBoxLayout()
        self._layout.addLayout(self.body)
        self._buttons = QHBoxLayout()
        self._layout.addLayout(self._buttons)

    # -- body helpers ---------------------------------------------------

    def _row(self, label, default="", show=None, width=None):
        """One labelled entry row; returns the QLineEdit."""
        row = QHBoxLayout()
        lbl = QLabel(label)
        lbl.setMinimumWidth(170)
        row.addWidget(lbl)
        entry = QLineEdit()
        if show:
            entry.setEchoMode(QLineEdit.EchoMode.Password)
        if default:
            entry.setText(default)
        row.addWidget(entry)
        self.body.addLayout(row)
        return entry

    def _combo_row(self, label, values, default=""):
        row = QHBoxLayout()
        lbl = QLabel(label)
        lbl.setMinimumWidth(170)
        row.addWidget(lbl)
        combo = QComboBox()
        combo.addItems(list(values))
        if default:
            combo.setCurrentText(default)
        row.addWidget(combo)
        self.body.addLayout(row)
        return combo

    def _label(self, text, italic=False):
        lbl = QLabel(text)
        if italic:
            font = lbl.font()
            font.setItalic(True)
            lbl.setFont(font)
        lbl.setWordWrap(True)
        self.body.addWidget(lbl)
        return lbl

    # -- buttons / outcome ------------------------------------------------

    def _finish_buttons(self, extra_buttons=()):
        """Add the standard OK/Cancel row (call after building the body)."""
        for text, command in extra_buttons:
            btn = QPushButton(text)
            btn.clicked.connect(command)
            self._buttons.addWidget(btn)
        self._buttons.addStretch()
        cancel = QPushButton("Cancel")
        cancel.clicked.connect(self._on_cancel)
        self._buttons.addWidget(cancel)
        self._ok_button = QPushButton(self._ok_text)
        self._ok_button.setDefault(True)
        self._ok_button.clicked.connect(self._on_ok)
        self._buttons.addWidget(self._ok_button)

    def _on_ok(self):
        if self.validate():
            self.result = self.collect()
            self.accept()

    def _on_cancel(self):
        self.result = None
        self.reject()

    def validate(self):
        return True

    def collect(self):
        return {}


def _need(entry, label, parent):
    value = entry.text().strip()
    if not value:
        QMessageBox.warning(parent, "Missing value",
                            "{} is required.".format(label))
        entry.setFocus()
        return None
    return value


# --------------------------------------------------------------------------
# AD object creation
# --------------------------------------------------------------------------

class NewUserDialog(DialogBase):
    def __init__(self, parent, ou_dn):
        super().__init__(parent, "New User", ok_text="Create")
        self.sam = self._row("Username (sAMAccountName)")
        self.given = self._row("First name")
        self.sn = self._row("Last name")
        self.display = self._row("Display name")
        self.password = self._row("Password", show="*")
        self.confirm = self._row("Confirm password", show="*")
        self.ou = self._row("Organizational Unit (DN)", ou_dn)
        self.must_change = QCheckBox(
            "User must change password at next logon")
        self.must_change.setChecked(True)
        self.body.addWidget(self.must_change)
        self._finish_buttons()

    def validate(self):
        if _need(self.sam, "Username", self) is None:
            return False
        sam = self.sam.text().strip()
        if any(c in sam for c in ' "/\\[]:;|=,+*?<>@'):
            QMessageBox.warning(
                self, "Invalid username",
                "sAMAccountName may not contain spaces or "
                '"/\\[]:;|=,+*?<>@ characters.')
            return False
        pw = self.password.text()
        if not pw:
            QMessageBox.warning(
                self, "Missing value",
                "Password is required (the account is created enabled).")
            return False
        if pw != self.confirm.text():
            QMessageBox.warning(
                self, "Password mismatch",
                "The two passwords do not match.")
            return False
        if _need(self.ou, "Organizational Unit", self) is None:
            return False
        return True

    def collect(self):
        return {
            "sam": self.sam.text().strip(),
            "given": self.given.text().strip(),
            "sn": self.sn.text().strip(),
            "display": self.display.text().strip(),
            "password": self.password.text(),
            "ou": self.ou.text().strip(),
            "must_change": self.must_change.isChecked(),
        }


class NewComputerDialog(DialogBase):
    def __init__(self, parent, ou_dn):
        super().__init__(parent, "New Computer", ok_text="Create")
        self.name = self._row("Computer name")
        self.description = self._row("Description")
        self.ou = self._row("Organizational Unit (DN)", ou_dn)
        self._finish_buttons()

    def validate(self):
        return _need(self.name, "Computer name", self) is not None \
            and _need(self.ou, "Organizational Unit", self) is not None

    def collect(self):
        return {"name": self.name.text().strip(),
                "description": self.description.text().strip(),
                "ou": self.ou.text().strip()}


class NewGroupDialog(DialogBase):
    def __init__(self, parent, ou_dn):
        super().__init__(parent, "New Group", ok_text="Create")
        self.name = self._row("Group name")
        self.sam = self._row("Group sAMAccountName")
        self.gtype = self._combo_row("Group type", list(GROUP_TYPES),
                                     "Global security")
        self.description = self._row("Description")
        self.ou = self._row("Organizational Unit (DN)", ou_dn)
        self._finish_buttons()

    def validate(self):
        return _need(self.name, "Group name", self) is not None \
            and _need(self.sam, "Group sAMAccountName", self) is not None \
            and _need(self.ou, "Organizational Unit", self) is not None

    def collect(self):
        return {"name": self.name.text().strip(),
                "sam": self.sam.text().strip(),
                "group_type": self.gtype.currentText().strip(),
                "description": self.description.text().strip(),
                "ou": self.ou.text().strip()}


class ResetPasswordDialog(DialogBase):
    def __init__(self, parent, target_name):
        super().__init__(parent,
                         "Reset Password — {}".format(target_name),
                         ok_text="Reset Password")
        self.password = self._row("New password", show="*")
        self.confirm = self._row("Confirm password", show="*")
        self.must_change = QCheckBox(
            "User must change password at next logon")
        self.must_change.setChecked(False)
        self.body.addWidget(self.must_change)
        self._finish_buttons()

    def validate(self):
        if not self.password.text():
            QMessageBox.warning(self, "Missing value",
                                "New password is required.")
            return False
        if self.password.text() != self.confirm.text():
            QMessageBox.warning(self, "Password mismatch",
                                "The two passwords do not match.")
            return False
        return True

    def collect(self):
        return {"password": self.password.text(),
                "must_change": self.must_change.isChecked()}


class _SearchPickDialog(DialogBase):
    """Shared search-and-pick dialog (group / member search)."""

    _empty_query_message = "Type part of a name first."
    _no_results_text = "(no results found)"

    def __init__(self, parent, title, ok_text, field_label, search_fn):
        super().__init__(parent, title, ok_text=ok_text)
        self._search_fn = search_fn
        self._results = []
        row = QHBoxLayout()
        lbl = QLabel(field_label)
        lbl.setMinimumWidth(170)
        row.addWidget(lbl)
        self.query = QLineEdit()
        row.addWidget(self.query)
        search_btn = QPushButton("Search")
        search_btn.clicked.connect(self._do_search)
        row.addWidget(search_btn)
        self.body.addLayout(row)
        self.listbox = QListWidget()
        self.listbox.itemDoubleClicked.connect(lambda _i: self._on_ok())
        self.body.addWidget(self.listbox)
        self._finish_buttons()

    def _format(self, entry):
        return entry["name"]

    def _do_search(self):
        query = self.query.text().strip()
        if not query:
            QMessageBox.information(self, "Search",
                                    self._empty_query_message)
            return
        try:
            self._results = self._search_fn(query)
        except Exception as exc:  # noqa: BLE001 - shown to the user
            QMessageBox.critical(self, "Search failed", str(exc))
            return
        self.listbox.clear()
        for entry in self._results:
            self.listbox.addItem(self._format(entry))
        if not self._results:
            self.listbox.addItem(self._no_results_text)

    def validate(self):
        row = self.listbox.currentRow()
        if row < 0 or not self._results or row >= len(self._results):
            QMessageBox.warning(self, self._no_selection_title,
                                self._no_selection_message)
            return False
        return True

    def collect(self):
        return self._results[self.listbox.currentRow()]


class AddToGroupDialog(_SearchPickDialog):
    """Search for a group, pick one, and add the selected object to it."""

    _empty_query_message = "Type part of a group name first."
    _no_results_text = "(no groups found)"
    _no_selection_title = "No group selected"
    _no_selection_message = "Search for a group and select one first."

    def __init__(self, parent, search_fn):
        super().__init__(parent, "Add to Group", "Add to Group",
                         "Group name", search_fn)

    def _format(self, entry):
        return "{} ({})".format(entry["name"], entry["sam"])


class MemberPickerDialog(_SearchPickDialog):
    """Search for a user or group and pick one to add as a member."""

    _empty_query_message = "Type part of a name first."
    _no_results_text = "(no users or groups found)"
    _no_selection_title = "No member selected"
    _no_selection_message = ("Search for a user or group and select "
                             "one first.")

    def __init__(self, parent, search_fn):
        super().__init__(parent, "Add Member", "Add", "Name", search_fn)

    def _format(self, entry):
        label = "{} ({})".format(entry["name"], entry.get("sam") or "")
        if entry.get("type"):
            label += " — {}".format(entry["type"].capitalize())
        return label


# --------------------------------------------------------------------------
# Move an AD object to another OU
# --------------------------------------------------------------------------

class MoveObjectDialog(DialogBase):
    """Move a leaf object (user, computer, group) to another OU.

    Shows the object's current location (read-only) and a picker
    tree of the OU/container hierarchy to choose the destination.
    The tree lists containers only — never leaf objects — and loads
    children lazily as nodes are expanded. The object's current
    parent OU is marked as the current location; picking it disables
    Move (a move to the same parent is a no-op). The full destination
    DN is shown under the tree.
    """

    def __init__(self, parent, client, domain_dn, object_dn, object_name,
                 object_type, current_parent_dn):
        super().__init__(parent, "Move — {}".format(object_name),
                         ok_text="Move")
        self._client = client
        self._domain_dn = domain_dn
        self._current_parent_dn = current_parent_dn
        self._selected_dn = None

        info = QVBoxLayout()
        self._object_label = QLabel(
            "Object: {} ({})".format(object_name, object_type))
        info.addWidget(self._object_label)
        self._current_label = QLabel(
            "Current location: {}".format(current_parent_dn))
        info.addWidget(self._current_label)
        self.body.addLayout(info)

        self.body.addWidget(QLabel("Destination OU:"))
        self.tree = QTreeWidget()
        self.tree.setHeaderHidden(True)
        self.tree.itemExpanded.connect(self._on_expand)
        self.tree.itemSelectionChanged.connect(self._on_select)
        self.body.addWidget(self.tree)
        root = QTreeWidgetItem([self._label_for(domain_dn)])
        root.setData(0, Qt.ItemDataRole.UserRole, domain_dn)
        self.tree.addTopLevelItem(root)
        self._add_placeholder(root)
        self._populate(root)

        self.dest_label = QLabel("Destination: (none selected)")
        self.body.addWidget(self.dest_label)
        self._finish_buttons()
        # Nothing is selected yet, so Move starts disabled.
        self._ok_button.setEnabled(False)
        self.tree.setFocus()

    def _label_for(self, dn):
        """Tree label for a container; the current parent is marked."""
        label = _dn_label(dn)
        if dn.lower() == self._current_parent_dn.lower():
            label += "  (current location)"
        return label

    @staticmethod
    def _add_placeholder(item):
        item.addChild(QTreeWidgetItem(["Loading…"]))

    @staticmethod
    def _has_placeholder(item):
        return item.childCount() == 1 and \
            item.child(0).data(0, Qt.ItemDataRole.UserRole) is None

    def _populate(self, item):
        """Replace an item's placeholder with its container children."""
        if not self._has_placeholder(item):
            return
        dn = item.data(0, Qt.ItemDataRole.UserRole)
        item.takeChildren()
        try:
            entries = self._client.list_children(dn)
        except Exception as exc:  # noqa: BLE001 - shown to the user
            self._add_placeholder(item)
            QMessageBox.critical(self, "Load failed", str(exc))
            return
        for entry in entries:
            if entry.get("type") not in CONTAINER_TYPES:
                continue
            child_dn = entry["dn"]
            node = QTreeWidgetItem([self._label_for(child_dn)])
            node.setData(0, Qt.ItemDataRole.UserRole, child_dn)
            item.addChild(node)
            self._add_placeholder(node)

    def _on_expand(self, item):
        self._populate(item)

    def _on_select(self):
        item = self.tree.currentItem()
        self._selected_dn = (
            item.data(0, Qt.ItemDataRole.UserRole) if item else None)
        self._update_destination()

    def _update_destination(self):
        """Show the selected destination DN and enable/disable Move."""
        dn = self._selected_dn
        if not dn:
            self.dest_label.setText("Destination: (none selected)")
            self._ok_button.setEnabled(False)
            return
        if dn.lower() == self._current_parent_dn.lower():
            self.dest_label.setText(
                "Destination: {} (current location — pick a "
                "different OU)".format(dn))
            self._ok_button.setEnabled(False)
        else:
            self.dest_label.setText("Destination: {}".format(dn))
            self._ok_button.setEnabled(True)

    def validate(self):
        if not self._selected_dn:
            QMessageBox.warning(self, "No destination selected",
                                "Select a destination OU first.")
            return False
        if self._selected_dn.lower() == self._current_parent_dn.lower():
            QMessageBox.warning(
                self, "Same location",
                "The object is already in this OU. Pick a different "
                "destination.")
            return False
        return True

    def collect(self):
        return {"destination_dn": self._selected_dn}


# --------------------------------------------------------------------------
# AD object properties (General + Attribute Editor)
# --------------------------------------------------------------------------

def _attr_display_text(attr, values, binary, readonly=False):
    """Display text for one Attribute Editor row."""
    if values is None:
        text = "(cleared — will be deleted on Save)"
    elif not values:
        text = "(no value)"
    else:
        text = "; ".join(values)
    if binary:
        text = "(binary, read-only) " + text
    elif readonly:
        text = "(read-only) " + text
    return text


class EditAttributeDialog(QDialog):
    """Popup to edit one attribute's values (one value per line).

    ``outcome`` is None when cancelled, "ok" when OK was pressed
    (``values`` holds the new values, or None to clear the
    attribute), and "clear" when the Clear attribute button was
    used (``values`` is None).
    """

    def __init__(self, parent, attr, values):
        super().__init__(parent)
        self.setWindowTitle("Edit — {}".format(attr))
        self.setModal(True)
        self.outcome = None
        self.values = None
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel(
            "One value per line. Leave empty to clear the attribute."))
        self.text = QPlainTextEdit()
        self.text.setPlainText("\n".join(values or []))
        layout.addWidget(self.text)
        buttons = QHBoxLayout()
        clear_btn = QPushButton("Clear attribute")
        clear_btn.clicked.connect(self._on_clear)
        buttons.addWidget(clear_btn)
        buttons.addStretch()
        cancel_btn = QPushButton("Cancel")
        cancel_btn.clicked.connect(self.reject)
        buttons.addWidget(cancel_btn)
        ok_btn = QPushButton("OK")
        ok_btn.setDefault(True)
        ok_btn.clicked.connect(self._on_ok)
        buttons.addWidget(ok_btn)
        layout.addLayout(buttons)

    def _on_ok(self):
        lines = [line.strip()
                 for line in self.text.toPlainText().splitlines()]
        lines = [line for line in lines if line]
        self.values = lines if lines else None
        self.outcome = "ok"
        self.accept()

    def _on_clear(self):
        self.values = None
        self.outcome = "clear"
        self.accept()


class AttributeEditorMixin:
    """The Attribute Editor tab shared by the properties dialogs.

    Expects the host dialog to provide ``_values`` ({attr: [values]
    or None}), ``_binary`` ({attr: bool}), ``_sync_general_entry``
    and optionally ``READONLY_ATTRS`` / ``_readonly_edit_message``.
    """

    READONLY_ATTRS = ()

    def _build_editor_tab(self, tabs, note_text):
        editor = QWidget()
        layout = QVBoxLayout(editor)
        note = QLabel(note_text)
        note_font = note.font()
        note_font.setItalic(True)
        note.setFont(note_font)
        note.setWordWrap(True)
        layout.addWidget(note)
        search_row = QHBoxLayout()
        search_row.addWidget(QLabel("Search:"))
        self._attr_search = QLineEdit()
        self._attr_search.setClearButtonEnabled(True)
        self._attr_search.textChanged.connect(
            lambda _t: self._fill_attr_table())
        search_row.addWidget(self._attr_search)
        layout.addLayout(search_row)
        self._attr_table = QTableWidget(0, 2)
        self._attr_table.setHorizontalHeaderLabels(["Attribute", "Value"])
        self._attr_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows)
        self._attr_table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers)
        self._attr_table.verticalHeader().setVisible(False)
        self._attr_table.horizontalHeader().setStretchLastSection(True)
        self._attr_table.cellDoubleClicked.connect(
            lambda _r, _c: self._on_edit_attr())
        layout.addWidget(self._attr_table)
        edit_btn = QPushButton("Edit…")
        edit_btn.clicked.connect(self._on_edit_attr)
        layout.addWidget(edit_btn)
        tabs.addTab(editor, "Attribute Editor")
        self._fill_attr_table()

    def _fill_attr_table(self):
        """Refill the attribute table from the working copy.

        Filtering only changes which rows are shown; ``_values``
        (including pending edits) is untouched.
        """
        needle = (self._attr_search.text() or "").strip().lower()
        readonly = set(self.READONLY_ATTRS)
        self._attr_table.setRowCount(0)
        for attr in sorted(self._values):
            text = _attr_display_text(
                attr, self._values.get(attr), self._binary.get(attr),
                attr in readonly)
            if needle and needle not in attr.lower() \
                    and needle not in text.lower():
                continue
            r = self._attr_table.rowCount()
            self._attr_table.insertRow(r)
            name_item = QTableWidgetItem(attr)
            name_item.setData(Qt.ItemDataRole.UserRole, attr)
            self._attr_table.setItem(r, 0, name_item)
            self._attr_table.setItem(r, 1, QTableWidgetItem(text))

    def _selected_attr(self):
        r = self._attr_table.currentRow()
        if r < 0:
            return None
        item = self._attr_table.item(r, 0)
        return item.data(Qt.ItemDataRole.UserRole) if item else None

    def _on_edit_attr(self):
        attr = self._selected_attr()
        if not attr:
            QMessageBox.information(self, "Nothing selected",
                                    "Select an attribute first.")
            return
        self._edit_attribute(attr)

    def _edit_attribute(self, attr):
        if attr in self.READONLY_ATTRS:
            QMessageBox.information(
                self, "Read-only attribute",
                self._readonly_edit_message(attr))
            return
        if self._binary.get(attr):
            QMessageBox.information(
                self, "Read-only attribute",
                "'{}' is a binary attribute and cannot be "
                "edited.".format(attr))
            return
        dlg = EditAttributeDialog(self, attr, self._values.get(attr) or [])
        dlg.exec()
        if dlg.outcome is None:
            return
        self._values[attr] = dlg.values
        self._fill_attr_table()
        self._sync_general_entry(attr)

    def _readonly_edit_message(self, attr):
        return "'{}' is read-only and cannot be edited.".format(attr)


def _pull_general_into_values(dialog):
    """Pull the General tab into the working values (Tk parity).

    These attributes are single-valued in AD; if one somehow had
    extra values, keep them after the edited first value rather than
    dropping them.
    """
    for attr, entry in dialog._general_entries.items():
        if attr in getattr(dialog, "GENERAL_SKIP", ()):
            continue
        text = entry.text().strip()
        orig = dialog._original.get(attr, {"values": []})["values"]
        if not text:
            dialog._values[attr] = None
        elif len(orig) > 1:
            dialog._values[attr] = [text] + list(orig[1:])
        else:
            dialog._values[attr] = [text]


def _compute_changes(dialog, skip=()):
    """{attr: new values} for attributes that actually changed.

    A None/empty new value means "clear the attribute" and is only
    a change when the original had values.
    """
    changes = {}
    for attr, new_values in dialog._values.items():
        if attr in skip:
            continue
        orig = list(dialog._original.get(attr, {"values": []})["values"]
                    or [])
        if new_values is None or new_values == []:
            if orig:
                changes[attr] = None
        elif list(new_values) != orig:
            changes[attr] = list(new_values)
    return changes


class _PropertiesBase(QDialog):
    """Shared Save/Cancel plumbing for the properties dialogs."""

    def __init__(self, parent, display_name):
        super().__init__(parent)
        self.setWindowTitle("Properties — {}".format(display_name))
        self.setModal(True)
        self.result = None
        self.setMinimumSize(620, 500)
        self._layout = QVBoxLayout(self)
        self.tabs = QTabWidget()
        self._layout.addWidget(self.tabs)
        buttons = QHBoxLayout()
        buttons.addStretch()
        cancel = QPushButton("Cancel")
        cancel.clicked.connect(self._on_cancel)
        buttons.addWidget(cancel)
        save = QPushButton("Save")
        save.setDefault(True)
        save.clicked.connect(self._on_save)
        buttons.addWidget(save)
        self._layout.addLayout(buttons)

    def _on_cancel(self):
        self.result = None
        self.reject()


class UserPropertiesDialog(_PropertiesBase, AttributeEditorMixin):
    """View/edit a user's AD attributes (General + Attribute Editor).

    ``attributes`` is the dict from ADClient.get_object_attributes:
    ``{attr: {"values": [str, ...], "binary": bool}}``. ``result`` is
    a dict ``{attr: new_value_or_list_or_None}`` of CHANGED attributes
    only (None = clear the attribute), or None when cancelled. The
    caller writes it back with ADClient.modify_object.
    """

    GENERAL_FIELDS = (
        ("displayName", "Display name"),
        ("givenName", "First name"),
        ("sn", "Last name"),
        ("sAMAccountName", "Username (sAMAccountName)"),
        ("mail", "Email"),
        ("telephoneNumber", "Telephone"),
        ("title", "Title"),
        ("department", "Department"),
        ("company", "Company"),
        ("description", "Description"),
        ("physicalDeliveryOfficeName", "Office"),
    )
    # sAMAccountName is shown read-only (renaming an account is
    # risky) and never pulled into the working values on Save.
    GENERAL_SKIP = ("sAMAccountName",)

    def __init__(self, parent, display_name, attributes):
        super().__init__(parent, display_name)
        self._original = attributes
        self._values = {attr: list(info["values"])
                        for attr, info in attributes.items()}
        self._binary = {attr: info["binary"]
                        for attr, info in attributes.items()}
        self._build_general_tab()
        self._build_editor_tab(
            self.tabs,
            "All attributes. Double-click (or Edit) to change a "
            "value; binary attributes are read-only.")

    def _build_general_tab(self):
        general = QWidget()
        layout = QVBoxLayout(general)
        self._general_entries = {}
        for attr, label in self.GENERAL_FIELDS:
            row = QHBoxLayout()
            lbl = QLabel(label)
            lbl.setMinimumWidth(200)
            row.addWidget(lbl)
            entry = QLineEdit()
            values = self._values.get(attr) or []
            if values:
                entry.setText(values[0])
            if attr == "sAMAccountName":
                entry.setEnabled(False)
            row.addWidget(entry)
            layout.addLayout(row)
            self._general_entries[attr] = entry
        # Lockout state is read-only display, not an editable field:
        # it comes from msDS-User-Account-Control-Computed (the
        # DC-computed effective lockout, as ADUC reports it), falling
        # back to lockoutTime. It is deliberately NOT in
        # _general_entries, so Save never writes it back.
        row = QHBoxLayout()
        lbl = QLabel("Locked out")
        lbl.setMinimumWidth(200)
        row.addWidget(lbl)
        self._lockout_entry = QLineEdit(
            "Yes" if is_locked_out(self._original) else "No")
        self._lockout_entry.setEnabled(False)
        row.addWidget(self._lockout_entry)
        layout.addLayout(row)
        layout.addStretch()
        self.tabs.addTab(general, "General")

    def _sync_general_entry(self, attr):
        """Keep a General-tab field in step with an Attribute Editor edit."""
        entry = self._general_entries.get(attr)
        if entry is None:
            return
        values = self._values.get(attr) or []
        entry.setText(values[0] if values else "")

    def _on_save(self):
        _pull_general_into_values(self)
        self.result = _compute_changes(self)
        self.accept()


_GROUP_TYPE_LABELS = {value: label for label, value in GROUP_TYPES.items()}


class GroupPropertiesDialog(_PropertiesBase, AttributeEditorMixin):
    """View/edit a group's attributes and manage its members.

    Membership changes are applied immediately inside the dialog;
    only the General/Attribute Editor attribute changes are in
    ``result`` (the ``member`` attribute never is). ``membership_changes``
    lists the membership changes applied during this dialog as
    [("added"/"removed", display_label)] so the caller can confirm
    them in the main window status bar.
    """

    GENERAL_FIELDS = (
        ("displayName", "Display name"),
        ("description", "Description"),
        ("mail", "Email"),
    )
    # Membership is managed on the Members tab, applied immediately.
    READONLY_ATTRS = ("member",)

    def __init__(self, parent, display_name, attributes, client, base_dn,
                 group_dn, members):
        super().__init__(parent, display_name)
        self.result = None
        self.membership_changes = []
        self._client = client
        self._base_dn = base_dn
        self._group_dn = group_dn
        self._original = attributes
        self._values = {attr: list(info["values"])
                        for attr, info in attributes.items()}
        self._binary = {attr: info["binary"]
                        for attr, info in attributes.items()}
        # Ordered member DNs (the working membership) and the resolved
        # display info for them.
        self._member_dns = list(self._values.get("member") or [])
        self._members = {info["dn"].lower(): info for info in (members or [])}
        self._build_general_tab()
        self._build_members_tab()
        self._build_editor_tab(
            self.tabs,
            "All attributes. Double-click (or Edit) to change a "
            "value; binary attributes are read-only. Membership is "
            "managed on the Members tab.")

    # -- General ---------------------------------------------------------

    def _build_general_tab(self):
        general = QWidget()
        layout = QVBoxLayout(general)
        self._general_entries = {}
        for attr, label in self.GENERAL_FIELDS:
            row = QHBoxLayout()
            lbl = QLabel(label)
            lbl.setMinimumWidth(200)
            row.addWidget(lbl)
            entry = QLineEdit()
            values = self._values.get(attr) or []
            if values:
                entry.setText(values[0])
            row.addWidget(entry)
            layout.addLayout(row)
            self._general_entries[attr] = entry
        sam = (self._values.get("sAMAccountName") or [""])[0]
        self._readonly_row(layout, "Username (sAMAccountName)", sam)
        self._readonly_row(layout, "Group type", self._group_type_label())
        dn = (self._values.get("distinguishedName") or [self._group_dn])[0]
        self._readonly_row(layout, "Distinguished name", dn)
        layout.addStretch()
        self.tabs.addTab(general, "General")

    @staticmethod
    def _readonly_row(layout, label, value):
        row = QHBoxLayout()
        lbl = QLabel(label)
        lbl.setMinimumWidth(200)
        row.addWidget(lbl)
        entry = QLineEdit(value or "")
        entry.setEnabled(False)
        row.addWidget(entry)
        layout.addLayout(row)

    def _group_type_label(self):
        values = self._values.get("groupType") or []
        if not values:
            return ""
        try:
            code = int(values[0])
        except (TypeError, ValueError):
            return str(values[0])
        return _GROUP_TYPE_LABELS.get(code, "Group type {}".format(code))

    # -- Members ----------------------------------------------------------

    def _build_members_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        note = QLabel("Membership changes apply immediately.")
        note_font = note.font()
        note_font.setItalic(True)
        note.setFont(note_font)
        layout.addWidget(note)
        self._member_table = QTableWidget(0, 3)
        self._member_table.setHorizontalHeaderLabels(
            ["Name", "Username", "Type"])
        self._member_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows)
        self._member_table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers)
        self._member_table.verticalHeader().setVisible(False)
        self._member_table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self._member_table)
        self._fill_members()
        btns = QHBoxLayout()
        add_btn = QPushButton("Add…")
        add_btn.clicked.connect(self._on_add_member)
        btns.addWidget(add_btn)
        remove_btn = QPushButton("Remove")
        remove_btn.clicked.connect(self._on_remove_member)
        btns.addWidget(remove_btn)
        btns.addStretch()
        layout.addLayout(btns)
        self._member_status = QLabel("")
        self._member_status.setWordWrap(True)
        layout.addWidget(self._member_status)
        self.tabs.addTab(tab, "Members")

    def _fill_members(self):
        self._member_table.setRowCount(0)
        for dn in self._member_dns:
            info = self._members.get(dn.lower())
            if info is None:
                name, sam, kind = dn, "", ""
            else:
                name = info.get("display_name") or info.get("name") or dn
                sam = info.get("sam") or ""
                kind = (info.get("type") or "").capitalize()
            r = self._member_table.rowCount()
            self._member_table.insertRow(r)
            name_item = QTableWidgetItem(name)
            name_item.setData(Qt.ItemDataRole.UserRole, dn)
            self._member_table.setItem(r, 0, name_item)
            self._member_table.setItem(r, 1, QTableWidgetItem(sam))
            self._member_table.setItem(r, 2, QTableWidgetItem(kind))

    def _selected_member_dn(self):
        r = self._member_table.currentRow()
        if r < 0:
            return None
        item = self._member_table.item(r, 0)
        return item.data(Qt.ItemDataRole.UserRole) if item else None

    def _on_add_member(self):
        def search(query):
            users = self._client.search_users(self._base_dn, query)
            groups = self._client.search_groups(self._base_dn, query)
            seen, out = set(), []
            for entry in users + groups:
                if entry["dn"].lower() not in seen:
                    seen.add(entry["dn"].lower())
                    out.append(entry)
            return out

        dlg = MemberPickerDialog(self, search)
        dlg.exec()
        if not dlg.result:
            return
        entry = dlg.result
        member_dn = entry["dn"]
        label = entry.get("display_name") or entry.get("name") or member_dn
        if member_dn.lower() in [d.lower() for d in self._member_dns]:
            QMessageBox.information(
                self, "Already a member",
                "'{}' is already a member of this group.".format(label))
            return
        try:
            self._client.add_group_member(self._group_dn, member_dn)
        except Exception as exc:  # noqa: BLE001 - shown to the user
            QMessageBox.critical(self, "Add member failed", str(exc))
            return
        self._member_dns.append(member_dn)
        self._members[member_dn.lower()] = entry
        self._values["member"] = list(self._member_dns)
        self._fill_members()
        self._fill_attr_table()
        self.membership_changes.append(("added", label))
        self._member_status.setText(
            "Added '{}' to the group.".format(label))

    def _on_remove_member(self):
        dn = self._selected_member_dn()
        if not dn:
            QMessageBox.information(self, "Nothing selected",
                                    "Select a member first.")
            return
        info = self._members.get(dn.lower())
        label = (info.get("display_name") or info.get("name") or dn) \
            if info else dn
        if QMessageBox.question(
                self, "Remove member",
                "Remove '{}' from this group?".format(label)) != \
                QMessageBox.StandardButton.Yes:
            return
        try:
            self._client.remove_group_member(self._group_dn, dn)
        except Exception as exc:  # noqa: BLE001 - shown to the user
            QMessageBox.critical(self, "Remove member failed", str(exc))
            return
        self._member_dns = [d for d in self._member_dns
                            if d.lower() != dn.lower()]
        self._values["member"] = list(self._member_dns)
        self._fill_members()
        self._fill_attr_table()
        self.membership_changes.append(("removed", label))
        self._member_status.setText(
            "Removed '{}' from the group.".format(label))

    # -- Attribute Editor -------------------------------------------------

    def _readonly_edit_message(self, attr):
        return ("'member' is managed on the Members tab and cannot be "
                "edited here.")

    def _sync_general_entry(self, attr):
        """Keep a General-tab field in step with an Attribute Editor edit."""
        entry = self._general_entries.get(attr)
        if entry is None:
            return
        values = self._values.get(attr) or []
        entry.setText(values[0] if values else "")

    def _on_save(self):
        _pull_general_into_values(self)
        # Membership is applied immediately on the Members tab and
        # is never written back as a whole-list REPLACE here.
        self.result = _compute_changes(self, skip=("member",))
        self.accept()


# --------------------------------------------------------------------------
# DHCP / DNS
# --------------------------------------------------------------------------

class AddReservationDialog(DialogBase):
    def __init__(self, parent, scope_id):
        super().__init__(parent, "Add DHCP Reservation",
                         ok_text="Add Reservation")
        # Wide enough that a device FQDN fits in the Name field
        # without scrolling (Michael's live-test note).
        self.setMinimumWidth(520)
        self._label("Scope: {}".format(scope_id))
        self.ip = self._row("IP address")
        self.mac = self._row("MAC address")
        self.name = self._row("Name")
        self.description = self._row("Description")
        self._finish_buttons()

    def validate(self):
        try:
            validate_ipv4(self.ip.text().strip())
        except ValueError as exc:
            QMessageBox.warning(self, "Invalid IP address", str(exc))
            return False
        try:
            normalize_mac(self.mac.text().strip())
        except ValueError as exc:
            QMessageBox.warning(self, "Invalid MAC address", str(exc))
            return False
        return _need(self.name, "Name", self) is not None

    def collect(self):
        return {"ip": self.ip.text().strip(),
                "mac": self.mac.text().strip(),
                "name": self.name.text().strip(),
                "description": self.description.text().strip()}


class EditReservationDialog(DialogBase):
    """Edit an existing DHCP reservation (same fields as Add).

    Pre-filled with the reservation's current values. Changing the
    IP address, Name or Description updates it in place; changing
    the MAC recreates the reservation (remove + re-add), because
    Set-DhcpServerv4Reservation identifies a reservation by its
    ClientId and cannot rename it.
    """

    def __init__(self, parent, scope_id, reservation):
        super().__init__(parent, "Edit DHCP Reservation",
                         ok_text="Save Reservation")
        self.setMinimumWidth(520)
        self._label("Scope: {}".format(scope_id))
        self.ip = self._row("IP address", reservation.get("IPAddress", ""))
        self.mac = self._row("MAC address", reservation.get("ClientId", ""))
        self.name = self._row("Name", reservation.get("Name", ""))
        self.description = self._row("Description",
                                     reservation.get("Description", ""))
        self._label(
            "Note: changing the MAC address recreates the "
            "reservation (remove + re-add).", italic=True)
        self._finish_buttons()

    def validate(self):
        try:
            validate_ipv4(self.ip.text().strip())
        except ValueError as exc:
            QMessageBox.warning(self, "Invalid IP address", str(exc))
            return False
        try:
            normalize_mac(self.mac.text().strip())
        except ValueError as exc:
            QMessageBox.warning(self, "Invalid MAC address", str(exc))
            return False
        return _need(self.name, "Name", self) is not None

    def collect(self):
        return {"ip": self.ip.text().strip(),
                "mac": self.mac.text().strip(),
                "name": self.name.text().strip(),
                "description": self.description.text().strip()}


class _SelectAllOnFocusEdit(QLineEdit):
    """A line edit that selects its whole text when it gains focus."""

    def focusInEvent(self, event):  # noqa: N802 - Qt naming
        super().focusInEvent(event)
        # Defer to the next event-loop pass: the click that focused
        # the field positions the insertion cursor after FocusIn, so
        # selecting in the same pass would be overwritten.
        QTimer.singleShot(0, self.selectAll)


class AddRecordDialog(DialogBase):
    """Add a DNS record. The data field's label follows the record type."""

    _DATA_LABELS = {"A": "IPv4 address",
                    "CNAME": "Target hostname (alias)",
                    "PTR": "Target hostname (PTR domain name)",
                    "MX": "Mail exchange host"}

    def __init__(self, parent, zone_name):
        super().__init__(parent, "Add DNS Record", ok_text="Add Record")
        self._label("Zone: {}".format(zone_name))
        self.rtype = self._combo_row("Record type",
                                     ["A", "CNAME", "PTR", "MX"], "A")
        self.rtype.currentTextChanged.connect(
            lambda _t: self._update_labels())
        # The name field starts with "@" (the zone apex): a real,
        # valid value — leaving it creates an apex record — and
        # focusing the field selects it, so typing a name replaces it.
        row = QHBoxLayout()
        lbl = QLabel("Record name")
        lbl.setMinimumWidth(170)
        row.addWidget(lbl)
        self.name = _SelectAllOnFocusEdit()
        self.name.setText("@")
        row.addWidget(self.name)
        self.body.addLayout(row)
        self.data_label = QLabel("IPv4 address")
        self.body.addWidget(self.data_label)
        self.data = QLineEdit()
        self.body.addWidget(self.data)
        self.pref_label = QLabel("Preference")
        self.body.addWidget(self.pref_label)
        self.preference = QLineEdit()
        self.body.addWidget(self.preference)
        self.ttl = self._row("TTL in seconds (optional)")
        self._update_labels()
        self._finish_buttons()

    def _update_labels(self):
        rtype = self.rtype.currentText()
        self.data_label.setText(
            self._DATA_LABELS.get(rtype, "Record data"))
        is_mx = rtype == "MX"
        self.pref_label.setVisible(is_mx)
        self.preference.setVisible(is_mx)

    def validate(self):
        if _need(self.name, "Record name", self) is None:
            return False
        if _need(self.data, "Record data", self) is None:
            return False
        if self.rtype.currentText() == "A":
            try:
                validate_ipv4(self.data.text().strip())
            except ValueError as exc:
                QMessageBox.warning(self, "Invalid IP address", str(exc))
                return False
        if self.rtype.currentText() == "MX":
            try:
                int(self.preference.text().strip())
            except ValueError:
                QMessageBox.warning(self, "Invalid preference",
                                    "MX preference must be a number.")
                return False
        if self.ttl.text().strip():
            try:
                ttl_value = int(self.ttl.text().strip())
            except ValueError:
                QMessageBox.warning(self, "Invalid TTL",
                                    "TTL must be a number of seconds.")
                return False
            if ttl_value < 0:
                QMessageBox.warning(self, "Invalid TTL",
                                    "TTL cannot be negative.")
                return False
        return True

    def collect(self):
        ttl = self.ttl.text().strip()
        return {"type": self.rtype.currentText(),
                "name": self.name.text().strip(),
                "data": self.data.text().strip(),
                "preference": int(self.preference.text().strip() or 10),
                "ttl": int(ttl) if ttl else None}


class EditRecordDialog(DialogBase):
    """Edit an existing DNS record.

    The record name and type are the identity and are read-only;
    only the data and TTL change. For MX the data is the mail
    exchange host and the preference is a separate field.
    """

    _DATA_LABELS = {
        "A": "IPv4 address",
        "AAAA": "IPv6 address",
        "CNAME": "Target hostname (alias)",
        "PTR": "Target hostname (PTR domain name)",
        "MX": "Mail exchange host",
        "TXT": "Text",
    }

    def __init__(self, parent, zone_name, record):
        super().__init__(parent, "Edit DNS Record", ok_text="Save Record")
        self._name = record.get("HostName", "")
        self._rtype = record.get("RecordType", "")
        self._label("Zone: {}".format(zone_name))
        self._label("Record name: {}".format(self._name))
        self._label("Record type: {}".format(self._rtype))
        if self._rtype == "MX":
            data_value = record.get("RemoveData", "")
            pref_value = ""
            parts = (record.get("Data") or "").split(None, 1)
            if parts and parts[0].isdigit():
                pref_value = parts[0]
        else:
            data_value = record.get("Data", "")
            pref_value = ""
        self.data_label = QLabel(
            self._DATA_LABELS.get(self._rtype, "Record data"))
        self.body.addWidget(self.data_label)
        self.data = QLineEdit()
        self.data.setText(str(data_value))
        self.body.addWidget(self.data)
        self.preference = None
        if self._rtype == "MX":
            self.pref_label = QLabel("Preference")
            self.body.addWidget(self.pref_label)
            self.preference = QLineEdit()
            self.preference.setText(pref_value)
            self.body.addWidget(self.preference)
        ttl = record.get("TTL")
        # The TTL arrives as seconds (a float from the JSON, e.g.
        # 3600.0). Guard against a missing, empty or non-numeric
        # value — a record with no TTL shows an empty field.
        ttl_text = ""
        if ttl not in (None, ""):
            try:
                ttl_text = str(int(float(ttl)))
            except (TypeError, ValueError):
                ttl_text = ""
        self.ttl = self._row("TTL in seconds", ttl_text)
        self._finish_buttons()

    def validate(self):
        if _need(self.data, "Record data", self) is None:
            return False
        if self._rtype == "A":
            try:
                validate_ipv4(self.data.text().strip())
            except ValueError as exc:
                QMessageBox.warning(self, "Invalid IP address", str(exc))
                return False
        if self._rtype == "AAAA":
            try:
                validate_ipv6(self.data.text().strip())
            except ValueError as exc:
                QMessageBox.warning(self, "Invalid IP address", str(exc))
                return False
        if self._rtype == "MX":
            if self.preference is None or \
                    not self.preference.text().strip().isdigit():
                QMessageBox.warning(self, "Invalid preference",
                                    "MX preference must be a number.")
                return False
        if self.ttl.text().strip():
            try:
                ttl_value = int(self.ttl.text().strip())
            except ValueError:
                QMessageBox.warning(self, "Invalid TTL",
                                    "TTL must be a number of seconds.")
                return False
            if ttl_value < 0:
                QMessageBox.warning(self, "Invalid TTL",
                                    "TTL cannot be negative.")
                return False
        return True

    def collect(self):
        ttl = self.ttl.text().strip()
        pref = None
        if self._rtype == "MX" and self.preference is not None:
            pref = int(self.preference.text().strip())
        return {"type": self._rtype,
                "name": self._name,
                "data": self.data.text().strip(),
                "preference": pref,
                "ttl": int(ttl) if ttl else None}


# --------------------------------------------------------------------------
# Settings
# --------------------------------------------------------------------------

class SettingsDialog(DialogBase):
    """User-defined connection defaults (domain, servers).

    Settings are saved to ``~/.msat/settings.json`` and used as the
    connection bar's defaults. They hold ONLY the domain and the
    servers list — credentials are NOT stored here, and the dialog
    says so plainly. ``current`` is the effective settings dict.

    There is a single servers list. Role detection at connection time
    sorts out what each server does (DNS, DHCP, or both).

    The servers list is a list editor: a list widget with a text
    entry and + / − buttons beneath it. The default server is a
    dropdown whose options are exactly the servers in the list.
    Auto-default rules: one server in the list means that server is
    the default; several servers and no explicit pick means the first
    entry; an explicit pick is kept while it stays in the list, and
    removing it falls back to the first entry.
    """

    def __init__(self, parent, current):
        super().__init__(parent, "Settings", ok_text="Save")
        self.domain = self._row("Domain", current.get("domain", ""))
        # Source of truth for the list; the list widget is a view of it.
        self._servers = [s.strip() for s in current.get("servers", [])
                         if isinstance(s, str) and s.strip()]
        saved_default = (current.get("default_server") or "").strip()
        # The saved default counts as an explicit choice while it is
        # still in the list; otherwise the auto-default rules apply.
        self._explicit_default = saved_default in self._servers
        self._default = saved_default if self._explicit_default else ""
        self._build_servers_editor()
        self._build_default_row()
        self._label(
            "Credentials are NOT stored here — only the domain and "
            "server defaults. Your username and password are entered "
            "each time you connect and are never written to disk.",
            italic=True)
        self._refresh_servers_ui()
        self._finish_buttons()

    def _build_servers_editor(self):
        """A list editor: list widget + entry with + / − buttons."""
        row = QHBoxLayout()
        lbl = QLabel("Servers")
        lbl.setMinimumWidth(170)
        row.addWidget(lbl)
        right = QVBoxLayout()
        self._servers_list = QListWidget()
        self._servers_list.setMaximumHeight(110)
        self._servers_list.itemSelectionChanged.connect(
            self._update_minus_state)
        right.addWidget(self._servers_list)
        entry_row = QHBoxLayout()
        self._new_entry = QLineEdit()
        self._new_entry.returnPressed.connect(self._add_server)
        entry_row.addWidget(self._new_entry)
        self._add_btn = QPushButton("+")
        self._add_btn.setMaximumWidth(32)
        self._add_btn.clicked.connect(self._add_server)
        entry_row.addWidget(self._add_btn)
        self._minus_btn = QPushButton("−")
        self._minus_btn.setMaximumWidth(32)
        self._minus_btn.setEnabled(False)
        self._minus_btn.clicked.connect(self._remove_server)
        entry_row.addWidget(self._minus_btn)
        right.addLayout(entry_row)
        row.addLayout(right)
        self.body.addLayout(row)

    def _build_default_row(self):
        """Default server: a dropdown of the servers in the list."""
        row = QHBoxLayout()
        lbl = QLabel("Default server")
        lbl.setMinimumWidth(170)
        row.addWidget(lbl)
        self.default_combo = QComboBox()
        self.default_combo.setEditable(False)
        self.default_combo.currentTextChanged.connect(
            self._on_default_selected)
        row.addWidget(self.default_combo)
        self.body.addLayout(row)

    def _on_default_selected(self, value):
        """The user explicitly picked a default from the dropdown."""
        if value in self._servers:
            self._default = value
            self._explicit_default = True

    def _add_server(self):
        """Append the typed hostname; ignore empty input and dupes."""
        name = self._new_entry.text().strip()
        if not name:
            return
        if name in self._servers:
            # Silently skip a duplicate; select the existing row.
            index = self._servers.index(name)
            self._servers_list.setCurrentRow(index)
            self._new_entry.clear()
            self._update_minus_state()
            return
        self._servers.append(name)
        self._new_entry.clear()
        self._refresh_servers_ui()
        self._servers_list.setCurrentRow(len(self._servers) - 1)
        self._update_minus_state()

    def _remove_server(self):
        """Remove the selected row; the default falls back if needed."""
        index = self._servers_list.currentRow()
        if index < 0:
            return
        self._servers.pop(index)
        self._refresh_servers_ui()
        if self._servers:
            self._servers_list.setCurrentRow(
                min(index, len(self._servers) - 1))
            self._update_minus_state()

    def _refresh_servers_ui(self):
        """Rebuild the list widget and dropdown from the servers list."""
        self._servers_list.clear()
        self._servers_list.addItems(self._servers)
        with _combo_blocker(self.default_combo):
            self.default_combo.clear()
            self.default_combo.addItems(self._servers)
        self._apply_default_rules()
        self._update_minus_state()

    def _resolved_default(self):
        """The default server under the auto-default rules."""
        if not self._servers:
            return ""
        if self._explicit_default and self._default in self._servers:
            return self._default
        return self._servers[0]

    def _apply_default_rules(self):
        """Sync the dropdown to the resolved default server."""
        if self._explicit_default and self._default not in self._servers:
            self._explicit_default = False
        self._default = self._resolved_default()
        with _combo_blocker(self.default_combo):
            self.default_combo.setCurrentText(self._default)

    def _update_minus_state(self):
        """− is enabled only when a row is selected."""
        self._minus_btn.setEnabled(self._servers_list.currentRow() >= 0)

    def validate(self):
        if _need(self.domain, "Domain", self) is None:
            return False
        if not self._servers:
            QMessageBox.warning(self, "Missing value",
                                "At least one server is required.")
            self._new_entry.setFocus()
            return False
        return True

    def collect(self):
        return {
            "domain": self.domain.text().strip(),
            "servers": list(self._servers),
            "default_server": self._resolved_default(),
        }


class _combo_blocker:
    """Context manager: block a combo box's signals temporarily."""

    def __init__(self, combo):
        self._combo = combo

    def __enter__(self):
        self._blocked = self._combo.blockSignals(True)
        return self._combo

    def __exit__(self, *exc):
        self._combo.blockSignals(self._blocked)
        return False


# --------------------------------------------------------------------------
# Update
# --------------------------------------------------------------------------

# Brief install steps shown after a release zip is downloaded. MSAT
# never installs itself: a running .app cannot replace itself, and
# overwriting a running program's source files is fragile.
_INSTALL_STEPS = (
    "To install it:\n"
    "• From source — unzip the file over the project folder, re-run\n"
    "  ./setup.sh if needed, then relaunch.\n"
    "• MSAT.app — unzip and replace MSAT.app in /Applications.\n"
    "Your settings are not touched — they live in ~/.msat/settings.json,\n"
    "outside the app folder."
)


class UpdateDialog(QDialog):
    """A newer MSAT release is available (modal).

    Shows the new version against the running version, the release
    notes from GitHub (read-only, scrollable), and three actions:
    Download (fetch the release zip into ~/Downloads, then show the
    saved path and the install steps), View on GitHub (open the
    release page in the default browser), Later (dismiss).
    """

    def __init__(self, parent, release, current_version):
        super().__init__(parent)
        self.setWindowTitle("MSAT update available")
        self.setModal(True)
        self.release = release
        self.current_version = current_version
        layout = QVBoxLayout(self)
        self.title_label = QLabel(
            "MSAT {} is available — you have v{}.".format(
                release["tag"], current_version))
        title_font = self.title_label.font()
        title_font.setBold(True)
        title_font.setPointSize(11)
        self.title_label.setFont(title_font)
        self.title_label.setWordWrap(True)
        layout.addWidget(self.title_label)
        self.notes_text = QPlainTextEdit()
        self.notes_text.setReadOnly(True)
        self.notes_text.setPlainText(
            release.get("body") or "(No release notes.)")
        layout.addWidget(self.notes_text)
        self.status_label = QLabel("")
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)
        buttons = QHBoxLayout()
        self.download_btn = QPushButton("Download")
        self.download_btn.clicked.connect(self._on_download)
        buttons.addWidget(self.download_btn)
        view_btn = QPushButton("View on GitHub")
        view_btn.clicked.connect(self._on_view)
        buttons.addWidget(view_btn)
        buttons.addStretch()
        later_btn = QPushButton("Later")
        later_btn.clicked.connect(self.reject)
        buttons.addWidget(later_btn)
        layout.addLayout(buttons)
        self.resize(520, 420)

    def _on_download(self):
        """Fetch the release zip into ~/Downloads, then report where
        it landed and how to install it."""
        self.download_btn.setEnabled(False)
        self.status_label.setText("Downloading…")
        path = updater.download_release_zip(self.release.get("zip_url"))
        if path is None:
            if not self.release.get("zip_url"):
                self.status_label.setText(
                    "This release has no downloadable zip — "
                    "use View on GitHub to get it.")
            else:
                self.status_label.setText(
                    "Download failed — check your connection and "
                    "try again, or use View on GitHub.")
            self.download_btn.setEnabled(True)
            return
        self.status_label.setText(
            "Downloaded to:\n{}\n\n{}".format(path, _INSTALL_STEPS))

    def _on_view(self):
        url = self.release.get("html_url") or ""
        if url:
            QDesktopServices.openUrl(QUrl(url))
        else:
            webbrowser.open(url)
