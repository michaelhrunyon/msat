"""MSAT Qt front end — entry point.

Run with:  python3 src/qt_main.py     (from the project root)
       or: ./run-qt.sh                (activates the venv first)
"""

import os
import sys

# Make the bundled packages importable no matter where the entry
# point is launched from.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__))))

from PySide6.QtWidgets import QApplication  # noqa: E402

from msat_qt.main_window import QtMainWindow  # noqa: E402


def main():
    app = QApplication(sys.argv)
    app.setApplicationName("MSAT")
    app.setOrganizationName("MSAT")
    # Honor the saved appearance choice (View → Appearance) from
    # the start, before any window exists.
    QtMainWindow.apply_appearance(QtMainWindow.saved_appearance())
    window = QtMainWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
