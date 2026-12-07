import sys
from PyQt5.QtCore import Qt
from PyQt5.QtWidgets import *
from PyQt5.QtWidgets import QStyle
from PyQt5.QtWidgets import QHeaderView
from rings import *
from send_receive_tabs import SendTab, ReceiveTab

USERS_FILE = "users.json"

def centered_item(text):
    item = QTableWidgetItem(str(text))
    item.setTextAlignment(Qt.AlignCenter)
    return item

class KeysTab(QWidget):
    def __init__(self, username):
        super().__init__()
        self.username = username
        layout = QVBoxLayout()

        top_layout = QHBoxLayout()
        private_label = QLabel("Private Key Ring")
        private_label.setStyleSheet("font-weight: bold; font-size: 14px;")
        top_layout.addWidget(private_label)

        self.logout_button = QPushButton("  Logout")
        self.logout_button.setMaximumWidth(80)
        icon = self.logout_button.style().standardIcon(QStyle.SP_MessageBoxCritical)
        self.logout_button.setIcon(icon)
        self.logout_button.clicked.connect(self.logout)

        top_layout.addWidget(self.logout_button)
        layout.addLayout(top_layout)

        self.private_table = QTableWidget(0, 5)
        self.private_table.setHorizontalHeaderLabels(
            ["Timestamp", "Key ID", "Public key", "Encrypted private key", "User ID"]
        )
        self.private_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.Stretch
        )
        layout.addWidget(self.private_table)

        btns = QHBoxLayout()
        self.btn_generate = QPushButton("Generate RSA Pair")
        self.btn_import_pair = QPushButton("Import Pair")
        self.btn_export_pair = QPushButton("Export Pair")
        self.btn_export_public = QPushButton("Export Public")
        self.btn_delete_pair = QPushButton("Delete Pair")

        self.btn_generate.clicked.connect(self.generate_key_pair)
        self.btn_import_pair.clicked.connect(self.import_private_key)
        self.btn_export_pair.clicked.connect(self.export_private_key)
        self.btn_export_public.clicked.connect(self.export_public_key)
        self.btn_delete_pair.clicked.connect(self.delete_private_key)

        for btn in [self.btn_generate, self.btn_import_pair, self.btn_export_pair, self.btn_export_public,
                    self.btn_delete_pair]:
            btns.addWidget(btn)
        layout.addLayout(btns)

        public_label = QLabel("Public Key Ring")
        public_label.setStyleSheet("font-weight: bold; font-size: 14px;")
        layout.addWidget(public_label)

        self.public_table = QTableWidget(0, 8)
        self.public_table.setHorizontalHeaderLabels(
            ["Timestamp", "Key ID", "Public key", "Owner trust", "User ID", "Key legitimacy", "Signature", "Signature trust"]
        )
        self.public_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.Stretch
        )
        layout.addWidget(self.public_table)

        btns2 = QHBoxLayout()
        self.btn_import_public = QPushButton("Import Public")
        self.btn_delete_public = QPushButton("Delete key")

        self.btn_import_public.clicked.connect(self.import_public_key)
        self.btn_delete_public.clicked.connect(self.delete_public_key)

        btns2.addWidget(self.btn_import_public)
        btns2.addWidget(self.btn_delete_public)
        layout.addLayout(btns2)

        self.setLayout(layout)

        # Load and display keys
        self.refresh_tables()

    def refresh_tables(self):
        """Refresh tables with current key rings"""
        self.private_table.setRowCount(0)
        private_ring = KeyRingManager.load_private_key_ring(self.username)
        for i, key_data in enumerate(private_ring):
            self.private_table.insertRow(i)
            dt = datetime.fromtimestamp(key_data.timestamp, tz=timezone.utc)
            str_timestamp = dt.strftime("%Y-%m-%d %H:%M:%S UTC")
            self.private_table.setItem(i, 0, centered_item(str_timestamp))
            self.private_table.setItem(i, 1, centered_item(key_data.key_id))
            self.private_table.setItem(i, 2, centered_item(extract_clean_key_from_pem(key_data.public_key)))
            self.private_table.setItem(i, 3, centered_item(key_data.encrypted_private_key))
            self.private_table.setItem(i, 4, centered_item(key_data.user_id))

        self.public_table.setRowCount(0)
        public_ring = KeyRingManager.load_public_key_ring(self.username)
        for i, key_data in enumerate(public_ring):
            self.public_table.insertRow(i)
            dt = datetime.fromtimestamp(key_data.timestamp, tz=timezone.utc)
            str_timestamp = dt.strftime("%Y-%m-%d %H:%M:%S UTC")
            self.public_table.setItem(i, 0, centered_item(str_timestamp))
            self.public_table.setItem(i, 1, centered_item(key_data.key_id))
            self.public_table.setItem(i, 2, centered_item(extract_clean_key_from_pem(key_data.public_key)))
            self.public_table.setItem(i, 3, centered_item(key_data.owner_trust))
            self.public_table.setItem(i, 4, centered_item(key_data.user_id))
            self.public_table.setItem(i, 5, centered_item(key_data.key_legitimacy))
            sigs = ", ".join(key_data.signatures) if key_data.signatures else "None"
            self.public_table.setItem(i, 6, centered_item(sigs[:50] + "..." if len(sigs) > 50 else sigs))
            sig_trust = ", ".join(key_data.signature_trust) if key_data.signature_trust else "None"
            self.public_table.setItem(i, 7, centered_item(sig_trust[:50] + "..." if len(sig_trust) > 50 else sig_trust))

    def generate_key_pair(self):
        """Dialog to generate new RSA key pair"""
        dialog = QDialog(self)
        dialog.setWindowTitle("Generate RSA Key Pair")
        dialog.setMinimumWidth(400)

        layout = QVBoxLayout()

        form = QFormLayout()
        name_input = QLineEdit()
        email_input = QLineEdit()
        size_combo = QComboBox()
        size_combo.addItems(["1024", "2048"])
        passphrase_input = QLineEdit()
        passphrase_input.setEchoMode(QLineEdit.Password)
        confirm_input = QLineEdit()
        confirm_input.setEchoMode(QLineEdit.Password)

        form.addRow("Name:", name_input)
        form.addRow("Email:", email_input)
        form.addRow("Key Size:", size_combo)
        form.addRow("Passphrase:", passphrase_input)
        form.addRow("Confirm Passphrase:", confirm_input)

        layout.addLayout(form)

        btn_layout = QHBoxLayout()
        ok_btn = QPushButton("Generate")
        cancel_btn = QPushButton("Cancel")
        btn_layout.addWidget(ok_btn)
        btn_layout.addWidget(cancel_btn)
        layout.addLayout(btn_layout)

        dialog.setLayout(layout)

        def generate():
            if not name_input.text() or not email_input.text():
                QMessageBox.warning(dialog, "Error", "Please fill in all fields!")
                return
            if passphrase_input.text() != confirm_input.text():
                QMessageBox.warning(dialog, "Error", "Passphrases do not match!")
                return
            if not passphrase_input.text():
                QMessageBox.warning(dialog, "Error", "Passphrase cannot be empty!")
                return

            try:
                key_size = int(size_combo.currentText())
                private_entry, public_entry = generate_rsa_key_pair(
                    name_input.text(),
                    email_input.text(),
                    key_size,
                    passphrase_input.text()
                )

                KeyRingManager.add_private_key(self.username, private_entry)
                #KeyRingManager.add_public_key(self.username, public_entry)

                QMessageBox.information(dialog, "Success", "Key pair generated successfully!")
                self.refresh_tables()
                dialog.close()
            except Exception as e:
                QMessageBox.critical(dialog, "Error", f"Failed to generate key pair: {str(e)}")

        ok_btn.clicked.connect(generate)
        cancel_btn.clicked.connect(dialog.close)

        dialog.exec_()

    def import_private_key(self):
        """Import private key from PEM file"""
        file_path, _ = QFileDialog.getOpenFileName(self, "Select PEM file", "", "PEM Files (*.pem);;All Files (*)")
        if not file_path:
            return

        try:
            with open(file_path, "r") as f:
                pem_content = f.read()
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to read file: {str(e)}")
            return

        passphrase, ok = QInputDialog.getText(self, "Passphrase", "Enter passphrase to protect this key:", QLineEdit.Password)
        if not ok:
            return

        try:
            private_entry = import_private_key_from_pem(pem_content,f"{self.username} <imported>", passphrase)
            KeyRingManager.add_private_key(self.username, private_entry)
            QMessageBox.information(self, "Success", "Key imported successfully!")
            self.refresh_tables()
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to import key: {str(e)}")

    def export_private_key(self):
        """Export private key pair from selected row"""
        selected_row = self.private_table.currentRow()
        if selected_row < 0:
            QMessageBox.warning(self, "Warning", "Please select a key to export!")
            return

        key_id = self.private_table.item(selected_row, 1).text()
        private_entry = KeyRingManager.get_private_key(self.username, key_id)

        if not private_entry:
            QMessageBox.critical(self, "Error", "Key not found!")
            return

        # Ask for passphrase
        passphrase, ok = QInputDialog.getText(self, "Passphrase", "Enter passphrase to decrypt the key:", QLineEdit.Password)
        if not ok:
            return

        try:
            pass_hash = hashlib.sha1(passphrase.encode()).hexdigest()
            print(pass_hash, private_entry.passphrase_hash)
            if pass_hash != private_entry.passphrase_hash:
                QMessageBox.critical(self, "Error", f"Wrong passphrase!")
                return
            # Decrypt and export
            private_pem = decrypt_private_key(private_entry.encrypted_private_key, passphrase)
            file_path, _ = QFileDialog.getSaveFileName(self, "Save private key", "", "PEM Files (*.pem);;All Files (*)")
            if file_path:
                with open(file_path, "w") as f:
                    f.write(private_pem)
                QMessageBox.information(self, "Success", "Private key exported successfully!")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to export key: {str(e)}")


    def delete_private_key(self):
        """Delete selected private key"""
        selected_row = self.private_table.currentRow()
        if selected_row < 0:
            QMessageBox.warning(self, "Warning", "Please select a key to delete!")
            return
        key_id = self.private_table.item(selected_row, 1).text()
        reply = QMessageBox.question(self, "Confirm", "Are you sure you want to delete this key?", QMessageBox.Yes | QMessageBox.No)
        if reply == QMessageBox.Yes:
            if KeyRingManager.remove_private_key(self.username, key_id):
                QMessageBox.information(self, "Success", "Key deleted successfully!")
                self.refresh_tables()
            else:
                QMessageBox.critical(self, "Error", "Failed to delete key")

    def export_public_key(self):
        """Export public key from selected private key row"""
        selected_row = self.private_table.currentRow()
        if selected_row < 0:
            QMessageBox.warning(self, "Warning", "Please select a key to export")
            return

        key_id = self.private_table.item(selected_row, 1).text()
        private_entry = KeyRingManager.get_private_key(self.username, key_id)

        if not private_entry:
            QMessageBox.critical(self, "Error", "Key not found")
            return

        try:
            file_path, _ = QFileDialog.getSaveFileName(self, "Save public key", "", "PEM Files (*.pem);;All Files (*)")
            if file_path:
                with open(file_path, "w") as f:
                    f.write(private_entry.public_key)
                QMessageBox.information(self, "Success", "Public key exported successfully!")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to export key: {str(e)}")

    def import_public_key(self):
        """Import public key from PEM file"""
        file_path, _ = QFileDialog.getOpenFileName(self, "Select PEM file", "", "PEM Files (*.pem);;All Files (*)")
        if not file_path:
            return

        try:
            with open(file_path, "r") as f:
                pem_content = f.read()
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to read file: {str(e)}")
            return

        try:
            public_entry = import_public_key_from_pem(pem_content)
            KeyRingManager.add_public_key(self.username, public_entry)
            QMessageBox.information(self, "Success", "Key imported successfully!")
            self.refresh_tables()
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to import key: {str(e)}")

    def delete_public_key(self):
        """Delete selected public key"""
        selected_row = self.public_table.currentRow()
        if selected_row < 0:
            QMessageBox.warning(self, "Warning", "Please select a key to delete.")
            return

        key_id = self.public_table.item(selected_row, 1).text()

        reply = QMessageBox.question(self, "Confirm", "Are you sure you want to delete this key?", QMessageBox.Yes | QMessageBox.No)
        if reply == QMessageBox.Yes:
            if KeyRingManager.remove_public_key(self.username, key_id):
                QMessageBox.information(self, "Success", "Key deleted successfully!")
                self.refresh_tables()
            else:
                QMessageBox.critical(self, "Error", "Failed to delete key!")

    def logout(self):
        self.window().close()
        self.l = LoginWindow()
        self.l.show()


class MainWindow(QMainWindow):
    def __init__(self, username):
        super().__init__()
        self.username = username
        self.setWindowTitle(f"PGP Application - {username}")
        self.setWindowIcon(
            QApplication.style().standardIcon(QStyle.SP_ComputerIcon)
        )
        self.resize(1200, 700)
        tabs = QTabWidget()
        sendTab = SendTab(username)
        tabs.currentChanged.connect(sendTab._populate_key_combos)
        tabs.addTab(
            KeysTab(username),
            self.style().standardIcon(QStyle.SP_FileDialogDetailedView),
            "Keys"
        )
        tabs.addTab(
            sendTab,
            self.style().standardIcon(QStyle.SP_ArrowForward),
            "Send Message"
        )

        tabs.addTab(
            ReceiveTab(username),
            self.style().standardIcon(QStyle.SP_DialogOpenButton),
            "Receive Message"
        )

        self.setCentralWidget(tabs)

class RegisterWindow(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Register")
        self.setWindowIcon(
            QApplication.style().standardIcon(QStyle.SP_ComputerIcon)
        )
        self.resize(400, 250)

        layout = QVBoxLayout()

        self.user = QLineEdit()
        self.user.setPlaceholderText("Username")

        self.passw = QLineEdit()
        self.passw.setPlaceholderText("Password")
        self.passw.setEchoMode(QLineEdit.Password)

        self.confirm = QLineEdit()
        self.confirm.setPlaceholderText("Confirm password")
        self.confirm.setEchoMode(QLineEdit.Password)

        reg = QPushButton("Register")
        reg.setIcon(
            self.style().standardIcon(QStyle.SP_DialogApplyButton)
        )
        reg.clicked.connect(self.register)

        login = QPushButton("Go to Login")
        login.setIcon(
            self.style().standardIcon(QStyle.SP_ArrowBack)
        )
        login.clicked.connect(self.go_login)

        for w in [self.user, self.passw, self.confirm, reg, login]:
            layout.addWidget(w)

        self.setLayout(layout)

    def register(self):
        users = KeyRingManager.load_users()

        if self.user.text() in users:
            QMessageBox.warning(self, "Error", "Username already exists!")
            return
        if self.passw.text() == "" or self.confirm.text() == "" or self.user.text() == "":
            QMessageBox.warning(self, "Error", "Some fields are missing!")
            return
        if self.passw.text() != self.confirm.text():
            QMessageBox.warning(self, "Error", "Passwords do not match!")
            return

        users[self.user.text()] = {
            "password": self.passw.text(),
            "private_key_ring": [],
            "public_key_ring": []
        }
        KeyRingManager.save_users(users)

        QMessageBox.information(self, "Success", "Registered successfully!")
        self.go_login()

    def go_login(self):
        self.l = LoginWindow()
        self.l.show()
        self.close()

class LoginWindow(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Login")
        self.setWindowIcon(
            QApplication.style().standardIcon(QStyle.SP_ComputerIcon)
        )
        self.resize(400, 220)

        layout = QVBoxLayout()

        self.user = QLineEdit()
        self.user.setPlaceholderText("Username")

        self.passw = QLineEdit()
        self.passw.setPlaceholderText("Password")
        self.passw.setEchoMode(QLineEdit.Password)

        login = QPushButton("Login")
        login.setIcon(
            self.style().standardIcon(QStyle.SP_DialogApplyButton)
        )
        login.clicked.connect(self.login)

        reg = QPushButton("Go to Register")
        reg.setIcon(
            self.style().standardIcon(QStyle.SP_ArrowForward)
        )
        reg.clicked.connect(self.go_register)

        for w in [self.user, self.passw, login, reg]:
            layout.addWidget(w)

        self.setLayout(layout)

    def login(self):
        users = KeyRingManager.load_users()

        if self.user.text() in users:
            user_data = users[self.user.text()]
            password = user_data["password"]

            if password == self.passw.text():
                self.main = MainWindow(self.user.text())
                self.main.show()
                self.close()
            else:
                QMessageBox.warning(self, "Error", "Invalid credentials!")
        else:
            QMessageBox.warning(self, "Error", "Invalid credentials!")

    def go_register(self):
        self.r = RegisterWindow()
        self.r.show()
        self.close()

def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    login = LoginWindow()
    login.show()
    sys.exit(app.exec_())

if __name__ == "__main__":
    main()
