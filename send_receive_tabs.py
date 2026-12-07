"""
Replacement SendTab and ReceiveTab for gui.py
Drop these two classes in place of the existing stubs.

Required import at the top of gui.py:
    from pgp_message import send_message, receive_message, ReceiveResult
"""
import base64
import hashlib
import os
import json
from datetime import datetime, timezone

from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QGroupBox, QFormLayout,
    QLabel, QLineEdit, QPushButton, QTextEdit, QCheckBox,
    QComboBox, QFileDialog, QMessageBox, QInputDialog
)

from utility import KeyRingManager
from pgp_message_1 import send_message, receive_message


class SendTab(QWidget):
    def __init__(self, username):
        super().__init__()
        self.username = username
        self._build_ui()
        self._populate_key_combos()

    # ── UI construction ──────────────────────────────────────────────────────

    def _build_ui(self):
        layout = QVBoxLayout()
        source_label = QLabel("Source file")
        source_label.setStyleSheet("font-weight: bold; font-size: 14px;")
        layout.addWidget(source_label)
        dest_label = QLabel("Destination file")
        dest_label.setStyleSheet("font-weight: bold; font-size: 14px; padding-top: 15px;")

        # Source file
        src_group = QGroupBox()
        src_layout = QHBoxLayout()
        self.src_path = QLineEdit()
        self.src_path.setPlaceholderText("Path to the file you want to send…")
        src_browse = QPushButton("Browse")
        src_browse.clicked.connect(self._browse_source)
        src_layout.addWidget(self.src_path)
        src_layout.addWidget(src_browse)
        src_group.setLayout(src_layout)
        layout.addWidget(src_group)

        # Service checkboxes
        options_label = QLabel("Options")
        options_label.setStyleSheet("font-weight: bold; font-size: 14px; padding-top: 15px;")
        layout.addWidget(options_label)
        options_group = QGroupBox()
        svc_layout = QHBoxLayout()
        self.sign_cb    = QCheckBox("Sign")
        self.encrypt_cb = QCheckBox("Encrypt")
        self.compress_cb = QCheckBox("Compress (ZIP)")
        self.radix64_cb  = QCheckBox("Radix-64")
        self.sign_cb.toggled.connect(self._update_controls)
        self.encrypt_cb.toggled.connect(self._update_controls)
        for w in (self.sign_cb, self.encrypt_cb, self.compress_cb, self.radix64_cb):
            svc_layout.addWidget(w)
        options_group.setLayout(svc_layout)
        layout.addWidget(options_group)

        # Key / algorithm selection
        form = QFormLayout()
        cbx_group = QGroupBox()
        self.priv_key_combo = QComboBox()
        self.priv_key_combo.setEnabled(False)
        form.addRow("Signing key (your private key):", self.priv_key_combo)

        self.pub_key_combo = QComboBox()
        self.pub_key_combo.setEnabled(False)
        form.addRow("Encryption key (recipient's public key):", self.pub_key_combo)

        self.algo_combo = QComboBox()
        self.algo_combo.addItems(["AES128", "TripleDES"])
        self.algo_combo.setEnabled(False)
        form.addRow("Symmetric algorithm:", self.algo_combo)
        cbx_group.setLayout(form)
        layout.addWidget(cbx_group)

        # Destination file

        layout.addWidget(dest_label)
        dst_group = QGroupBox()
        dst_layout = QHBoxLayout()
        self.dst_path = QLineEdit()
        self.dst_path.setPlaceholderText("Where to save the PGP message file…")
        dst_browse = QPushButton("Browse")
        dst_browse.clicked.connect(self._browse_dest)
        dst_layout.addWidget(self.dst_path)
        dst_layout.addWidget(dst_browse)
        dst_group.setLayout(dst_layout)
        layout.addWidget(dst_group)

        layout.addStretch()

        self.send_btn = QPushButton("Create PGP Message")
        self.send_btn.setMinimumHeight(40)
        self.send_btn.clicked.connect(self._do_send)
        layout.addWidget(self.send_btn)

        self.setLayout(layout)

    # ── Helpers ──────────────────────────────────────────────────────────────

    def _populate_key_combos(self):
        """Fill combos with keys from the current user's rings."""
        self.priv_key_combo.clear()
        self.priv_key_combo.addItem("--- Select your private key ---", None)
        for k in KeyRingManager.load_private_key_ring(self.username):
            label = f"{k.user_id}  [{k.key_id}]"
            self.priv_key_combo.addItem(label, k.key_id)

        self.pub_key_combo.clear()
        self.pub_key_combo.addItem("--- Select recipient's public key ---", None)
        for k in KeyRingManager.load_public_key_ring(self.username):
            label = f"{k.user_id}  [{k.key_id}]"
            self.pub_key_combo.addItem(label, k.key_id)

    def _update_controls(self):
        self.priv_key_combo.setEnabled(self.sign_cb.isChecked())
        self.pub_key_combo.setEnabled(self.encrypt_cb.isChecked())
        self.algo_combo.setEnabled(self.encrypt_cb.isChecked())

    def _browse_source(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select source file")
        if path:
            self.src_path.setText(path)

    def _browse_dest(self):
        path, _ = QFileDialog.getSaveFileName(
            self, "Save PGP message as", "",
            "PGP Files (*.pgp);;All Files (*)"
        )
        if path:
            self.dst_path.setText(path)

    # ── Send action ──────────────────────────────────────────────────────────

    def _do_send(self):
        src = self.src_path.text().strip()
        dst = self.dst_path.text().strip()

        if not src or not os.path.isfile(src):
            QMessageBox.warning(self, "Error", "Please select a valid source file!")
            return
        if not dst:
            QMessageBox.warning(self, "Error", "Please specify a destination file!")
            return

        sign = self.sign_cb.isChecked()
        encrypt = self.encrypt_cb.isChecked()

        # Resolve signing key
        sender_entry = None
        sender_passphrase = None
        if sign:
            key_id = self.priv_key_combo.currentData()
            if key_id is None:
                QMessageBox.warning(self, "Error", "Please select a private key for signing.")
                return
            sender_entry = KeyRingManager.get_private_key(self.username, key_id)
            if sender_entry is None:
                QMessageBox.critical(self, "Error", "Selected private key not found.")
                return

            passphrase, ok = QInputDialog.getText(
                self, "Passphrase",
                f"Enter passphrase for signing key [{key_id}]:",
                QLineEdit.Password
            )
            if not ok:
                return
            # Validate immediately
            if hashlib.sha1(passphrase.encode()).hexdigest() != sender_entry.passphrase_hash:
                QMessageBox.critical(self, "Error", "Wrong passphrase!")
                return
            sender_passphrase = passphrase

        # Resolve encryption key
        recipient_entry = None
        if encrypt:
            key_id = self.pub_key_combo.currentData()
            if key_id is None:
                QMessageBox.warning(self, "Error", "Please select a recipient public key for encryption.")
                return
            recipient_entry = KeyRingManager.get_public_key(self.username, key_id)
            if recipient_entry is None:
                QMessageBox.critical(self, "Error", "Selected public key not found.")
                return

        try:
            send_message(
                input_file_path=src,
                output_file_path=dst,
                sign=sign,
                sender_private_key_entry=sender_entry,
                sender_passphrase=sender_passphrase,
                encrypt=encrypt,
                recipient_public_key_entry=recipient_entry,
                sym_algorithm=self.algo_combo.currentText(),
                compress=self.compress_cb.isChecked(),
                radix64=self.radix64_cb.isChecked(),
            )
            QMessageBox.information(self, "Success", f"PGP message written to:\n{dst}")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to create message:\n{e}")

    def refresh_keys(self):
        """Call this whenever the key rings change (e.g. after KeysTab operations)."""
        self._populate_key_combos()


class ReceiveTab(QWidget):
    def __init__(self, username):
        super().__init__()
        self.username = username
        self._result = None
        self._build_ui()

    # ── UI construction ──────────────────────────────────────────────────────

    def _build_ui(self):
        layout = QVBoxLayout()

        # File picker
        layout = QVBoxLayout()
        source_label = QLabel("Source file")
        source_label.setStyleSheet("font-weight: bold; font-size: 14px;")
        layout.addWidget(source_label)
        file_layout = QHBoxLayout()
        self.file_path = QLineEdit()
        self.file_path.setPlaceholderText("Path to PGP message file…")
        browse_btn = QPushButton("Browse")
        browse_btn.clicked.connect(self._browse_file)
        file_layout.addWidget(self.file_path)
        file_layout.addWidget(browse_btn)
        layout.addLayout(file_layout)

        open_btn = QPushButton("Open and Process Message")
        open_btn.setMinimumHeight(36)
        open_btn.clicked.connect(self._do_receive)
        layout.addWidget(open_btn)

        # Status area
        status_group = QGroupBox()
        status_form = QFormLayout()

        source_label = QLabel("Verification and Metadata")
        source_label.setStyleSheet("font-weight: bold; font-size: 14px; padding-top: 15px;")
        layout.addWidget(source_label)

        self.sig_status_label = QLabel("-")
        self.sig_status_label.setStyleSheet("font-weight: bold;")
        status_form.addRow("Signature:", self.sig_status_label)

        self.author_label = QLabel("-")
        status_form.addRow("Signer key ID:", self.author_label)

        self.services_label = QLabel("-")
        status_form.addRow("Services applied:", self.services_label)

        self.filename_label = QLabel("-")
        status_form.addRow("Original filename:", self.filename_label)

        self.created_label = QLabel("-")
        status_form.addRow("Message created:", self.created_label)

        status_group.setLayout(status_form)
        layout.addWidget(status_group)

        # Preview
        preview_label = QLabel("Message preview")
        preview_label.setStyleSheet("font-weight: bold; font-size: 14px; padding-top: 15px;")
        layout.addWidget(preview_label)
        self.preview = QTextEdit()
        self.preview.setReadOnly(True)
        layout.addWidget(self.preview)

        # Save button
        self.save_btn = QPushButton("Save original message to file…")
        self.save_btn.setEnabled(False)
        self.save_btn.clicked.connect(self._save_original)
        layout.addWidget(self.save_btn)

        self.setLayout(layout)

    # ── Helpers ──────────────────────────────────────────────────────────────

    def _browse_file(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "Open PGP message file", "",
            "PGP Files (*.pgp);;All Files (*)"
        )
        if path:
            self.file_path.setText(path)

    def _reset_status(self):
        self.sig_status_label.setText("-")
        self.sig_status_label.setStyleSheet("font-weight: bold;")
        self.author_label.setText("-")
        self.services_label.setText("-")
        self.filename_label.setText("-")
        self.created_label.setText("-")
        self.preview.clear()
        self.save_btn.setEnabled(False)
        self._result = None

    def _update_status_ui(self, result):
        # Signature
        if not result.signed:
            self.sig_status_label.setText("Not signed")
            self.sig_status_label.setStyleSheet("font-weight: bold; color: gray;")
            self.author_label.setText("-")
        elif result.signature_valid is True:
            self.sig_status_label.setText("VALID")
            self.sig_status_label.setStyleSheet("font-weight: bold; color: green;")
            self.author_label.setText(result.sender_key_id or "unknown")
        elif result.signature_valid is False:
            self.sig_status_label.setText("INVALID")
            self.sig_status_label.setStyleSheet("font-weight: bold; color: red;")
            self.author_label.setText(result.sender_key_id or "unknown")
        else:
            self.sig_status_label.setText("Signed - could not verify (no public key)")
            self.sig_status_label.setStyleSheet("font-weight: bold; color: orange;")
            self.author_label.setText(result.sender_key_id or "unknown")

        # Services
        svcs = []
        if result.signed:
            svcs.append("Signed")
        if result.encrypted:
            svcs.append("Encrypted")
        if result.compressed:
            svcs.append("Compressed")
        if result.radix64:
            svcs.append("Radix-64")
        self.services_label.setText(", ".join(svcs) if svcs else "None")

        # Filename & timestamp
        self.filename_label.setText(result.filename or "-")
        if result.creation_timestamp:
            dt = datetime.fromtimestamp(result.creation_timestamp, tz=timezone.utc)
            self.created_label.setText(dt.strftime("%Y-%m-%d %H:%M:%S UTC"))

        # Preview
        try:
            preview_text = result.data[:4096].decode("utf-8", errors="replace")
        except Exception:
            preview_text = "<binary data - use Save to export>"
        self.preview.setPlainText(preview_text)

    # ── Receive action ───────────────────────────────────────────────────────

    def _do_receive(self):
        self._reset_status()

        path = self.file_path.text().strip()
        if not path or not os.path.isfile(path):
            QMessageBox.warning(self, "Error", "Please select a valid PGP message file.")
            return

        # Peek at the header to know what's needed
        try:
            with open(path, "rb") as fh:
                header_line = fh.readline()
                body_start = fh.read()
            header = json.loads(header_line.decode("utf-8"))
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Cannot read message header:\n{e}")
            return

        needs_decrypt = header.get("encrypted", False)
        needs_verify = header.get("signed", False)
        is_radix64 = header.get("radix64", False)

        # Resolve recipient private key for decryption.
        # recipient_key_id is now the first 16 bytes of the body (plaintext),
        # so we can read it directly without decrypting anything.
        recipient_entry = None
        recipient_passphrase = None
        if needs_decrypt:
            body_bytes = base64.b64decode(body_start) if is_radix64 else body_start
            recipient_key_id = body_bytes[:16].decode("ascii")

            ring = KeyRingManager.load_private_key_ring(self.username)
            matching = [k for k in ring if k.key_id == recipient_key_id]

            if not matching:
                QMessageBox.warning(
                    self, "Key not found",
                    f"Message is encrypted for key ID [{recipient_key_id}] "
                    "which is not in your private key ring.\n\nDecryption is not possible."
                )
                return

            recipient_entry = matching[0]
            passphrase, ok = QInputDialog.getText(
                self, "Passphrase",
                f"Enter passphrase for decryption key [{recipient_key_id}]:",
                QLineEdit.Password
            )
            if not ok:
                return
            recipient_passphrase = passphrase

        # First pass: decrypt and decompress to recover the message and sender_key_id.
        # We don't yet know the sender's key ID (it's inside the encrypted body),
        # so we call receive_message without a sender public key first.
        result = receive_message(
            input_file_path=path,
            recipient_private_key_entry=recipient_entry,
            recipient_passphrase=recipient_passphrase,
            sender_public_key_entry=None,
        )

        if result.error and not result.data:
            QMessageBox.critical(self, "Error", result.error)
            return

        # Now we know sender_key_id from the decrypted signature component.
        # Look it up in the public key ring and re-verify if found.
        if needs_verify and result.sender_key_id:
            ring = KeyRingManager.load_public_key_ring(self.username)
            matching = [k for k in ring if k.key_id == result.sender_key_id]
            if matching:
                result = receive_message(
                    input_file_path=path,
                    recipient_private_key_entry=recipient_entry,
                    recipient_passphrase=recipient_passphrase,
                    sender_public_key_entry=matching[0],
                )
            else:
                QMessageBox.information(
                    self, "Sender key not found",
                    f"Signed by key ID [{result.sender_key_id}] which is not in your public key ring.\n"
                    "The message will be recovered but the signature cannot be verified."
                )

        if result.error and not result.data:
            QMessageBox.critical(self, "Error", result.error)
            return
        if result.error:
            QMessageBox.warning(self, "Warning", result.error)

        self._result = result
        self._update_status_ui(result)
        self.save_btn.setEnabled(True)

    # ── Save action ──────────────────────────────────────────────────────────

    def _save_original(self):
        if self._result is None or not self._result.data:
            return

        default_name = self._result.filename or "message"
        path, _ = QFileDialog.getSaveFileName(
            self, "Save original message", default_name
        )
        if path:
            try:
                with open(path, "wb") as fh:
                    fh.write(self._result.data)
                QMessageBox.information(self, "Saved", f"File saved to:\n{path}")
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to save:\n{e}")
