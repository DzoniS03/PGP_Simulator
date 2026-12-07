# PGP Simulator

A desktop application that simulates the core services of **PGP (Pretty Good Privacy)**: key generation and key rings, digital signatures, message encryption, compression and Radix-64 conversion. It is built with Python and PyQt5 on top of the `cryptography` library.

The project is for learning purposes. It follows the structure of a PGP message (session key, signature and message components) but uses its own file format, so it does not work with real PGP/GPG tools.

---

## Features

### User accounts
- Register and log in with a username and password.
- Each user has their own **private key ring** and **public key ring**, stored in `users.json`.

### Key management (Keys tab)
- **Generate RSA key pairs** of **1024 or 2048 bits**, tied to a name and email (`Name <email>`).
- Protect each private key with a **passphrase**. The private key is stored encrypted with AES-128-CBC, using a key derived from the passphrase with SHA-1.
- **Import / export** key pairs (private key, PEM) and public keys (PEM).
- **Delete** keys from either ring.
- Every key is identified by its **Key ID**: the lowest 64 bits of the RSA modulus, shown as 16 hex characters.

### Sending a message (Send Message tab)
Pick any file and turn on any combination of PGP services:

| Service | Implementation |
|---|---|
| **Authentication (signature)** | SHA-1 digest of `data ‖ timestamp`, signed with the sender's RSA private key (PKCS#1 v1.5) |
| **Confidentiality** | Random session key; body encrypted with **AES-128** or **TripleDES** (CBC); session key encrypted with the recipient's RSA public key |
| **Compression** | ZIP / zlib |
| **Radix-64 conversion** | Base64 encoding of the message body |

### Receiving a message (Receive Message tab)
- Opens a `.pgp` file and reads its plaintext header to see which services were used.
- Uses the **recipient Key ID** in the session key component to find the right private key automatically, then asks for its passphrase.
- Decrypts, decompresses and parses the message, then finds the **sender's public key** in the public key ring by Key ID and **verifies the signature**.
- Shows the signature status, the sender, and the flags for each service.
- Saves the recovered original file to disk.

---

## Project structure

```
project/
├── gui.py                # Entry point: Login/Register windows, main window, Keys tab
├── send_receive_tabs.py  # Send Message and Receive Message tabs
├── pgp_message_1.py      # PGP message creation and processing (send_message / receive_message)
├── rings.py              # RSA key generation, passphrase protection, PEM import/export
├── utility.py            # KeyRingManager: loads and saves key rings in users.json
├── models.py             # PrivateKeyEntry and PublicKeyEntry dataclasses
├── users.json            # Users and their key rings (created automatically)
├── ring_keys/            # Example exported public keys (.pem)
└── messages/             # Example plaintext files and generated .pgp messages
```

---

## Requirements

- Python **3.9+**
- [PyQt5](https://pypi.org/project/PyQt5/)
- [cryptography](https://pypi.org/project/cryptography/)

Install the dependencies:

```powershell
pip install PyQt5 cryptography
```

---

## Running the application

Run the app **from the project directory**, because `users.json` is opened with a relative path:

```powershell
python gui.py
```

---

## Example walkthrough

Two users, **Alice** and **Bob**, exchange a signed and encrypted message:

1. **Register** both users, then log in as each one and **generate an RSA key pair** on the Keys tab, choosing a passphrase.
2. As each user, **export the public key** to a `.pem` file. As the other user, **import** that file into the public key ring.
3. Log in as **Alice** and open **Send Message**:
   - Choose a source file, such as `messages/message1.txt`.
   - Turn on *Sign*, *Encrypt*, *Compress* and *Radix-64*.
   - Choose Alice's private key for signing and Bob's public key for encryption, then choose AES128 or TripleDES.
   - Choose the output path, such as `messages/out.pgp`, and click **Create PGP Message**. Enter Alice's passphrase when asked.
4. Log in as **Bob** and open **Receive Message**:
   - Choose `out.pgp` and click **Open and Process Message**. Enter Bob's passphrase.
   - Check that the signature is verified as Alice's, then save the original file.

---

## Message file format

A `.pgp` file has two parts:

**1. Plaintext header.** A single JSON line that lists the services used:

```json
{"signed":true,"encrypted":true,"compressed":true,"radix64":true,"sym_algorithm":"AES128"}
```

**2. Body.** The rest of the file. It is Base64-encoded when `radix64` is true.

```
[SESSION KEY COMPONENT]            only when encrypted, in plaintext
    16 B  recipient Key ID (ASCII hex)
     4 B  length of encrypted session key
     N B  E(PU_b, Ks)

[INNER BODY]                       compressed with ZIP, then encrypted with Ks (both optional)
    [SIGNATURE COMPONENT]          only when signed
        16 B  sender Key ID (ASCII hex)
         8 B  signature timestamp
         2 B  leading two octets of the digest
         4 B  signature length
         N B  E(PR_a, SHA-1(M ‖ timestamp))
    [MESSAGE COMPONENT]
         4 B  filename length
         N B  filename
         8 B  creation timestamp
         4 B  data length
         N B  original file data
```

**Sender order:** sign → build message component → compress → encrypt → Radix-64.
**Receiver order:** the reverse, driven by the header flags.

The sender's Key ID is inside the encrypted body, so only the intended recipient can see who signed the message.

---

## Limitations

This is a learning simulator, not a secure tool:

- User **passwords are stored in plaintext** in `users.json`.
- The passphrase key is derived with a single SHA-1 hash rather than a proper KDF such as PBKDF2 or scrypt.
- AES-128 is used instead of CAST-128 to protect stored private keys.
- The file format is custom and does not follow OpenPGP (RFC 4880).
