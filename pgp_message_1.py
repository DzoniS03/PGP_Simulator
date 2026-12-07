"""
pgp_message.py  –  PGP message send / receive logic

Message file format
===================

The file written to disk has two clearly separated sections:

1. PLAINTEXT HEADER  (always unencrypted, always present)
   A JSON object on a single line, terminated by a newline.
   Fields:
     pgp_version  : "1.0"
     signed       : bool – signature component present?
     encrypted    : bool – confidentiality component present?
     compressed   : bool – ZIP compression applied to inner body?
     radix64      : bool – body is base-64 encoded?
     sym_algorithm: str  – "AES128" | "TripleDES"  (only meaningful when encrypted)

   Key IDs are NOT in the header. PU_b's key ID is in the session key component
   (plaintext, so the receiver can find the right private key before decryption).
   PU_a's key ID is inside the signature component, which is inside the encrypted
   body, so it is only revealed to the intended receiver.

2. BODY  (everything after the first newline)
   Binary or base-64 text (when radix64=True) that carries, depending on
   the chosen services, a concatenation of the following binary blobs in order:

   [SESSION KEY COMPONENT]  – present only when encrypted
       8 bytes  : recipient key ID (PU_b key ID, plaintext hex as ASCII)
       4 bytes  : len(encrypted_session_key)  – big-endian uint32
       N bytes  : RSA-encrypted session key   – E(PU_b, Ks)

   [INNER BODY]  – optionally ZIP-compressed, then optionally symmetrically
                   encrypted with Ks: E(Ks, inner_body)

       [SIGNATURE COMPONENT]  – present only when signed; inside encrypted body
           8 bytes  : sender key ID (PU_a key ID, plaintext hex as ASCII)
           8 bytes  : signature timestamp (unix epoch, big-endian int64)
           2 bytes  : leading two octets of the plaintext SHA-1 digest
           4 bytes  : len(encrypted_digest)  – big-endian uint32
           N bytes  : RSA signature  – E(PR_a, H(M || timestamp))

       [MESSAGE COMPONENT]  – always present; inside encrypted body
           4 bytes  : len(filename)
           N bytes  : filename (utf-8)
           8 bytes  : message creation timestamp (unix epoch, big-endian int64)
           4 bytes  : len(data)
           N bytes  : data (raw bytes of the original file)

Processing order (sender)
--------------------------
  1. Read file → data bytes
  2. If signing:
       compute digest = SHA-1(data || sig_timestamp_bytes)
       sign digest with sender's RSA private key → encrypted_digest
       serialise signature component (sender_key_id, ts, leading_two, encrypted_digest)
  3. Serialise message component (filename + creation_ts + data)
  4. inner_body = [sig_component?] || msg_component
  5. If compression: inner_body = ZIP(inner_body)
  6. If encryption:
       generate random session key Ks
       inner_body = E(Ks, inner_body)
       enc_session_key = E(PU_b, Ks)
       prepend session key component (recipient_key_id || enc_session_key)
  7. If radix64: base-64 encode the full body
  8. Write header line + body to file

Processing order (receiver) – exact reverse, driven by header flags.
"""

import hashlib
import json
import os
import struct
import zlib
import base64
from datetime import datetime, timezone

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key

from rings import decrypt_private_key

# NOTE: decrypt_private_key is imported lazily inside functions to avoid the
# circular import: rings → utility → rings.


# ─────────────────────────────────────────────
#  Low-level helpers
# ─────────────────────────────────────────────

def _aes128_encrypt(key: bytes, plaintext: bytes) -> bytes:
    """AES-128 CBC encrypt with random IV; returns iv||ciphertext."""
    iv = os.urandom(16)
    # PKCS7 padding
    pad = 16 - len(plaintext) % 16
    plaintext += bytes([pad]) * pad
    # Must create a fresh encryptor
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ct = enc.update(plaintext) + enc.finalize()
    return iv + ct


def _aes128_decrypt(key: bytes, ciphertext: bytes) -> bytes:
    """AES-128 CBC decrypt; strips PKCS7 padding."""
    iv, ct = ciphertext[:16], ciphertext[16:]
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = dec.update(ct) + dec.finalize()
    pad = padded[-1]
    return padded[:-pad]


def _3des_encrypt(key: bytes, plaintext: bytes) -> bytes:
    """TripleDES CBC encrypt.  key must be 24 bytes; returns iv||ciphertext."""
    if len(key) != 24:
        raise ValueError("TripleDES requires a 24-byte key")
    iv = os.urandom(8)
    # PKCS7 padding to 8-byte block
    pad = 8 - len(plaintext) % 8
    plaintext += bytes([pad]) * pad
    enc = Cipher(algorithms.TripleDES(key), modes.CBC(iv)).encryptor()
    ct = enc.update(plaintext) + enc.finalize()
    return iv + ct


def _3des_decrypt(key: bytes, ciphertext: bytes) -> bytes:
    iv, ct = ciphertext[:8], ciphertext[8:]
    dec = Cipher(algorithms.TripleDES(key), modes.CBC(iv)).decryptor()
    padded = dec.update(ct) + dec.finalize()
    pad = padded[-1]
    return padded[:-pad]


def _sym_encrypt(algorithm: str, key: bytes, plaintext: bytes) -> bytes:
    if algorithm == "AES128":
        return _aes128_encrypt(key, plaintext)
    elif algorithm == "TripleDES":
        return _3des_encrypt(key, plaintext)
    else:
        raise ValueError(f"Unsupported algorithm: {algorithm}")


def _sym_decrypt(algorithm: str, key: bytes, ciphertext: bytes) -> bytes:
    if algorithm == "AES128":
        return _aes128_decrypt(key, ciphertext)
    elif algorithm == "TripleDES":
        return _3des_decrypt(key, ciphertext)
    else:
        raise ValueError(f"Unsupported algorithm: {algorithm}")


def _generate_session_key(algorithm: str) -> bytes:
    """Generate a random session key appropriate for the chosen algorithm."""
    if algorithm == "AES128":
        return os.urandom(16)      # 128 bits
    elif algorithm == "TripleDES":
        return os.urandom(24)      # 192 bits (standard 3DES key)
    else:
        raise ValueError(f"Unsupported algorithm: {algorithm}")


def _rsa_encrypt_key(public_key_pem: str, session_key: bytes) -> bytes:
    """Encrypt session_key with recipient's RSA public key (OAEP)."""
    pub = load_pem_public_key(public_key_pem.encode())
    return pub.encrypt(session_key, asym_padding.PKCS1v15())


def _rsa_decrypt_key(private_key_pem: str, encrypted_key: bytes) -> bytes:
    """Decrypt session_key with recipient's RSA private key (OAEP)."""
    priv = load_pem_private_key(private_key_pem.encode(), password=None)
    return priv.decrypt(encrypted_key, asym_padding.PKCS1v15())


def _rsa_sign(private_key_pem: str, digest: bytes) -> bytes:
    """
    'Encrypt' the digest with the sender's private key (raw PKCS#1 v1.5 sign).
    We use RSA sign with PKCS1v15 + pre-hashed data (Prehashed) so the
    receiver can verify with the public key.
    """
    priv = load_pem_private_key(private_key_pem.encode(), password=None)
    return priv.sign(digest, asym_padding.PKCS1v15(), hashes.SHA1())


def _rsa_verify(public_key_pem: str, digest: bytes, signature: bytes) -> bool:
    """Verify a signature produced by _rsa_sign."""
    pub = load_pem_public_key(public_key_pem.encode())
    try:
        pub.verify(signature, digest, asym_padding.PKCS1v15(), hashes.SHA1())
        return True
    except Exception:
        return False


# ─────────────────────────────────────────────
#  Message component serialisation
# ─────────────────────────────────────────────

def _build_message_component(filename: str, data: bytes) -> bytes:
    """
    Serialise the message component (filename + creation timestamp + data).
    Layout:
        4 bytes  : filename length
        N bytes  : filename (utf-8)
        8 bytes  : creation timestamp (unix epoch, big-endian int64)
        4 bytes  : data length
        N bytes  : data
    """
    fn_bytes = filename.encode("utf-8")
    ts = int(datetime.now(timezone.utc).timestamp())
    return (
        struct.pack(">I", len(fn_bytes)) + fn_bytes +
        struct.pack(">q", ts) +
        struct.pack(">I", len(data)) + data
    )


def _parse_message_component(buf: bytes) -> tuple[str, int, bytes]:
    """
    Parse a serialised message component.
    Returns (filename, creation_timestamp, data).
    """
    offset = 0
    fn_len = struct.unpack_from(">I", buf, offset)[0]; offset += 4
    filename = buf[offset: offset + fn_len].decode("utf-8"); offset += fn_len
    ts = struct.unpack_from(">q", buf, offset)[0]; offset += 8
    data_len = struct.unpack_from(">I", buf, offset)[0]; offset += 4
    data = buf[offset: offset + data_len]
    return filename, ts, data


# ─────────────────────────────────────────────
#  Signature component serialisation
# ─────────────────────────────────────────────

def _build_signature_component(
    private_key_pem: str,
    sender_key_id: str,
    data: bytes,
) -> bytes:
    """
    Build the signature blob (lives inside the encrypted body).
    Signs  SHA-1(data || timestamp_bytes)  with the sender's private key.

    Layout (from slide 22, top to bottom of Signature component):
        8 bytes  : sender key ID as ASCII hex (PU_a key ID)
        8 bytes  : signature timestamp (unix epoch, big-endian int64)
        2 bytes  : leading two octets of the plaintext digest
        4 bytes  : len(encrypted_digest)
        N bytes  : RSA signature  E(PR_a, digest)
    """
    sig_ts = int(datetime.now(timezone.utc).timestamp())
    ts_bytes = struct.pack(">q", sig_ts)

    digest = hashlib.sha1(data + ts_bytes).digest()   # 20 bytes
    leading_two = digest[:2]
    encrypted_digest = _rsa_sign(private_key_pem, digest)

    return (
        sender_key_id.encode("ascii") +                # 16 bytes (16-char hex string)
        ts_bytes +                                     # 8 bytes
        leading_two +                                  # 2 bytes
        struct.pack(">I", len(encrypted_digest)) +     # 4 bytes
        encrypted_digest                               # N bytes
    )


def _parse_signature_component(buf: bytes, offset: int) -> tuple[str, int, bytes, bytes, int]:
    """
    Parse the signature component starting at *offset* in buf.
    Returns (sender_key_id, sig_timestamp, leading_two, encrypted_digest, new_offset).
    """
    sender_key_id = buf[offset: offset + 16].decode("ascii"); offset += 16
    sig_ts = struct.unpack_from(">q", buf, offset)[0]; offset += 8
    leading_two = buf[offset: offset + 2]; offset += 2
    ed_len = struct.unpack_from(">I", buf, offset)[0]; offset += 4
    encrypted_digest = buf[offset: offset + ed_len]; offset += ed_len
    return sender_key_id, sig_ts, leading_two, encrypted_digest, offset


# ─────────────────────────────────────────────
#  Public API  –  send
# ─────────────────────────────────────────────

def send_message(
    input_file_path: str,
    output_file_path: str,
    # Signing
    sign: bool = False,
    sender_private_key_entry=None,   # PrivateKeyEntry
    sender_passphrase: str = None,
    # Encryption
    encrypt: bool = False,
    recipient_public_key_entry=None, # PublicKeyEntry
    sym_algorithm: str = "AES128",
    # Extras
    compress: bool = False,
    radix64: bool = False,
) -> None:
    """
    Create a PGP-style protected message file.

    Parameters
    ----------
    input_file_path         : path of the plaintext file to protect
    output_file_path        : destination path for the PGP message file
    sign                    : apply digital signature
    sender_private_key_entry: PrivateKeyEntry of the signer (required if sign=True)
    sender_passphrase       : passphrase to decrypt the sender's private key
    encrypt                 : apply confidentiality (symmetric + RSA session key)
    recipient_public_key_entry: PublicKeyEntry of the recipient (required if encrypt=True)
    sym_algorithm           : "AES128" or "TripleDES"
    compress                : ZIP-compress before encryption
    radix64                 : base-64 encode the final body
    """
    if sign and (sender_private_key_entry is None or sender_passphrase is None):
        raise ValueError("Signing requires sender_private_key_entry and sender_passphrase")
    if encrypt and recipient_public_key_entry is None:
        raise ValueError("Encryption requires recipient_public_key_entry")

    # ── 1.  Read source file ─────────────────────────────────────────────────
    with open(input_file_path, "rb") as fh:
        file_data = fh.read()
    filename = os.path.basename(input_file_path)
    print(filename)

    # ── 2.  Build signature blob (over raw data, before compression) ─────────
    sig_blob = b""
    if sign:
        # Validate passphrase
        pass_hash = hashlib.sha1(sender_passphrase.encode()).hexdigest()
        if pass_hash != sender_private_key_entry.passphrase_hash:
            raise ValueError("Wrong passphrase for sender's private key")

        private_pem = decrypt_private_key(
            sender_private_key_entry.encrypted_private_key,
            sender_passphrase
        )
        sig_blob = _build_signature_component(
            private_pem,
            sender_private_key_entry.key_id,   # PU_a key ID – goes inside encrypted body
            file_data
        )
    print(sig_blob)

    # ── 3.  Serialise message component ─────────────────────────────────────
    msg_component = _build_message_component(filename, file_data)
    print(msg_component)

    # ── 4.  Assemble inner body = sig_blob || msg_component ─────────────────
    inner = sig_blob + msg_component
    print(inner)

    # ── 5.  Compress ────────────────────────────────────────────────────────
    if compress:
        inner = zlib.compress(inner)
    print(inner)

    # ── 6.  Encrypt ─────────────────────────────────────────────────────────
    session_key_component = b""
    if encrypt:
        session_key = _generate_session_key(sym_algorithm)
        inner = _sym_encrypt(sym_algorithm, session_key, inner)
        enc_session_key = _rsa_encrypt_key(
            recipient_public_key_entry.public_key, session_key
        )
        # PU_b key ID is plaintext here – receiver needs it before decryption
        recipient_key_id_bytes = recipient_public_key_entry.key_id.encode("ascii")  # 16 bytes
        session_key_component = (
            recipient_key_id_bytes +
            struct.pack(">I", len(enc_session_key)) +
            enc_session_key
        )
    print(session_key_component)

    # ── 7.  Full body = session_key_component || inner ───────────────────────
    body = session_key_component + inner
    print(body)

    # ── 8.  Radix-64 encode body ─────────────────────────────────────────────
    if radix64:
        body = base64.b64encode(body)   # returns bytes
    print(body)

    # ── 9.  Build plaintext header ───────────────────────────────────────────
    header = {
        "signed": sign,
        "encrypted": encrypt,
        "compressed": compress,
        "radix64": radix64,
        "sym_algorithm": sym_algorithm if encrypt else "",
    }
    header_line = (json.dumps(header, separators=(",", ":")) + "\n").encode("utf-8")

    # ── 10.  Write output file ───────────────────────────────────────────────
    with open(output_file_path, "wb") as fh:
        fh.write(header_line)
        fh.write(body)


# ─────────────────────────────────────────────
#  Public API  –  receive
# ─────────────────────────────────────────────

class ReceiveResult:
    """Container for the result of receive_message()."""
    __slots__ = (
        "filename", "data",
        "signed", "signature_valid", "sender_key_id",
        "encrypted", "compressed", "radix64",
        "creation_timestamp", "error",
    )

    def __init__(self):
        self.filename = ""
        self.data = b""
        self.signed = False
        self.signature_valid = None      # None = not applicable
        self.sender_key_id = ""
        self.encrypted = False
        self.compressed = False
        self.radix64 = False
        self.creation_timestamp = 0
        self.error = ""


def receive_message(
    input_file_path: str,
    # Decryption
    recipient_private_key_entry = None,  # PrivateKeyEntry of the receiver
    recipient_passphrase: str = None,
    # Signature verification – supply the sender's public key entry if available
    sender_public_key_entry=None,      # PublicKeyEntry
) -> ReceiveResult:
    """
    Decrypt, decompress, and verify a PGP-style message file.

    Parameters
    ----------
    input_file_path            : path to the PGP message file
    recipient_private_key_entry: PrivateKeyEntry for decryption (required if encrypted)
    recipient_passphrase       : passphrase to unlock the private key
    sender_public_key_entry    : PublicKeyEntry to verify the signature (required if signed)

    Returns
    -------
    ReceiveResult with all recovered metadata and the plaintext data.
    The .error field is non-empty on failure.
    """
    result = ReceiveResult()

    try:
        with open(input_file_path, "rb") as fh:
            raw = fh.read()

        # ── Parse header ────────────────────────────────────────────────────
        newline_pos = raw.index(b"\n")
        header = json.loads(raw[:newline_pos].decode("utf-8"))
        body = raw[newline_pos + 1:]

        result.signed = header.get("signed", False)
        result.encrypted = header.get("encrypted", False)
        result.compressed = header.get("compressed", False)
        result.radix64 = header.get("radix64", False)
        sym_algorithm = header.get("sym_algorithm", "AES128")

        # ── Radix-64 decode ─────────────────────────────────────────────────
        if result.radix64:
            body = base64.b64decode(body)

        offset = 0

        # ── Decrypt session key & body ───────────────────────────────────────
        if result.encrypted:
            if recipient_private_key_entry is None or recipient_passphrase is None:
                result.error = "Message is encrypted but no recipient private key / passphrase was provided."
                return result

            # Validate passphrase
            pass_hash = hashlib.sha1(recipient_passphrase.encode()).hexdigest()
            if pass_hash != recipient_private_key_entry.passphrase_hash:
                result.error = "Wrong passphrase for recipient's private key."
                return result

            # Parse session key component: recipient key ID (16 ASCII bytes) + length-prefixed enc key
            recipient_key_id = body[offset: offset + 16].decode("ascii"); offset += 16
            sk_len = struct.unpack_from(">I", body, offset)[0]; offset += 4
            enc_session_key = body[offset: offset + sk_len]; offset += sk_len

            private_pem = decrypt_private_key(
                recipient_private_key_entry.encrypted_private_key,
                recipient_passphrase
            )
            try:
                session_key = _rsa_decrypt_key(private_pem, enc_session_key)
            except Exception as e:
                result.error = f"Failed to decrypt session key (wrong recipient key?): {e}"
                return result

            encrypted_inner = body[offset:]
            try:
                inner = _sym_decrypt(sym_algorithm, session_key, encrypted_inner)
            except Exception as e:
                result.error = f"Symmetric decryption failed: {e}"
                return result
        else:
            inner = body[offset:]

        # ── Decompress ───────────────────────────────────────────────────────
        if result.compressed:
            try:
                inner = zlib.decompress(inner)
            except Exception as e:
                result.error = f"Decompression failed: {e}"
                return result

        # inner is now: [sig_component?] [msg_component]
        inner_offset = 0

        # ── Parse & verify signature ─────────────────────────────────────────
        if result.signed:
            # Parse signature component to get sender_key_id (always, even if we
            # can't verify, so ReceiveTab can display who signed it)
            try:
                sender_key_id, sig_ts, leading_two, encrypted_digest, inner_offset = \
                    _parse_signature_component(inner, inner_offset)
                result.sender_key_id = sender_key_id
            except Exception as e:
                result.error = f"Failed to parse signature component: {e}"
                return result

            if sender_public_key_entry is None:
                result.signature_valid = None
                result.error = "Signed message but no sender public key provided for verification."
            else:
                # Parse message component to get the original data for hashing
                try:
                    _, _, msg_data_for_hash = _parse_message_component(inner[inner_offset:])
                except Exception as e:
                    result.error = f"Failed to parse message component: {e}"
                    return result

                ts_bytes = struct.pack(">q", sig_ts)
                expected_digest = hashlib.sha1(msg_data_for_hash + ts_bytes).digest()

                # Quick check: compare leading two octets
                if expected_digest[:2] != leading_two:
                    result.signature_valid = False
                    result.error = "Signature leading-octets mismatch: possible wrong key used."
                else:
                    ok = _rsa_verify(
                        sender_public_key_entry.public_key,
                        expected_digest,
                        encrypted_digest
                    )
                    result.signature_valid = ok
                    if not ok:
                        result.error = "Signature verification FAILED."

        # ── Parse message component ──────────────────────────────────────────
        try:
            result.filename, result.creation_timestamp, result.data = _parse_message_component(inner[inner_offset:])
        except Exception as e:
            result.error = f"Failed to parse message component: {e}"
            return result

    except Exception as e:
        result.error = f"Unexpected error: {e}"

    return result
