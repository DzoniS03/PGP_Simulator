import hashlib
from datetime import datetime, timezone
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from utility import KeyRingManager
from models import PrivateKeyEntry, PublicKeyEntry
import os

def _derive_key_from_passphrase(passphrase):
    """
    Derive a 128-bit key from passphrase using SHA-1.
    Returns: (key_bytes, passphrase_hash) where key is for CAST-128, hash is for validation
    """
    passphrase_hash = hashlib.sha1(passphrase.encode()).hexdigest()
    # Use lower 128 bits (16 bytes) as encryption key
    key_bytes = hashlib.sha1(passphrase.encode()).digest()[:16]
    return key_bytes, passphrase_hash


def _get_key_id_from_public_key(public_key_pem):
    """
    Extract key ID (lowest 64 bits of modulus) from public key PEM.
    Returns hex string representation.
    """
    public_key = load_pem_public_key(public_key_pem.encode())

    if isinstance(public_key, rsa.RSAPublicKey):
        # Get modulus and extract lowest 64 bits
        modulus = public_key.public_numbers().n
        key_id = modulus & ((1 << 64) - 1)  # Lowest 64 bits
        return f"{key_id:016x}"
    else:
        raise ValueError("Only RSA keys are supported")


def generate_rsa_key_pair(name, email, key_size, passphrase):
    """
    Generate new RSA key pair with user metadata.

    Args:
        name: User's full name
        email: User's email address
        key_size: 1024 or 2048 bits
        passphrase: Passphrase to protect private key

    Returns:
        (PrivateKeyEntry, PublicKeyEntry) - newly generated key pair entries
    """
    if key_size not in [1024, 2048]:
        raise ValueError("Key size must be 1024 or 2048 bits")

    # Generate RSA key pair
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size
    )
    public_key = private_key.public_key()

    # Serialize keys to PEM
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption() # private_pem is later encrypted with AES
    ).decode()

    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    print(public_pem)

    # Get key ID
    key_id = _get_key_id_from_public_key(public_pem)

    # Encrypt private key with passphrase
    key_bytes, passphrase_hash = _derive_key_from_passphrase(passphrase)

    # Use AES-128 in CBC mode (or CAST-128 if available; using AES for simplicity)
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(key_bytes), modes.CBC(iv))
    encryptor = cipher.encryptor()

    private_pem_bytes = private_pem.encode()
    # Pad to block size (PKCS7)
    padding_len = 16 - (len(private_pem_bytes) % 16)
    padded = private_pem_bytes + bytes([padding_len]) * padding_len

    encrypted = encryptor.update(padded) + encryptor.finalize()
    encrypted_with_iv = iv + encrypted
    encrypted_pem = encrypted_with_iv.hex()  # Store as hex string

    # Create entries
    timestamp = int(datetime.now(timezone.utc).timestamp())
    user_id = f"{name} <{email}>"

    private_entry = PrivateKeyEntry(
        timestamp=timestamp,
        key_id=key_id,
        public_key=public_pem,
        encrypted_private_key=encrypted_pem,
        user_id=user_id,
        passphrase_hash=passphrase_hash
    )

    public_entry = PublicKeyEntry(
        timestamp=timestamp,
        key_id=key_id,
        public_key=public_pem,
        owner_trust="ultimate",  # Own keys are completely trusted
        user_id=user_id,
        key_legitimacy="complete",
        signatures=[],
        signature_trust=[]
    )

    return private_entry, public_entry


def decrypt_private_key(encrypted_private_key_hex, passphrase):
    """
    Decrypt private key using passphrase.

    Args:
        encrypted_private_key_hex: Hex-encoded encrypted private key
        passphrase: Passphrase to decrypt

    Returns:
        Private key in PEM format (unencrypted)

    Raises:
        ValueError: If passphrase is incorrect
    """
    key_bytes, _ = _derive_key_from_passphrase(passphrase)

    encrypted_with_iv = bytes.fromhex(encrypted_private_key_hex)
    iv = encrypted_with_iv[:16]
    encrypted = encrypted_with_iv[16:]

    cipher = Cipher(algorithms.AES(key_bytes), modes.CBC(iv))
    decryptor = cipher.decryptor()

    padded = decryptor.update(encrypted) + decryptor.finalize()

    # Remove PKCS7 padding
    padding_len = padded[-1]
    private_pem_bytes = padded[:-padding_len]

    return private_pem_bytes.decode()

def import_private_key_from_pem(pem_content, user_id, passphrase):
    """
    Import a private key from PEM format.

    Args:
        pem_content: PEM-formatted private key (unencrypted or encrypted)
        user_id: User identifier (typically email)
        passphrase: Passphrase to protect the key in storage

    Returns:
        PrivateKeyEntry with the imported key
    """
    # Try to load the PEM to verify it's valid
    try:
        load_pem_private_key(pem_content.encode(), password=None)
    except Exception as e:
        raise ValueError(f"Invalid PEM format: {e}")

    # Extract public key from private key
    private_key = load_pem_private_key(pem_content.encode(), password=None)
    public_key = private_key.public_key()
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()

    # Get key ID
    key_id = _get_key_id_from_public_key(public_pem)

    # Encrypt private key with passphrase
    key_bytes, passphrase_hash = _derive_key_from_passphrase(passphrase)

    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(key_bytes), modes.CBC(iv))
    encryptor = cipher.encryptor()

    private_pem_bytes = pem_content.encode()
    padding_len = 16 - (len(private_pem_bytes) % 16)
    padded = private_pem_bytes + bytes([padding_len]) * padding_len

    encrypted = encryptor.update(padded) + encryptor.finalize()
    encrypted_with_iv = iv + encrypted
    encrypted_pem = encrypted_with_iv.hex()

    timestamp = int(datetime.now(timezone.utc).timestamp())

    return PrivateKeyEntry(
        timestamp=timestamp,
        key_id=key_id,
        public_key=public_pem,
        encrypted_private_key=encrypted_pem,
        user_id=user_id,
        passphrase_hash=passphrase_hash
    )


def import_public_key_from_pem(pem_content):
    """
    Import a public key from PEM format.

    Args:
        pem_content: PEM-formatted public key
        user_id: Optional user identifier; if not provided, will be extracted or set to "Unknown"

    Returns:
        PublicKeyEntry with the imported key
    """
    try:
        load_pem_public_key(pem_content.encode())
    except Exception as e:
        raise ValueError(f"Invalid PEM format: {e}")

    # Get key ID
    key_id = _get_key_id_from_public_key(pem_content)
    user_id = None

    users = KeyRingManager.load_users()
    for key, val in users.items():
        for private_key in val["private_key_ring"]:
            if private_key["key_id"] == key_id:
                user_id = key

    if user_id is None:
        user_id = "Unknown"

    timestamp = int(datetime.now(timezone.utc).timestamp())

    return PublicKeyEntry(
        timestamp=timestamp,
        key_id=key_id,
        public_key=pem_content,
        owner_trust="unknown",  # Imported keys are not trusted by default
        user_id=user_id,
        key_legitimacy="unknown",
        signatures=[],
        signature_trust=[]
    )


def export_key_to_pem(public_key_pem, private_key_encrypted_hex = None, passphrase = None):
    """
    Export a key to PEM format.

    Args:
        public_key_pem: Public key in PEM format (always included)
        private_key_encrypted_hex: Optional encrypted private key (hex)
        passphrase: Required if exporting private key

    Returns:
        PEM-formatted key(s)
    """
    if private_key_encrypted_hex is None:
        # Export public key only
        return public_key_pem

    if passphrase is None:
        raise ValueError("Passphrase required to export private key")

    # Decrypt and return private key
    private_pem = decrypt_private_key(private_key_encrypted_hex, passphrase)
    return private_pem

def extract_clean_key_from_pem(pem_str):
    """
    Extract only the Base64 body of a public key PEM.
    Returns clean single-line string for GUI display.
    """
    lines = pem_str.strip().splitlines()

    body_lines = [
        line for line in lines
        if not line.startswith("-----BEGIN") and not line.startswith("-----END")
    ]

    clean_key = "".join(body_lines)

    return clean_key
