from dataclasses import dataclass, asdict

@dataclass
class PrivateKeyEntry:
    """Entry in private key ring"""
    timestamp: int
    key_id: str  # 64-bit hex string (lowest 64 bits of public key modulus)
    public_key: str  # PEM format
    encrypted_private_key: str  # PEM format, encrypted
    user_id: str  # typically email
    passphrase_hash: str  # SHA-1 hash of passphrase (for validation)

    def to_dict(self):
        return asdict(self)

    @staticmethod
    def from_dict(data: dict) -> 'PrivateKeyEntry':
        return PrivateKeyEntry(**data)


@dataclass
class PublicKeyEntry:
    """Entry in public key ring"""
    timestamp: int
    key_id: str  # 64-bit hex string
    public_key: str  # PEM format
    owner_trust: str  # "unknown", "untrusted", "partial", "complete"
    user_id: str  # typically email
    key_legitimacy: str  # "unknown", "marginal", "complete"
    signatures: list = None  # list of key_ids that signed this key
    signature_trust: list = None  # list of trust levels for each signature

    def __post_init__(self):
        if self.signatures is None:
            self.signatures = []
        if self.signature_trust is None:
            self.signature_trust = []

    def to_dict(self):
        return asdict(self)

    @staticmethod
    def from_dict(data: dict) -> 'PublicKeyEntry':
        return PublicKeyEntry(**data)