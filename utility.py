import json
import os
from models import PrivateKeyEntry, PublicKeyEntry

USERS_FILE = "users.json"

class KeyRingManager:

    @staticmethod
    def load_users() -> dict:
        if not os.path.exists(USERS_FILE):
            return {}

        with open(USERS_FILE, "r") as f:
            return json.load(f)

    @staticmethod
    def save_users(users_data: dict) -> None:
        """Save all users to users.json"""
        with open(USERS_FILE, "w") as f:
            json.dump(users_data, f, indent=4)

    @staticmethod
    def load_private_key_ring(username):
        """Load private key ring for a user"""
        users = KeyRingManager.load_users()
        ring_data = users[username].get("private_key_ring", [])
        return [PrivateKeyEntry.from_dict(entry) for entry in ring_data]

    @staticmethod
    def load_public_key_ring(username):
        """Load public key ring for a user"""
        users = KeyRingManager.load_users()
        ring_data = users[username].get("public_key_ring", [])
        return [PublicKeyEntry.from_dict(entry) for entry in ring_data]

    @staticmethod
    def save_private_key_ring(username, ring):
        """Save private key ring for a user"""
        users = KeyRingManager.load_users()
        users[username]["private_key_ring"] = [entry.to_dict() for entry in ring]
        KeyRingManager.save_users(users)

    @staticmethod
    def save_public_key_ring(username, ring):
        """Save public key ring for a user"""
        users = KeyRingManager.load_users()
        users[username]["public_key_ring"] = [entry.to_dict() for entry in ring]
        KeyRingManager.save_users(users)

    @staticmethod
    def add_private_key(username, key_entry):
        """Add a private key to user's ring"""
        ring = KeyRingManager.load_private_key_ring(username)

        # Check if key already exists (by key_id)
        ring = [k for k in ring if k.key_id != key_entry.key_id]
        ring.append(key_entry)

        KeyRingManager.save_private_key_ring(username, ring)

    @staticmethod
    def add_public_key(username, key_entry):
        """Add a public key to user's ring"""
        ring = KeyRingManager.load_public_key_ring(username)

        # Check if key already exists (by key_id)
        ring = [k for k in ring if k.key_id != key_entry.key_id]
        ring.append(key_entry)

        KeyRingManager.save_public_key_ring(username, ring)

    @staticmethod
    def remove_private_key(username, key_id):
        """Remove a private key from user's ring. Returns True if removed, False if not found"""
        ring = KeyRingManager.load_private_key_ring(username)
        original_len = len(ring)
        ring = [k for k in ring if k.key_id != key_id]

        if len(ring) < original_len:
            KeyRingManager.save_private_key_ring(username, ring)
            return True
        return False

    @staticmethod
    def remove_public_key(username, key_id):
        """Remove a public key from user's ring. Returns True if removed, False if not found"""
        ring = KeyRingManager.load_public_key_ring(username)
        original_len = len(ring)
        ring = [k for k in ring if k.key_id != key_id]

        if len(ring) < original_len:
            KeyRingManager.save_public_key_ring(username, ring)
            return True
        return False

    @staticmethod
    def get_private_key(username, key_id):
        """Get a private key by key_id"""
        ring = KeyRingManager.load_private_key_ring(username)
        for key in ring:
            if key.key_id == key_id:
                return key
        return None

    @staticmethod
    def get_public_key(username, key_id):
        """Get a public key by key_id"""
        ring = KeyRingManager.load_public_key_ring(username)
        for key in ring:
            if key.key_id == key_id:
                return key
        return None
