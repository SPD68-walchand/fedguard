from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)


def generate_keypair():
    """Returns (private_key_object, public_key_bytes). The private key never leaves the client."""
    private = X25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return private, public


def shared_secret(private: X25519PrivateKey, peer_public: bytes) -> bytes:
    """Diffie-Hellman: my private key + their public key = the same secret they compute."""
    return private.exchange(X25519PublicKey.from_public_bytes(peer_public))


def private_to_bytes(private: X25519PrivateKey) -> bytes:
    """The 32 raw bytes of a private key, so it can be secret-shared."""
    return private.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )


def private_from_bytes(data: bytes) -> X25519PrivateKey:
    """Rebuilds a private key, for example from Shamir shares."""
    return X25519PrivateKey.from_private_bytes(data)
