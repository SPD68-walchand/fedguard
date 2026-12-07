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
