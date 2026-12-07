import numpy as np
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .keys import shared_secret


def derive_mask(secret: bytes, round_id: int, length: int) -> np.ndarray:
    """Expands a shared secret into `length` pseudorandom uint64 values."""
    key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"fedguard-mask-round-" + str(round_id).encode(),
    ).derive(secret)
    keystream = Cipher(algorithms.ChaCha20(key, bytes(16)), mode=None).encryptor().update(bytes(8 * length))
    return np.frombuffer(keystream, dtype="<u8").copy()


def mask_update(update: np.ndarray, my_id: int, private, peer_keys: dict, round_id: int) -> np.ndarray:
    """peer_keys maps clientId -> public key bytes (may include my own entry, which is skipped)."""
    masked = update.copy()
    for peer_id, peer_public in peer_keys.items():
        if peer_id == my_id:
            continue
        mask = derive_mask(shared_secret(private, peer_public), round_id, len(update))
        if my_id < peer_id:
            masked += mask       # uint64 arithmetic wraps modulo 2^64
        else:
            masked -= mask
    return masked
