import numpy as np
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .keys import shared_secret


def _expand(secret: bytes, info: bytes, length: int) -> np.ndarray:
    """HKDF-SHA256 to a ChaCha20 key, then `length` pseudorandom uint64 values."""
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(secret)
    stream = Cipher(algorithms.ChaCha20(key, bytes(16)), mode=None).encryptor().update(bytes(8 * length))
    return np.frombuffer(stream, dtype="<u8").copy()


def derive_mask(secret: bytes, round_id: int, length: int) -> np.ndarray:
    """Pairwise mask from a Diffie-Hellman shared secret (same output as before)."""
    return _expand(secret, b"fedguard-mask-round-" + str(round_id).encode(), length)


def derive_self_mask(seed: bytes, round_id: int, length: int) -> np.ndarray:
    """A client's own mask, from its random self-seed (a different info string)."""
    return _expand(seed, b"fedguard-self-mask-round-" + str(round_id).encode(), length)


def pairwise_mask_total(my_id, private, peer_keys, round_id, length):
    """What client my_id adds for its pairwise masks: + for higher-id peers, - for lower-id peers."""
    total = np.zeros(length, dtype=np.uint64)
    for peer_id, peer_public in peer_keys.items():
        if peer_id == my_id:
            continue
        mask = derive_mask(shared_secret(private, peer_public), round_id, length)
        if my_id < peer_id:
            total += mask        # uint64 arithmetic wraps modulo 2^64
        else:
            total -= mask
    return total


def mask_update(update, my_id, private, peer_keys, round_id, self_seed=None):
    """peer_keys maps clientId -> public key bytes (an entry for my own id is skipped).
    With self_seed=None this is the original pairwise-only masking."""
    masked = update.copy()
    masked += pairwise_mask_total(my_id, private, peer_keys, round_id, len(update))
    if self_seed is not None:
        masked += derive_self_mask(self_seed, round_id, len(update))
    return masked


def unmask_sum(total, round_id, survivors, dropped, self_seeds, dropped_privs, pubs):
    """Turns the sum of the survivors' masked updates into the sum of their real updates.

    survivors     ids whose masked update was received
    dropped       ids that published a key but never uploaded
    self_seeds    {survivor id: self-seed}
    dropped_privs {dropped id: private key object (rebuilt from shares)}
    pubs          {id: public key bytes} for every client that published a key
    """
    out = total.copy()
    length = len(total)
    for s in survivors:
        out -= derive_self_mask(self_seeds[s], round_id, length)
    survivor_pubs = {s: pubs[s] for s in survivors}
    for d in dropped:
        out += pairwise_mask_total(d, dropped_privs[d], survivor_pubs, round_id, length)
    return out
