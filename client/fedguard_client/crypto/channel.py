"""Authenticated encryption for the share messages relayed by the coordinator."""
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .keys import shared_secret
from .shamir import X_BYTES, Y_BYTES, share_from_bytes, share_to_bytes

NONCE_BYTES = 12
TAG_BYTES = 16
SHARE_BYTES = X_BYTES + Y_BYTES


def channel_key(my_enc_private, peer_enc_public, round_id, id_a, id_b):
    """AES key for the pair {a, b} in one round (same on both sides)."""
    lo, hi = sorted((id_a, id_b))
    info = f"fedguard-share-channel|round={round_id}|{lo}|{hi}".encode()
    secret = shared_secret(my_enc_private, peer_enc_public)
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(secret)


def _aad(round_id, sender, recipient):
    return f"fedguard-share|round={round_id}|from={sender}|to={recipient}".encode()


def seal(key, plaintext, round_id, sender, recipient):
    """AES-GCM. Round, sender and recipient are authenticated, so a message
    cannot be replayed into another round, or passed off as from someone else."""
    nonce = os.urandom(NONCE_BYTES)
    ct = AESGCM(key).encrypt(nonce, plaintext, _aad(round_id, sender, recipient))
    return nonce + ct


def open_sealed(key, blob, round_id, sender, recipient):
    if len(blob) < NONCE_BYTES + TAG_BYTES:
        raise ValueError("message too short")
    return AESGCM(key).decrypt(
        blob[:NONCE_BYTES], blob[NONCE_BYTES:], _aad(round_id, sender, recipient))


def seal_shares_for_peer(my_id, my_enc_private, peer_id, peer_enc_public,
                         round_id, key_share, seed_share):
    """My share of my mask private key and of my self-seed, for one peer."""
    key = channel_key(my_enc_private, peer_enc_public, round_id, my_id, peer_id)
    plaintext = share_to_bytes(key_share) + share_to_bytes(seed_share)
    return seal(key, plaintext, round_id, my_id, peer_id)


def open_shares_from_peer(my_id, my_enc_private, peer_id, peer_enc_public,
                          round_id, blob):
    """Returns (key_share, seed_share) that peer_id sent to me."""
    key = channel_key(my_enc_private, peer_enc_public, round_id, my_id, peer_id)
    data = open_sealed(key, blob, round_id, peer_id, my_id)
    if len(data) != 2 * SHARE_BYTES:
        raise ValueError("bad share message")
    return (share_from_bytes(data[:SHARE_BYTES]),
            share_from_bytes(data[SHARE_BYTES:]))
