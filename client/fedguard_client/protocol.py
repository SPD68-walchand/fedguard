"""Client side of the dropout-tolerant secure aggregation protocol.

Pure logic with no network, so the security rules can be tested. The rules
protect the CLIENT: the server is the party being defended against.
"""
import os
from dataclasses import dataclass

from .crypto.channel import open_shares_from_peer, seal_shares_for_peer
from .crypto.keys import generate_keypair, private_to_bytes
from .crypto.masking import mask_update
from .crypto.shamir import share_to_bytes, split


class ProtocolError(Exception):
    """The server's messages are inconsistent or unsafe to answer."""


def threshold(n):
    """More than half the participants."""
    return n // 2 + 1


@dataclass
class RoundState:
    round_id: int
    my_id: int
    mask_private: object
    mask_public: bytes
    enc_private: object
    enc_public: bytes
    self_seed: bytes
    participants: list = None      # ids in ascending order
    mask_keys: dict = None         # id -> masking public key
    enc_keys: dict = None          # id -> encryption public key
    k: int = 0
    received: dict = None          # sender id -> (key share, seed share)
    own_shares: tuple = None       # my own (key share, seed share), from the one split


def new_round(round_id, my_id):
    """Fresh key pairs and a fresh self-seed for every round."""
    mask_private, mask_public = generate_keypair()
    enc_private, enc_public = generate_keypair()
    return RoundState(round_id, my_id, mask_private, mask_public,
                      enc_private, enc_public, os.urandom(32))


def key_message(state):
    """Body of the key post: masking public key, then encryption public key."""
    return state.mask_public + state.enc_public


def accept_keys(state, entries):
    """entries: [{'clientId': int, 'rank': int, 'maskKey': bytes, 'encKey': bytes}]"""
    ids = [e["clientId"] for e in entries]
    if ids != sorted(ids) or len(set(ids)) != len(ids):
        raise ProtocolError("participant list is not strictly ascending")
    if state.my_id not in ids:
        raise ProtocolError("my keys are not in the participant list")
    for position, e in enumerate(entries, start=1):
        if e["rank"] != position:
            raise ProtocolError("rank does not match position")
    by_id = {e["clientId"]: e for e in entries}
    mine = by_id[state.my_id]
    if mine["maskKey"] != state.mask_public or mine["encKey"] != state.enc_public:
        raise ProtocolError("the server changed my public keys")
    state.participants = ids
    state.mask_keys = {i: by_id[i]["maskKey"] for i in ids}
    state.enc_keys = {i: by_id[i]["encKey"] for i in ids}
    state.k = threshold(len(ids))


def rank_of(state, client_id):
    return state.participants.index(client_id) + 1


def build_share_messages(state):
    """One sealed message per peer, holding that peer's share of my masking key
    and of my self-seed. Peer j gets the share whose index equals j's rank."""
    n = len(state.participants)
    key_shares = split(private_to_bytes(state.mask_private), state.k, n)
    seed_shares = split(state.self_seed, state.k, n)
    state.own_shares = (key_shares[rank_of(state, state.my_id) - 1],
                        seed_shares[rank_of(state, state.my_id) - 1])
    out = {}
    for peer in state.participants:
        if peer == state.my_id:
            continue
        r = rank_of(state, peer) - 1
        out[peer] = seal_shares_for_peer(
            state.my_id, state.enc_private, peer, state.enc_keys[peer],
            state.round_id, key_shares[r], seed_shares[r])
    return out


def keep_own_shares(state):
    """My own share of my own secrets, from the single split that was sent out."""
    if state.own_shares is None:
        raise ProtocolError("shares were never built")
    return state.own_shares


def accept_shares(state, sealed):
    """sealed: {sender id: sealed bytes}. Opens and checks every message."""
    expected = set(state.participants) - {state.my_id}
    if set(sealed) != expected:
        raise ProtocolError("did not receive a message from every other participant")
    received = {}
    mine = rank_of(state, state.my_id)
    for sender, blob in sealed.items():
        key_share, seed_share = open_shares_from_peer(
            state.my_id, state.enc_private, sender, state.enc_keys[sender],
            state.round_id, blob)
        if key_share[0] != mine or seed_share[0] != mine:
            raise ProtocolError(f"share from {sender} has the wrong index")
        received[sender] = (key_share, seed_share)
    state.received = received


def make_masked_update(state, encoded):
    """The upload: pairwise masks and my self-mask on top of the encoded update."""
    return mask_update(encoded, state.my_id, state.mask_private, state.mask_keys,
                       state.round_id, self_seed=state.self_seed)


def build_unmask_answer(state, survivors, dropped):
    """The answer to the server's survivor list, with the never-both rule
    enforced here. Returns (key_shares, seed_shares), each {owner id: bytes}."""
    if state.received is None:
        raise ProtocolError("shares were never received")
    survivors, dropped = list(survivors), list(dropped)
    everyone = set(state.participants)
    if len(survivors) != len(set(survivors)) or len(dropped) != len(set(dropped)):
        raise ProtocolError("duplicate ids in the survivor list")
    if set(survivors) & set(dropped):
        raise ProtocolError("a client is listed as both survivor and dropped")
    if set(survivors) | set(dropped) != everyone:
        raise ProtocolError("survivors and dropped do not cover the participants")
    if len(survivors) < state.k:
        raise ProtocolError("too few survivors: refusing to reveal any shares")
    if state.my_id not in survivors:
        raise ProtocolError("I am listed as dropped but I uploaded: refusing")

    own_key_share, own_seed_share = keep_own_shares(state)
    key_shares, seed_shares = {}, {}
    for owner in dropped:                        # key shares only for dropped clients
        key_shares[owner] = share_to_bytes(state.received[owner][0])
    for owner in survivors:                      # seed shares only for survivors
        if owner == state.my_id:
            seed_shares[owner] = share_to_bytes(own_seed_share)
        else:
            seed_shares[owner] = share_to_bytes(state.received[owner][1])

    assert not set(key_shares) & set(seed_shares), "never-both rule violated"
    return key_shares, seed_shares
