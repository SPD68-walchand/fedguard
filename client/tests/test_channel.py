import os

import pytest
from cryptography.exceptions import InvalidTag

from fedguard_client.crypto.channel import (
    channel_key, open_sealed, open_shares_from_peer, seal, seal_shares_for_peer)
from fedguard_client.crypto.keys import (
    generate_keypair, private_from_bytes, private_to_bytes)
from fedguard_client.crypto.shamir import combine, split


def _pairs(ids):
    return {i: generate_keypair() for i in ids}


def test_channel_key_matches_on_both_sides_and_depends_on_the_round():
    a, b = generate_keypair(), generate_keypair()
    k_ab = channel_key(a[0], b[1], 1, 1, 2)
    k_ba = channel_key(b[0], a[1], 1, 2, 1)
    assert k_ab == k_ba
    assert channel_key(a[0], b[1], 2, 1, 2) != k_ab


def test_roundtrip():
    a, b = generate_keypair(), generate_keypair()
    msg = os.urandom(136)
    blob = seal(channel_key(a[0], b[1], 1, 1, 2), msg, 1, 1, 2)
    assert open_sealed(channel_key(b[0], a[1], 1, 2, 1), blob, 1, 1, 2) == msg


def test_a_third_party_cannot_open_a_message():
    a, b, c = generate_keypair(), generate_keypair(), generate_keypair()
    blob = seal(channel_key(a[0], b[1], 1, 1, 2), b"secret share", 1, 1, 2)
    wrong = channel_key(c[0], b[1], 1, 3, 2)          # the coordinator's best attempt
    with pytest.raises(InvalidTag):
        open_sealed(wrong, blob, 1, 1, 2)


def test_a_tampered_message_is_rejected():
    a, b = generate_keypair(), generate_keypair()
    key = channel_key(a[0], b[1], 1, 1, 2)
    blob = bytearray(seal(key, b"secret share", 1, 1, 2))
    blob[-1] ^= 1
    with pytest.raises(InvalidTag):
        open_sealed(key, bytes(blob), 1, 1, 2)


@pytest.mark.parametrize("round_id,sender,recipient", [
    (2, 1, 2),      # replayed into another round
    (1, 2, 1),      # direction swapped
    (1, 3, 2),      # passed off as coming from someone else
])
def test_message_is_bound_to_round_sender_and_recipient(round_id, sender, recipient):
    a, b = generate_keypair(), generate_keypair()
    key = channel_key(a[0], b[1], 1, 1, 2)
    blob = seal(key, b"secret share", 1, 1, 2)
    with pytest.raises(InvalidTag):
        open_sealed(key, blob, round_id, sender, recipient)


def test_short_message_is_rejected():
    with pytest.raises(ValueError):
        open_sealed(os.urandom(32), b"short", 1, 1, 2)


def test_a_rebuilt_mask_key_cannot_open_share_messages():
    """The server rebuilds a dropped client's MASK private key. That must not
    help it read the shares that peers sent to that client."""
    j_enc = generate_keypair()
    d_enc = generate_keypair()
    d_mask = generate_keypair()                      # a separate key pair from d_enc
    key_shares = split(os.urandom(32), 2, 3)
    seed_shares = split(os.urandom(32), 2, 3)
    blob = seal_shares_for_peer(7, j_enc[0], 9, d_enc[1], 1, key_shares[0], seed_shares[0])
    stolen = channel_key(d_mask[0], j_enc[1], 1, 9, 7)
    with pytest.raises(InvalidTag):
        open_sealed(stolen, blob, 1, 7, 9)


def test_share_distribution_and_recovery_with_non_contiguous_ids():
    ids = [10, 20, 30, 40, 50]
    k = 3
    rank = {cid: n + 1 for n, cid in enumerate(ids)}
    enc, mask = _pairs(ids), _pairs(ids)
    seeds = {i: os.urandom(32) for i in ids}

    sealed = {}                                      # all the coordinator ever sees
    for i in ids:
        key_shares = split(private_to_bytes(mask[i][0]), k, len(ids))
        seed_shares = split(seeds[i], k, len(ids))
        for j in ids:
            if j != i:
                r = rank[j] - 1
                sealed[(i, j)] = seal_shares_for_peer(
                    i, enc[i][0], j, enc[j][1], 1, key_shares[r], seed_shares[r])

    dropped = 30
    survivors = [10, 20, 40, 50]

    def recover(owner, which):                       # 0 = key share, 1 = seed share
        helpers = [h for h in survivors if h != owner][:k]
        got = [open_shares_from_peer(h, enc[h][0], owner, enc[owner][1], 1,
                                     sealed[(owner, h)])[which] for h in helpers]
        return combine(got, 32)

    rebuilt = recover(dropped, 0)
    assert rebuilt == private_to_bytes(mask[dropped][0])
    assert private_from_bytes(rebuilt) is not None
    for s in survivors:
        assert recover(s, 1) == seeds[s]
