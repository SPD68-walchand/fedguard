import itertools
import os

import pytest

from fedguard_client.crypto.shamir import (
    combine, share_from_bytes, share_to_bytes, split)


def test_any_k_shares_rebuild_the_secret():
    secret = os.urandom(32)
    shares = split(secret, 3, 5)
    for subset in itertools.combinations(shares, 3):
        assert combine(list(subset), 32) == secret


def test_more_than_k_shares_also_work():
    secret = os.urandom(32)
    shares = split(secret, 3, 5)
    assert combine(shares, 32) == secret
    assert combine(shares[:4], 32) == secret


def test_fewer_than_k_shares_do_not_give_the_secret():
    secret = os.urandom(32)
    shares = split(secret, 3, 5)
    for subset in itertools.combinations(shares, 2):
        try:
            got = combine(list(subset), 32)
        except ValueError:
            continue
        assert got != secret


def test_hand_made_example_from_the_notes():
    # f(x) = 5 + 3x, shares (1, 8), (2, 11), (3, 14)
    assert combine([(1, 8), (2, 11)], 1) == b"\x05"
    assert combine([(2, 11), (3, 14)], 1) == b"\x05"


def test_secret_with_leading_zero_bytes():
    secret = bytes(5) + os.urandom(27)
    assert combine(split(secret, 2, 3)[:2], 32) == secret


def test_threshold_equal_to_n():
    secret = os.urandom(32)
    shares = split(secret, 4, 4)
    assert combine(shares, 32) == secret
    # With one share missing the result is either an error or a wrong value.
    try:
        got = combine(shares[:3], 32)
    except ValueError:
        return
    assert got != secret


def test_one_tampered_share_breaks_the_result():
    # Shamir has no integrity check, so shares must be authenticated elsewhere.
    secret = os.urandom(32)
    shares = split(secret, 3, 5)
    x, y = shares[0]
    shares[0] = (x, y + 1)
    try:
        got = combine(shares[:3], 32)
    except ValueError:
        return
    assert got != secret


def test_duplicate_index_is_rejected():
    shares = split(os.urandom(32), 2, 3)
    with pytest.raises(ValueError):
        combine([shares[0], shares[0]], 32)


def test_bad_parameters_are_rejected():
    with pytest.raises(ValueError):
        split(os.urandom(32), 4, 3)
    with pytest.raises(ValueError):
        split(os.urandom(32), 0, 3)


def test_share_serialisation_roundtrip():
    secret = os.urandom(32)
    shares = split(secret, 2, 3)
    back = [share_from_bytes(share_to_bytes(s)) for s in shares]
    assert back == shares
    assert combine(back[:2], 32) == secret
