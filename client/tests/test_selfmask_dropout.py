import numpy as np
import pytest

from fedguard_client.crypto.keys import (
    generate_keypair, private_from_bytes, private_to_bytes)
from fedguard_client.crypto.masking import (
    derive_self_mask, mask_update, pairwise_mask_total, unmask_sum)
from fedguard_client.crypto.shamir import combine, split
from fedguard_client.fixedpoint import decode_sum, encode

N_WEIGHTS = 500


def _setup(ids, round_id=1, seed=0):
    rng = np.random.default_rng(seed)
    pairs = {i: generate_keypair() for i in ids}
    pubs = {i: pairs[i][1] for i in ids}
    seeds = {i: rng.bytes(32) for i in ids}
    samples = {i: 100 + 10 * i for i in ids}
    weights = {i: rng.normal(size=N_WEIGHTS).astype(np.float32) for i in ids}
    raw = {i: encode(weights[i], samples[i]) for i in ids}
    masked = {i: mask_update(raw[i], i, pairs[i][0], pubs, round_id,
                             self_seed=seeds[i]) for i in ids}
    return pairs, pubs, seeds, samples, weights, raw, masked


def _add(arrays):
    arrays = list(arrays)
    total = arrays[0].copy()
    for a in arrays[1:]:
        total += a
    return total


def test_without_self_seed_the_pairwise_masks_still_cancel():
    ids = [1, 2, 3]
    pairs, pubs, _, _, _, raw, _ = _setup(ids)
    plain = {i: mask_update(raw[i], i, pairs[i][0], pubs, 1) for i in ids}
    assert np.array_equal(_add(plain.values()), _add(raw.values()))
    expected = raw[1] + pairwise_mask_total(1, pairs[1][0], pubs, 1, N_WEIGHTS)
    assert np.array_equal(plain[1], expected)


def test_self_masks_stop_the_sum_from_being_readable():
    ids = [1, 2, 3]
    _, _, _, _, _, raw, masked = _setup(ids)
    assert not np.array_equal(_add(masked.values()), _add(raw.values()))


def test_no_dropout_removing_self_masks_gives_the_exact_sum():
    ids = [1, 2, 3]
    _, pubs, seeds, _, _, raw, masked = _setup(ids)
    out = unmask_sum(_add(masked.values()), 1, ids, [], seeds, {}, pubs)
    assert np.array_equal(out, _add(raw.values()))


@pytest.mark.parametrize("dropped", [[1], [3], [5], [2, 4]])
def test_dropout_recovery_gives_the_exact_sum_of_the_survivors(dropped):
    ids = [1, 2, 3, 4, 5]
    survivors = [i for i in ids if i not in dropped]
    pairs, pubs, seeds, samples, weights, raw, masked = _setup(ids)

    total = _add(masked[s] for s in survivors)      # dropped clients never upload
    privs = {d: private_from_bytes(private_to_bytes(pairs[d][0])) for d in dropped}
    out = unmask_sum(total, 1, survivors, dropped, seeds, privs, pubs)
    assert np.array_equal(out, _add(raw[s] for s in survivors))

    n = sum(samples[s] for s in survivors)
    expected = sum(weights[s].astype(np.float64) * samples[s] for s in survivors) / n
    assert np.allclose(decode_sum(out, n), expected, atol=1e-6)


def test_recovery_through_shamir_shares():
    ids = [1, 2, 3, 4, 5]
    k = 3
    dropped, survivors = 3, [1, 2, 4, 5]
    pairs, pubs, seeds, _, _, raw, masked = _setup(ids)

    # Every client shares its private key and its self-seed; holder j keeps share j.
    key_shares = {i: split(private_to_bytes(pairs[i][0]), k, len(ids)) for i in ids}
    seed_shares = {i: split(seeds[i], k, len(ids)) for i in ids}

    helpers = [1, 2, 4]                              # any k survivors answer
    priv = private_from_bytes(combine([key_shares[dropped][h - 1] for h in helpers], 32))
    rebuilt = {s: combine([seed_shares[s][h - 1] for h in helpers], 32) for s in survivors}

    total = _add(masked[s] for s in survivors)
    out = unmask_sum(total, 1, survivors, [dropped], rebuilt, {dropped: priv}, pubs)
    assert np.array_equal(out, _add(raw[s] for s in survivors))


def test_a_wrong_seed_does_not_unmask():
    ids = [1, 2, 3]
    _, pubs, seeds, _, _, raw, masked = _setup(ids)
    bad = dict(seeds)
    bad[2] = bytes(32)
    out = unmask_sum(_add(masked.values()), 1, ids, [], bad, {}, pubs)
    assert not np.array_equal(out, _add(raw.values()))


def test_key_share_alone_cannot_unmask_a_live_client():
    """The attack the self-mask exists for: the server wrongly calls live client 2
    'dropped' and gets its private key. Pairwise masks come off, but the self-mask stays."""
    ids = [1, 2, 3]
    pairs, pubs, seeds, _, _, raw, masked = _setup(ids)

    p2 = pairwise_mask_total(2, pairs[2][0], pubs, 1, N_WEIGHTS)
    attacker_view = masked[2] - p2
    assert not np.array_equal(attacker_view, raw[2])
    assert np.array_equal(attacker_view, raw[2] + derive_self_mask(seeds[2], 1, N_WEIGHTS))

    # Why survivors must never reveal BOTH secrets of one client:
    assert np.array_equal(attacker_view - derive_self_mask(seeds[2], 1, N_WEIGHTS), raw[2])
