import numpy as np

from fedguard_client.crypto.keys import generate_keypair
from fedguard_client.crypto.masking import mask_update
from fedguard_client.fixedpoint import decode_sum, encode


def _setup(n=1000):
    rng = np.random.default_rng(0)
    ids = [1, 2, 3]
    samples = [100, 100, 200]
    pairs = {i: generate_keypair() for i in ids}
    pubs = {i: pairs[i][1] for i in ids}
    weights = [rng.normal(size=n).astype(np.float32) for _ in ids]
    raw = [encode(w, s) for w, s in zip(weights, samples)]
    masked = [mask_update(raw[k], i, pairs[i][0], pubs, round_id=1) for k, i in enumerate(ids)]
    return weights, samples, raw, masked


def _add(arrays):
    total = arrays[0].copy()
    for a in arrays[1:]:
        total += a
    return total


def test_masks_cancel_exactly():
    _, _, raw, masked = _setup()
    assert np.array_equal(_add(masked), _add(raw))


def test_single_masked_update_hides_the_raw_one():
    _, _, raw, masked = _setup()
    assert not np.array_equal(masked[0], raw[0])
    assert np.mean(masked[0] == raw[0]) < 0.001


def test_masked_sum_gives_correct_weighted_average():
    weights, samples, _, masked = _setup()
    got = decode_sum(_add(masked), sum(samples))
    expected = sum(w.astype(np.float64) * s for w, s in zip(weights, samples)) / sum(samples)
    assert np.allclose(got, expected, atol=1e-6)


def test_missing_client_breaks_the_sum():
    """This is why dropout recovery (Shamir) exists."""
    _, _, raw, masked = _setup()
    assert not np.array_equal(_add(masked[:2]), _add(raw[:2]))
