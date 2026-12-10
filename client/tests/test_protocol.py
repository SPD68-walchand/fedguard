import numpy as np
import pytest

from fedguard_client.crypto.keys import private_from_bytes, private_to_bytes
from fedguard_client.crypto.masking import unmask_sum
from fedguard_client.crypto.shamir import combine, share_from_bytes
from fedguard_client.fixedpoint import decode_sum, encode
from fedguard_client.protocol import (
    ProtocolError, accept_keys, accept_shares, build_share_messages,
    build_unmask_answer, key_message, make_masked_update, new_round, threshold)

IDS = [10, 20, 30, 40, 50]
ROUND = 4
N_WEIGHTS = 64


def _entries(states):
    return [{"clientId": i, "rank": n + 1,
             "maskKey": states[i].mask_public, "encKey": states[i].enc_public}
            for n, i in enumerate(sorted(states))]


def _run_to_shares(ids=IDS):
    """Plays the first two phases honestly through a relay, with no server logic."""
    states = {i: new_round(ROUND, i) for i in ids}
    for s in states.values():
        accept_keys(s, _entries(states))
    sealed = {i: build_share_messages(states[i]) for i in ids}
    for i, s in states.items():
        accept_shares(s, {sender: sealed[sender][i] for sender in ids if sender != i})
    return states


def _uploads(states, uploaders, seed=0):
    rng = np.random.default_rng(seed)
    samples = {i: 100 + i for i in states}
    weights = {i: rng.normal(size=N_WEIGHTS).astype(np.float32) for i in states}
    raw = {i: encode(weights[i], samples[i]) for i in states}
    masked = {i: make_masked_update(states[i], raw[i]) for i in uploaders}
    return samples, weights, raw, masked


def _recover(states, uploaders, helpers, masked):
    """What the server does with the answers, using only the shares it was sent."""
    dropped = [i for i in states if i not in uploaders]
    answers = {h: build_unmask_answer(states[h], uploaders, dropped) for h in helpers}
    total = np.zeros(N_WEIGHTS, dtype=np.uint64)
    for u in uploaders:
        total += masked[u]
    seeds = {u: combine([share_from_bytes(answers[h][1][u]) for h in helpers], 32)
             for u in uploaders}
    privs = {d: private_from_bytes(
                 combine([share_from_bytes(answers[h][0][d]) for h in helpers], 32))
             for d in dropped}
    pubs = {i: states[i].mask_public for i in states}
    return unmask_sum(total, ROUND, uploaders, dropped, seeds, privs, pubs)


@pytest.mark.parametrize("uploaders", [
    [10, 20, 40, 50],           # one client dropped
    [10, 20, 30, 40, 50],       # nobody dropped
    [20, 40, 50],               # two dropped, exactly the threshold
])
def test_round_with_clients_dropping_recovers_the_exact_sum(uploaders):
    states = _run_to_shares()
    samples, weights, raw, masked = _uploads(states, uploaders)
    out = _recover(states, uploaders, uploaders[:threshold(len(IDS))], masked)

    expected = np.zeros(N_WEIGHTS, dtype=np.uint64)
    for u in uploaders:
        expected += raw[u]
    assert np.array_equal(out, expected)

    n = sum(samples[u] for u in uploaders)
    want = sum(weights[u].astype(np.float64) * samples[u] for u in uploaders) / n
    assert np.allclose(decode_sum(out, n), want, atol=1e-6)


def test_every_survivor_answering_gives_the_same_result():
    states = _run_to_shares()
    uploaders = [10, 20, 40, 50]
    _, _, raw, masked = _uploads(states, uploaders)
    out = _recover(states, uploaders, uploaders, masked)
    expected = np.zeros(N_WEIGHTS, dtype=np.uint64)
    for u in uploaders:
        expected += raw[u]
    assert np.array_equal(out, expected)


def test_answers_never_reveal_both_secrets_of_one_client():
    states = _run_to_shares()
    for h in (10, 20, 40, 50):
        key_shares, seed_shares = build_unmask_answer(states[h], [10, 20, 40, 50], [30])
        assert set(key_shares) == {30}
        assert set(seed_shares) == {10, 20, 40, 50}
        assert not set(key_shares) & set(seed_shares)


def test_a_client_listed_as_dropped_but_alive_refuses_to_answer():
    states = _run_to_shares()
    with pytest.raises(ProtocolError):
        build_unmask_answer(states[30], [10, 20, 40, 50], [30])


def test_a_survivor_list_that_is_too_small_is_refused():
    states = _run_to_shares()
    with pytest.raises(ProtocolError):
        build_unmask_answer(states[10], [10, 20], [30, 40, 50])   # k = 3


def test_a_client_in_both_lists_is_refused():
    states = _run_to_shares()
    with pytest.raises(ProtocolError):
        build_unmask_answer(states[10], [10, 20, 40, 50], [20, 30])


def test_lists_that_do_not_cover_the_participants_are_refused():
    states = _run_to_shares()
    with pytest.raises(ProtocolError):
        build_unmask_answer(states[10], [10, 20, 40], [30])       # 50 missing
    with pytest.raises(ProtocolError):
        build_unmask_answer(states[10], [10, 20, 40, 50, 99], [30])


def test_a_swapped_public_key_of_my_own_is_detected():
    states = {i: new_round(ROUND, i) for i in IDS}
    entries = _entries(states)
    entries[0] = dict(entries[0], maskKey=bytes(32))
    with pytest.raises(ProtocolError):
        accept_keys(states[10], entries)


def test_a_swapped_key_of_someone_else_cannot_be_detected():
    """A documented limit: without signed keys, a client cannot tell whether the
    server replaced another client's key. This is the unauthenticated-keys weakness."""
    states = {i: new_round(ROUND, i) for i in IDS}
    entries = _entries(states)
    entries[2] = dict(entries[2], maskKey=bytes(32))
    accept_keys(states[10], entries)                    # accepted without complaint


def test_an_unsorted_or_mislabelled_participant_list_is_rejected():
    states = {i: new_round(ROUND, i) for i in IDS}
    entries = _entries(states)
    with pytest.raises(ProtocolError):
        accept_keys(states[10], list(reversed(entries)))
    bad = [dict(e) for e in entries]
    bad[1]["rank"] = 7
    with pytest.raises(ProtocolError):
        accept_keys(states[10], bad)


def test_missing_share_messages_are_rejected():
    states = {i: new_round(ROUND, i) for i in IDS}
    for s in states.values():
        accept_keys(s, _entries(states))
    sealed = {i: build_share_messages(states[i]) for i in IDS}
    got = {s: sealed[s][10] for s in IDS if s != 10}
    got.pop(40)
    with pytest.raises(ProtocolError):
        accept_shares(states[10], got)


def test_each_round_uses_fresh_keys_and_seed():
    a, b = new_round(1, 10), new_round(2, 10)
    assert a.mask_public != b.mask_public and a.enc_public != b.enc_public
    assert a.self_seed != b.self_seed
    assert key_message(a) == a.mask_public + a.enc_public


def test_masking_and_encryption_keys_are_different():
    s = new_round(ROUND, 10)
    assert s.mask_public != s.enc_public
    assert private_to_bytes(s.mask_private) != private_to_bytes(s.enc_private)


def test_threshold_is_more_than_half():
    assert [threshold(n) for n in (3, 4, 5, 6)] == [2, 3, 3, 4]
