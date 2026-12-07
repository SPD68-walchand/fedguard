import numpy as np

from fedguard_client.fixedpoint import decode_sum, encode


def test_roundtrip_single_client():
    w = np.array([0.5, -0.25, 3.14159, 0.0, -100.5], dtype=np.float32)
    back = decode_sum(encode(w, 100), 100)
    assert np.allclose(back, w, atol=1e-5)


def test_weighted_average_matches_fedavg():
    a = np.full(4, 1.0, dtype=np.float32)
    b = np.full(4, 2.0, dtype=np.float32)
    c = np.full(4, 6.0, dtype=np.float32)
    total = encode(a, 100) + encode(b, 100) + encode(c, 200)
    assert np.allclose(decode_sum(total, 400), 3.75)     # same 3.75 as the coordinator test

