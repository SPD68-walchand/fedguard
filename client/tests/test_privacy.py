import numpy as np

from fedguard_client.privacy.dp import add_noise, clip_update, privatize


def test_small_update_is_not_changed():
    d = np.array([0.3, 0.4], dtype=np.float32)          # norm 0.5
    out, norm = clip_update(d, 1.0)
    assert np.allclose(out, d) and abs(norm - 0.5) < 1e-6


def test_large_update_is_scaled_to_clip_norm_and_keeps_direction():
    d = np.array([3.0, 4.0], dtype=np.float32)          # norm 5
    out, _ = clip_update(d, 1.0)
    assert abs(np.linalg.norm(out) - 1.0) < 1e-5
    assert np.allclose(out, d / 5.0, atol=1e-5)


def test_zero_noise_multiplier_adds_nothing():
    d = np.ones(10, dtype=np.float32)
    assert np.array_equal(add_noise(d, 1.0, 0.0, 3), d)


def test_noise_level_matches_formula():
    rng = np.random.default_rng(0)
    out = add_noise(np.zeros(200_000, dtype=np.float32), 2.0, 0.5, 4, rng)
    assert abs(out.std() - 0.5 * 2.0 / np.sqrt(4)) < 0.01          # expected 0.5


def test_aggregate_noise_is_z_times_clip():
    rng = np.random.default_rng(1)
    zero = np.zeros(200_000, dtype=np.float32)
    total = sum(add_noise(zero, 2.0, 0.5, 3, rng) for _ in range(3))
    assert abs(total.std() - 0.5 * 2.0) < 0.02                      # expected 1.0


def test_privatize_keeps_small_updates_when_noise_is_off():
    g = np.zeros(5, dtype=np.float32)
    local = np.full(5, 0.1, dtype=np.float32)
    out, _ = privatize(local, g, 10.0, 0.0, 3)
    assert np.allclose(out, local)
