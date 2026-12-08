import numpy as np


def clip_update(delta: np.ndarray, clip_norm: float):
    """Scales delta down so its L2 norm is at most clip_norm. Returns (clipped, original_norm)."""
    norm = float(np.linalg.norm(delta))
    if clip_norm > 0 and norm > clip_norm:
        delta = (delta * (clip_norm / norm)).astype(delta.dtype)
    return delta, norm


def add_noise(delta, clip_norm, noise_multiplier, num_clients, rng=None):
    """Adds Gaussian noise. Each client adds std = z * C / sqrt(n), so the SUM of n clients
    carries std z * C (the noise is added before masking, so the server only sees the total)."""
    if noise_multiplier <= 0:
        return delta
    rng = rng or np.random.default_rng()
    std = noise_multiplier * clip_norm / np.sqrt(num_clients)
    return delta + rng.normal(0.0, std, size=delta.shape).astype(delta.dtype)


def privatize(local, global_, clip_norm, noise_multiplier, num_clients, rng=None):
    """Clips and noises the update (local - global), then returns the weights to send and the raw norm."""
    if noise_multiplier > 0 and clip_norm <= 0:
        raise ValueError("noise needs a positive clip_norm")
    delta = local.astype(np.float32) - global_.astype(np.float32)
    delta, norm = clip_update(delta, clip_norm)
    delta = add_noise(delta, clip_norm, noise_multiplier, num_clients, rng)
    return (global_ + delta).astype(np.float32), norm
