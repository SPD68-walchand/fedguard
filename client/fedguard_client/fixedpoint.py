import numpy as np

SCALE = 1 << 24          # 2^24, must match the coordinator


def encode(weights: np.ndarray, samples: int) -> np.ndarray:
    """float32 weights -> unsigned 64-bit integers, pre-multiplied by the sample count."""
    scaled = np.rint(weights.astype(np.float64) * samples * SCALE)
    return scaled.astype(np.int64).view(np.uint64)


def decode_sum(total: np.ndarray, total_samples: int) -> np.ndarray:
    """Inverse of encode for a SUM of updates; gives the weighted average."""
    return total.view(np.int64).astype(np.float64) / (total_samples * SCALE)
