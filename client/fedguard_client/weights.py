import numpy as np
import torch


def model_to_bytes(model) -> bytes:
    """All weights as one flat little-endian float32 array."""
    flat = np.concatenate(
        [p.detach().cpu().numpy().ravel() for p in model.state_dict().values()]
    ).astype("<f4")
    return flat.tobytes()


def bytes_to_model(model, data: bytes) -> None:
    """Loads a flat float32 array into the model, layer by layer."""
    flat = np.frombuffer(data, dtype="<f4")
    offset = 0
    with torch.no_grad():
        for tensor in model.state_dict().values():
            n = tensor.numel()
            tensor.copy_(torch.from_numpy(flat[offset:offset + n].copy()).view_as(tensor))
            offset += n
    if offset != flat.size:
        raise ValueError(f"Expected {offset} weights but received {flat.size}")
        
def model_to_array(model) -> np.ndarray:
    """All weights as one flat float32 array (same order as model_to_bytes)."""
    return np.concatenate(
        [p.detach().cpu().numpy().ravel() for p in model.state_dict().values()]
    ).astype("<f4")
