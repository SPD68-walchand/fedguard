from pathlib import Path

import numpy as np
import torch

from common import SmallCNN

torch.manual_seed(0)
model = SmallCNN()

flat = np.concatenate(
    [p.detach().numpy().ravel() for p in model.state_dict().values()]
).astype("<f4")          # little-endian float32
print("weights:", flat.size)   # must print 105866

out = Path("../data/models")
out.mkdir(parents=True, exist_ok=True)
(out / "global-round-0.bin").write_bytes(flat.tobytes())
print("saved", out / "global-round-0.bin")
