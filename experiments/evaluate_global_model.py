import sys

import numpy as np
import torch

from common import SmallCNN, load_mnist, evaluate
from torch.utils.data import DataLoader

n = int(sys.argv[1])
data = open(f"../data/models/global-round-{n}.bin", "rb").read()
flat = np.frombuffer(data, dtype="<f4")

model = SmallCNN()
offset = 0
with torch.no_grad():
    for t in model.state_dict().values():
        k = t.numel()
        t.copy_(torch.from_numpy(flat[offset:offset + k].copy()).view_as(t))
        offset += k

_, test = load_mnist()
acc = evaluate(model, DataLoader(test, batch_size=1000))
print(f"global-round-{n}: test accuracy = {acc:.4f}")
