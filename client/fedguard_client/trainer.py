import torch
import torch.nn.functional as F
from torch.utils.data import DataLoader


def local_train(model, subset, epochs=1, lr=0.05, batch_size=64):
    model.train()
    opt = torch.optim.SGD(model.parameters(), lr=lr, momentum=0.9)
    loader = DataLoader(subset, batch_size=batch_size, shuffle=True)
    for _ in range(epochs):
        for x, y in loader:
            opt.zero_grad()
            F.cross_entropy(model(x), y).backward()
            opt.step()
