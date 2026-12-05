import os

import torch
from torch.utils.data import Subset
from torchvision import datasets, transforms

DATA_DIR = os.getenv("DATA_DIR", "../data")


def load_shard(index: int, num_clients: int):
    """This client's slice of MNIST. All clients use the same shuffle, so shards never overlap."""
    tf = transforms.Compose([transforms.ToTensor(),
                             transforms.Normalize((0.1307,), (0.3081,))])
    train = datasets.MNIST(DATA_DIR, train=True, download=True, transform=tf)
    g = torch.Generator().manual_seed(42)
    idx = torch.randperm(len(train), generator=g).tolist()
    size = len(idx) // num_clients
    return Subset(train, idx[index * size:(index + 1) * size])
