import copy
import torch
import torch.nn.functional as F
from torch.utils.data import DataLoader, Subset
from common import SmallCNN, load_mnist, evaluate

torch.manual_seed(42)
NUM_CLIENTS = 5
ROUNDS = 10
LOCAL_EPOCHS = 1


def local_train(global_model, subset):
    model = copy.deepcopy(global_model)
    model.train()
    opt = torch.optim.SGD(model.parameters(), lr=0.05, momentum=0.9)
    loader = DataLoader(subset, batch_size=64, shuffle=True)
    for _ in range(LOCAL_EPOCHS):
        for x, y in loader:
            opt.zero_grad()
            F.cross_entropy(model(x), y).backward()
            opt.step()
    return model.state_dict()


def fedavg(states, sizes):
    total = sum(sizes)
    avg = copy.deepcopy(states[0])
    for k in avg:
        avg[k] = sum(s[k].float() * (n / total) for s, n in zip(states, sizes))
    return avg


def main():
    train, test = load_mnist()
    test_loader = DataLoader(test, batch_size=1000)

    idx = torch.randperm(len(train)).tolist()
    shard = len(idx) // NUM_CLIENTS
    clients = [Subset(train, idx[i * shard:(i + 1) * shard])
               for i in range(NUM_CLIENTS)]

    global_model = SmallCNN()
    for r in range(1, ROUNDS + 1):
        states = [local_train(global_model, c) for c in clients]
        sizes = [len(c) for c in clients]
        global_model.load_state_dict(fedavg(states, sizes))
        print(f"round {r}: accuracy = {evaluate(global_model, test_loader):.4f}")


if __name__ == "__main__":
    main()
