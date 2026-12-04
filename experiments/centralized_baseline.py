import torch
import torch.nn.functional as F
from torch.utils.data import DataLoader
from common import SmallCNN, load_mnist, evaluate

torch.manual_seed(42)


def main():
    train, test = load_mnist()
    train_loader = DataLoader(train, batch_size=64, shuffle=True)
    test_loader = DataLoader(test, batch_size=1000)

    model = SmallCNN()
    opt = torch.optim.SGD(model.parameters(), lr=0.05, momentum=0.9)

    for epoch in range(1, 6):
        model.train()
        for x, y in train_loader:
            opt.zero_grad()
            F.cross_entropy(model(x), y).backward()
            opt.step()
        print(f"epoch {epoch}: test accuracy = {evaluate(model, test_loader):.4f}")


if __name__ == "__main__":
    main()
