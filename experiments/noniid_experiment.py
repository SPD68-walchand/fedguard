import argparse
import csv
import sys
from pathlib import Path

import numpy as np
import torch
import torch.nn.functional as F
from torch.utils.data import DataLoader, Subset

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"
sys.path.append(str(HERE.parent / "client"))

from common import SmallCNN, evaluate, load_mnist
from fedguard_client.weights import bytes_to_model, model_to_array

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


def iid_split(labels, n, rng):
    return np.array_split(rng.permutation(len(labels)), n)


def dirichlet_split(labels, n, alpha, rng, min_size=200):
    while True:
        parts = [[] for _ in range(n)]
        for c in range(10):
            idx = np.where(labels == c)[0]
            rng.shuffle(idx)
            p = rng.dirichlet([alpha] * n)
            cuts = (np.cumsum(p) * len(idx)).astype(int)[:-1]
            for i, chunk in enumerate(np.split(idx, cuts)):
                parts[i] += chunk.tolist()
        if min(len(p) for p in parts) >= min_size:
            return [np.array(p) for p in parts]


def shard_split(labels, n, k, rng):
    order = np.argsort(labels, kind="stable")
    chunks = np.array_split(order, n * k)
    perm = rng.permutation(n * k)
    out = []
    for i in range(n):
        mine = [chunks[j] for j in perm[i * k:(i + 1) * k]]
        out.append(np.concatenate(mine))
    return out


def make_split(spec, labels, n, seed):
    rng = np.random.default_rng(seed)
    if spec == "iid":
        return iid_split(labels, n, rng)
    kind, val = spec.split(":")
    if kind == "dir":
        return dirichlet_split(labels, n, float(val), rng)
    if kind == "shard":
        return shard_split(labels, n, int(val), rng)
    raise ValueError(f"unknown split {spec}")


def show_split(spec, parts, labels):
    print(f"\n  class counts per client for '{spec}':")
    print("  client  size  " + " ".join(f"{c:>5d}" for c in range(10)))
    for i, idx in enumerate(parts):
        counts = np.bincount(labels[idx], minlength=10)
        row = " ".join(f"{c:>5d}" for c in counts)
        print(f"  {i + 1:>6d} {len(idx):>5d}  {row}")


def local_train(model, subset, mu, epochs=1, lr=0.05, bs=64):
    """Plain local SGD. If mu > 0, add the FedProx penalty."""
    ref = [p.detach().clone() for p in model.parameters()]
    model.train()
    opt = torch.optim.SGD(model.parameters(), lr=lr, momentum=0.9)
    loader = DataLoader(subset, batch_size=bs, shuffle=True)
    for _ in range(epochs):
        for x, y in loader:
            opt.zero_grad()
            loss = F.cross_entropy(model(x), y)
            if mu > 0:
                prox = sum(((p - g) ** 2).sum()
                           for p, g in zip(model.parameters(), ref))
                loss = loss + (mu / 2) * prox
            loss.backward()
            opt.step()


def run(label, train, parts, test_loader, rounds, mu, seed=0):
    torch.manual_seed(seed)
    model = SmallCNN()
    glob = model_to_array(model)
    sizes = np.array([len(p) for p in parts], dtype=np.float64)
    weights = sizes / sizes.sum()
    shards = [Subset(train, p.tolist()) for p in parts]
    accs = []
    for r in range(rounds):
        locals_ = []
        for shard in shards:
            bytes_to_model(model, glob.tobytes())
            local_train(model, shard, mu)
            locals_.append(model_to_array(model).astype(np.float64))
        glob = sum(w * l for w, l in zip(weights, locals_))
        glob = glob.astype(np.float32)
        bytes_to_model(model, glob.tobytes())
        acc = evaluate(model, test_loader)
        accs.append(acc)
        print(f"  [{label}] round {r + 1}/{rounds}: accuracy {acc:.4f}",
              flush=True)
    return accs


def rounds_to(accs, target):
    for i, a in enumerate(accs, 1):
        if a >= target:
            return str(i)
    return f">{len(accs)}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=10)
    ap.add_argument("--clients", type=int, default=3)
    ap.add_argument("--settings", nargs="+",
                    default=["iid", "dir:0.5", "dir:0.1", "shard:2"])
    ap.add_argument("--prox-on", nargs="*",
                    default=["dir:0.1", "shard:2"],
                    help="settings to also run with FedProx")
    ap.add_argument("--mu", type=float, default=0.1)
    ap.add_argument("--target", type=float, default=0.97)
    ap.add_argument("--seed", type=int, default=0)
    args = ap.parse_args()

    RESULTS.mkdir(exist_ok=True)
    train, test = load_mnist()
    labels = np.array(train.targets)
    test_loader = DataLoader(test, batch_size=1000)

    results = {}
    for spec in args.settings:
        parts = make_split(spec, labels, args.clients, args.seed)
        print(f"\n=== {spec} ===")
        show_split(spec, parts, labels)
        results[spec] = run(spec, train, parts, test_loader,
                            args.rounds, 0.0, args.seed)
        if spec in args.prox_on:
            name = f"{spec} + FedProx(mu={args.mu:g})"
            print(f"\n=== {name} ===")
            results[name] = run(name, train, parts, test_loader,
                                args.rounds, args.mu, args.seed)

    print("\n=== summary ===")
    head = f"{'setting':32s}{'final':>9s}{'best':>9s}"
    head += f"{'rounds to ' + format(args.target, '.0%'):>15s}"
    head += f"{'std last 3':>12s}"
    print(head)
    for name, accs in results.items():
        line = f"{name:32s}{accs[-1]:>9.4f}{max(accs):>9.4f}"
        line += f"{rounds_to(accs, args.target):>15s}"
        line += f"{np.std(accs[-3:]):>12.4f}"
        print(line)

    with open(RESULTS / "noniid.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["setting", "round", "accuracy"])
        for name, accs in results.items():
            for r, a in enumerate(accs, 1):
                w.writerow([name, r, f"{a:.4f}"])

    plt.figure(figsize=(7, 4.5))
    for name, accs in results.items():
        style = "--" if "FedProx" in name else "-"
        plt.plot(range(1, len(accs) + 1), accs, style, marker="o",
                 markersize=3, label=name)
    plt.xlabel("round")
    plt.ylabel("test accuracy")
    plt.ylim(0.4, 1.0)
    plt.legend(fontsize=7)
    plt.tight_layout()
    plt.savefig(RESULTS / "noniid.png", dpi=150)
    print(f"\nsaved {RESULTS}/noniid.csv and noniid.png")


if __name__ == "__main__":
    main()
