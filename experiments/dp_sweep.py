import argparse
import csv
import sys
from pathlib import Path

import numpy as np
import torch
import torch.nn.functional as F
from torch.utils.data import DataLoader, Subset

sys.path.append(str(Path(__file__).resolve().parent.parent / "client"))

from common import SmallCNN, evaluate, load_mnist
from fedguard_client.privacy.dp import privatize
from fedguard_client.weights import bytes_to_model, model_to_array


def local_train(model, subset, epochs=1, lr=0.05, batch_size=64):
    model.train()
    opt = torch.optim.SGD(model.parameters(), lr=lr, momentum=0.9)
    loader = DataLoader(subset, batch_size=batch_size, shuffle=True)
    for _ in range(epochs):
        for x, y in loader:
            opt.zero_grad()
            F.cross_entropy(model(x), y).backward()
            opt.step()


def make_shards(train, n):
    g = torch.Generator().manual_seed(42)
    idx = torch.randperm(len(train), generator=g).tolist()
    size = len(idx) // n
    return [Subset(train, idx[i * size:(i + 1) * size]) for i in range(n)]


def run(label, shards, test_loader, rounds, clip, z, seed=0):
    """FedAvg with equal-size shards, so the average is a plain mean of the clients' weights."""
    torch.manual_seed(seed)
    rng = np.random.default_rng(seed)
    model = SmallCNN()
    glob = model_to_array(model)
    first_round_norms, acc = [], 0.0
    for r in range(rounds):
        locals_ = []
        for shard in shards:
            bytes_to_model(model, glob.tobytes())
            local_train(model, shard)
            local = model_to_array(model)
            if clip > 0:
                local, norm = privatize(local, glob, clip, z, len(shards), rng)
            else:
                norm = float(np.linalg.norm(local - glob))
            if r == 0:
                first_round_norms.append(norm)
            locals_.append(local)
        glob = np.mean(locals_, axis=0).astype(np.float32)
        bytes_to_model(model, glob.tobytes())
        acc = evaluate(model, test_loader)
        print(f"  [{label}] round {r + 1}/{rounds}: accuracy {acc:.4f}", flush=True)
    return acc, first_round_norms


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=5)
    ap.add_argument("--clients", type=int, default=3)
    ap.add_argument("--clip", type=float, default=0,
                    help="clip norm; 0 = use the median round-1 update norm")
    ap.add_argument("--noise", type=float, nargs="+", default=[0.001, 0.003, 0.01, 0.03],
                    help="noise multipliers z; per-coordinate std of the summed noise = z * clip")
    args = ap.parse_args()

    train, test = load_mnist()
    shards = make_shards(train, args.clients)
    test_loader = DataLoader(test, batch_size=1000)

    results = []
    print("\n== no clipping, no noise ==", flush=True)
    acc, norms = run("baseline", shards, test_loader, args.rounds, 0, 0)
    results.append(("no clip, no noise", 0, 0, acc))
    print(f"round-1 update norms: {[round(n, 3) for n in norms]}", flush=True)

    clip = args.clip if args.clip > 0 else float(np.median(norms))
    print(f"\nusing clip norm C = {clip:.4f}", flush=True)

    print("\n== clip only ==", flush=True)
    acc, _ = run("clip", shards, test_loader, args.rounds, clip, 0)
    results.append(("clip only", clip, 0, acc))

    for z in args.noise:
        print(f"\n== clip + noise z={z} ==", flush=True)
        acc, _ = run(f"z={z}", shards, test_loader, args.rounds, clip, z)
        results.append((f"clip + noise z={z}", clip, z, acc))

    print("\n=== summary ===")
    print(f"{'setting':28s} {'clip C':>8s} {'z':>8s} {'accuracy':>9s}")
    for name, c, z, a in results:
        print(f"{name:28s} {c:8.3f} {z:8.3f} {a:9.4f}")

    Path("results").mkdir(exist_ok=True)
    with open("results/dp_sweep.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["setting", "clip_norm", "noise_multiplier", "accuracy"])
        w.writerows(results)
    print("\nsaved results/dp_sweep.csv")


if __name__ == "__main__":
    main()
