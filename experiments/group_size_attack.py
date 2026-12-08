import argparse
import csv
from pathlib import Path

import numpy as np
import torch

# gradient_inversion also adds ../client to sys.path, so import it before fedguard_client.
from gradient_inversion import LO, HI, flat, invert, make_model, mse, true_grads, unflat
from common import load_mnist
from fedguard_client.crypto.keys import generate_keypair
from fedguard_client.crypto.masking import mask_update
from fedguard_client.fixedpoint import decode_sum, encode

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


def aggregate_view(vecs, n, model):
    """What the coordinator can compute: the (decoded) sum of n masked updates."""
    if n == 1:
        # A lone client has no peers, so there is nothing to mask: the server sees the update itself.
        return unflat(torch.from_numpy(vecs[0]), model)
    ids = list(range(1, n + 1))
    pairs = {i: generate_keypair() for i in ids}
    pubs = {i: pairs[i][1] for i in ids}
    total = None
    for k, i in enumerate(ids):
        m = mask_update(encode(vecs[k], 1), i, pairs[i][0], pubs, round_id=1)
        total = m if total is None else total + m      # uint64 wraps; the masks cancel
    return unflat(torch.from_numpy(decode_sum(total, n).astype(np.float32)), model)


def noise_reference(xs, draws=5):
    """Best-of-n MSE of random noise images; the 'no information' level for this group size."""
    vals = []
    for _ in range(draws):
        img = torch.randn(1, 1, 28, 28).clamp(LO, HI)
        vals.append(min(mse(img, x) for x in xs))
    return float(np.mean(vals))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sizes", type=int, nargs="+", default=[1, 3, 10, 30])
    ap.add_argument("--trials", type=int, default=5)
    ap.add_argument("--steps", type=int, default=2000)
    ap.add_argument("--start", type=int, default=0, help="first MNIST test index")
    args = ap.parse_args()

    max_n = max(args.sizes)
    _, test = load_mnist()
    model = make_model()
    model.eval()

    rec = {n: {"best": [], "mean": [], "noise": [], "label_in": 0} for n in args.sizes}

    for t in range(args.trials):
        base = args.start + t * max_n
        xs = [test[base + k][0].unsqueeze(0) for k in range(max_n)]
        ys = [int(test[base + k][1]) for k in range(max_n)]
        vecs = [flat(true_grads(model, xs[k], torch.tensor([ys[k]]))).numpy().astype(np.float32)
                for k in range(max_n)]

        print(f"\n=== trial {t + 1}/{args.trials}: images {base}..{base + max_n - 1} ===", flush=True)
        for n in args.sizes:
            view = aggregate_view(vecs[:n], n, model)
            img, label = invert(model, view, args.steps, seed=t)
            per = [mse(img, xs[k]) for k in range(n)]
            best, mean = min(per), float(np.mean(per))
            noise = noise_reference(xs[:n])
            rec[n]["best"].append(best)
            rec[n]["mean"].append(mean)
            rec[n]["noise"].append(noise)
            rec[n]["label_in"] += int(label in ys[:n])
            print(f"  n={n:3d}  best-match MSE {best:.4f}   mean MSE {mean:.4f}   "
                  f"noise reference {noise:.4f}   closest image #{int(np.argmin(per))}", flush=True)

    print("\n=== summary (mean over trials) ===")
    print(f"{'clients':>8s} {'attack best':>12s} {'noise best':>11s} {'ratio':>7s} "
          f"{'attack mean':>12s} {'label in group':>15s}")
    rows = []
    for n in args.sizes:
        b = np.mean(rec[n]["best"])
        z = np.mean(rec[n]["noise"])
        m = np.mean(rec[n]["mean"])
        li = rec[n]["label_in"] / args.trials
        print(f"{n:8d} {b:12.4f} {z:11.4f} {b / z:7.2f} {m:12.4f} {li:15.2f}")
        rows.append((n, b, np.std(rec[n]["best"]), z, m, li))
    print("ratio = attack best / noise best  (1.00 = no better than random noise; lower = more leakage)")

    Path("results").mkdir(exist_ok=True)
    with open("results/group_size.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["clients", "attack_best_mse", "attack_best_std", "noise_best_mse",
                    "attack_mean_mse", "label_in_group"])
        w.writerows(rows)

    ns = [r[0] for r in rows]
    plt.figure(figsize=(6, 4))
    plt.errorbar(ns, [r[1] for r in rows], yerr=[r[2] for r in rows], marker="o", label="attack (best match)")
    plt.plot(ns, [r[4] for r in rows], marker="s", linestyle="--", label="attack (mean over images)")
    plt.plot(ns, [r[3] for r in rows], marker="^", linestyle=":", label="random noise (best of n)")
    plt.xscale("log")
    plt.xticks(ns, [str(n) for n in ns])
    plt.xlabel("clients in the aggregate (one image each)")
    plt.ylabel("reconstruction MSE (higher = less leaked)")
    plt.legend()
    plt.tight_layout()
    plt.savefig("results/group_size.png", dpi=150)
    print("\nsaved results/group_size.csv and results/group_size.png")


if __name__ == "__main__":
    main()
