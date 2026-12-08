import argparse
import csv
import os
import sys
import time
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
DATA = HERE.parent / "data"
RESULTS = HERE / "results"
sys.path.append(str(HERE.parent / "client"))

from fedguard_client.crypto.keys import generate_keypair
from fedguard_client.crypto.masking import mask_update
from fedguard_client.fixedpoint import encode

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

MODEL_LEN = 105_866
PLAIN_BYTES = MODEL_LEN * 4      # float32 weights
MASKED_BYTES = MODEL_LEN * 8     # masked int64 weights
KEY_ENTRY_BYTES = 60             # approx size of one key entry
MNIST_BYTES = 60_000 * 784 + 60_000


def per_client_round_bytes(n, secure):
    """One client, one round: download the model, upload the update."""
    if not secure:
        return PLAIN_BYTES + PLAIN_BYTES
    return PLAIN_BYTES + MASKED_BYTES + 32 + KEY_ENTRY_BYTES * n


def bench_masking(sizes, repeats):
    rng = np.random.default_rng(0)
    flat = rng.normal(size=MODEL_LEN).astype(np.float32)

    t = time.perf_counter()
    for _ in range(50):
        generate_keypair()
    keygen_ms = (time.perf_counter() - t) / 50 * 1000

    t = time.perf_counter()
    for _ in range(repeats):
        encode(flat, 20000)
    encode_ms = (time.perf_counter() - t) / repeats * 1000

    rows = []
    for n in sizes:
        ids = list(range(1, n + 1))
        pairs = {i: generate_keypair() for i in ids}
        pubs = {i: pairs[i][1] for i in ids}
        enc = encode(flat, 20000)
        times = []
        for _ in range(repeats):
            t = time.perf_counter()
            mask_update(enc, 1, pairs[1][0], pubs, round_id=1)
            times.append(time.perf_counter() - t)
        ms = float(np.median(times)) * 1000
        rows.append((n, ms, ms / max(n - 1, 1)))
    return keygen_ms, encode_ms, rows


def measure_training():
    """Time one epoch of local training on a 20,000-image shard."""
    os.environ.setdefault("DATA_DIR", str(DATA))
    import torch
    from fedguard_client.data import load_shard
    from fedguard_client.model import SmallCNN
    from fedguard_client.trainer import local_train

    torch.manual_seed(0)
    shard = load_shard(0, 3)
    model = SmallCNN()
    t = time.perf_counter()
    local_train(model, shard)
    return time.perf_counter() - t


def check_real_files():
    print("\n--- cross-check against your real files ---")
    model = DATA / "models" / "global-round-0.bin"
    upd = sorted((DATA / "updates").glob("round-1/client-*.bin"))
    if model.exists():
        size = model.stat().st_size
        print(f"  model file  : {size:>9,d} bytes")
        print(f"                (expected {PLAIN_BYTES:,d})")
    else:
        print("  model file  : not found")
    if upd:
        size = upd[0].stat().st_size
        print(f"  update file : {size:>9,d} bytes")
        print(f"                (expected {MASKED_BYTES:,d} if masked,")
        print(f"                 {PLAIN_BYTES:,d} if plain)")
    else:
        print("  update file : not found (run the Docker stack once)")


def part_a(args):
    print("=== Part A: cost of privacy (measured here) ===")
    keygen_ms, encode_ms, rows = bench_masking(args.sizes, args.repeats)
    train_s = measure_training() if args.train_time else None
    print(f"  X25519 key generation   : {keygen_ms:.2f} ms")
    print(f"  fixed-point encoding    : {encode_ms:.2f} ms")
    if train_s:
        print(f"  local training, 1 epoch : {train_s:.1f} s")

    heads = ["clients", "mask ms", "per peer ms",
             "plain B", "masked B", "extra"]
    print("\n  bytes = per client per round (download + upload)")
    print("  " + "".join(f"{h:>14s}" for h in heads))
    out_rows = []
    for n, ms, per_peer in rows:
        pb = per_client_round_bytes(n, False)
        mb = per_client_round_bytes(n, True)
        extra = (mb - pb) / pb * 100
        line = f"{n:>14d}{ms:>14.1f}{per_peer:>14.2f}"
        line += f"{pb:>14,d}{mb:>14,d}{extra:>13.0f}%"
        print("  " + line)
        out_rows.append((n, ms, per_peer, pb, mb, extra))

    with open(RESULTS / "cost_masking.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["clients", "mask_time_ms", "per_peer_ms",
                    "bytes_plain", "bytes_masked", "extra_percent"])
        w.writerows(out_rows)

    ns = [r[0] for r in rows]
    plt.figure(figsize=(6, 4))
    plt.plot(ns, [r[1] for r in rows], marker="o",
             label="masking time per client per round")
    if train_s:
        plt.axhline(train_s * 1000, color="gray", linestyle="--",
                    label=f"training, 1 epoch ({train_s:.0f} s)")
        plt.yscale("log")
    plt.xlabel("clients in the round")
    plt.ylabel("time (ms)")
    plt.legend()
    plt.tight_layout()
    plt.savefig(RESULTS / "cost_masking.png", dpi=150)

    check_real_files()


def part_b(args):
    print("\n=== Part B: data to model vs model to data ===")
    bw = args.bandwidth_mbps * 1e6 / 8
    print(f"  assumed bandwidth: {args.bandwidth_mbps:g} Mbps per client")
    print("  (an assumption, not measured)")
    print(f"  model: {MODEL_LEN:,d} weights = {PLAIN_BYTES:,d} bytes")

    print(f"\n  Total bytes moved. Sending MNIST once = {MNIST_BYTES:,d}")
    heads = ["clients", "rounds", "send data", "fed plain", "fed masked"]
    print("  " + "".join(f"{h:>16s}" for h in heads))
    for n in (3, 10):
        for r in (10, 20):
            fp = n * per_client_round_bytes(n, False) * r
            fm = n * per_client_round_bytes(n, True) * r
            line = f"{n:>16d}{r:>16d}{MNIST_BYTES:>16,d}"
            line += f"{fp:>16,d}{fm:>16,d}"
            print("  " + line)

    print("\n  Crossover = rounds at which federated traffic equals")
    print("  sending the data once. Fewer rounds: federated moves")
    print("  fewer bytes. More rounds: it moves more.")
    cols = ["bytes/image", "dataset bytes"]
    for n in (3, 10, 30):
        cols += [f"n={n} plain", f"n={n} masked"]
    print("  " + "".join(f"{c:>15s}" for c in cols))

    cross_rows = []
    for ib in args.image_bytes:
        D = 60_000 * (ib + 1)
        cells = []
        for n in (3, 10, 30):
            rp = D / (n * per_client_round_bytes(n, False))
            rm = D / (n * per_client_round_bytes(n, True))
            cells += [rp, rm]
            cross_rows.append((ib, D, n, rp, rm))
        row = f"{ib:>15,d}{D:>15,d}"
        row += "".join(f"{c:>15,.1f}" for c in cells)
        print("  " + row)

    with open(RESULTS / "data_vs_model.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["bytes_per_image", "dataset_bytes", "clients",
                    "crossover_plain", "crossover_masked"])
        w.writerows(cross_rows)

    n = 3
    up_data = MNIST_BYTES / n
    fp1 = per_client_round_bytes(n, False) / bw
    fm1 = per_client_round_bytes(n, True) / bw
    print(f"\n  Transfer time per client at {args.bandwidth_mbps:g} Mbps")
    print(f"  (network only), n={n}:")
    print(f"    send own data once         : {up_data / bw:7.1f} s")
    print(f"    federated, 1 round, plain  : {fp1:7.1f} s")
    print(f"    federated, 1 round, masked : {fm1:7.1f} s")
    print("  NOTE: ignores compute. Federated needs every client to")
    print("  train every round; sending data needs one training run.")

    rounds = np.arange(0, args.max_rounds + 1)
    plain = rounds * n * per_client_round_bytes(n, False) / 1e6
    masked = rounds * n * per_client_round_bytes(n, True) / 1e6
    plt.figure(figsize=(6.5, 4))
    plt.plot(rounds, np.full(rounds.shape, MNIST_BYTES / 1e6),
             label="send the data once (MNIST)")
    plt.plot(rounds, plain, label="federated, plain")
    plt.plot(rounds, masked, label="federated, masked")
    plt.xlabel("rounds")
    plt.ylabel("total traffic, 3 clients (MB)")
    plt.legend()
    plt.tight_layout()
    plt.savefig(RESULTS / "data_vs_model.png", dpi=150)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sizes", type=int, nargs="+",
                    default=[3, 5, 10, 20, 50])
    ap.add_argument("--repeats", type=int, default=5)
    ap.add_argument("--train-time", action="store_true",
                    help="also time one epoch of training")
    ap.add_argument("--bandwidth-mbps", type=float, default=10.0,
                    help="assumed link speed per client")
    ap.add_argument("--image-bytes", type=int, nargs="+",
                    default=[784, 150528, 2000000],
                    help="bytes per image: MNIST, 224x224 RGB, 2 MB scan")
    ap.add_argument("--max-rounds", type=int, default=40)
    args = ap.parse_args()

    RESULTS.mkdir(exist_ok=True)
    part_a(args)
    part_b(args)
    print("\nsaved cost_masking.csv/png, data_vs_model.csv/png")
    print(f"in {RESULTS}")


if __name__ == "__main__":
    main()
