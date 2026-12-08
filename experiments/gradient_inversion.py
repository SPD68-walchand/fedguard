import argparse
import sys
from pathlib import Path

import matplotlib
import numpy as np
import torch
import torch.nn.functional as F

matplotlib.use("Agg")
import matplotlib.pyplot as plt

# Reuse the real client code, so the masked case uses the exact pipeline you built.
sys.path.append(str(Path(__file__).resolve().parent.parent / "client"))

from common import SmallCNN, load_mnist
from fedguard_client.crypto.keys import generate_keypair
from fedguard_client.crypto.masking import mask_update
from fedguard_client.fixedpoint import decode_sum, encode
from fedguard_client.privacy.dp import add_noise, clip_update
from fedguard_client.weights import bytes_to_model

MEAN, STD = 0.1307, 0.3081
LO, HI = (0 - MEAN) / STD, (1 - MEAN) / STD      # valid range in normalised space


def make_model():
    """The round-0 model the clients actually start from (random init if the file is missing)."""
    model = SmallCNN()
    path = Path("../data/models/global-round-0.bin")
    if path.exists():
        bytes_to_model(model, path.read_bytes())
    return model


def true_grads(model, x, y):
    loss = F.cross_entropy(model(x), y)
    return torch.autograd.grad(loss, list(model.parameters()))


def flat(gs):
    return torch.cat([g.reshape(-1) for g in gs])


def unflat(vec, model):
    out, i = [], 0
    for p in model.parameters():
        n = p.numel()
        out.append(vec[i:i + n].view_as(p))
        i += n
    return out


def cosine_loss(gs_a, gs_b):
    a, b = flat(gs_a), flat(gs_b)
    return 1 - (a * b).sum() / (a.norm() * b.norm() + 1e-12)


def tv(x):
    return ((x[..., 1:, :] - x[..., :-1, :]).abs().mean()
            + (x[..., :, 1:] - x[..., :, :-1]).abs().mean())


def infer_label(target):
    """For one image, the last-layer bias gradient (softmax - onehot) is negative only at the true class."""
    return int(torch.argmin(target[-1]))


def invert(model, target, steps, seed):
    """Finds an image whose gradient matches `target`. Returns (image, guessed_label)."""
    torch.manual_seed(seed)
    label = infer_label(target)
    y = torch.tensor([label])
    x = torch.randn(1, 1, 28, 28).clamp(LO, HI)
    x.requires_grad_(True)
    opt = torch.optim.Adam([x], lr=0.1)
    sched = torch.optim.lr_scheduler.MultiStepLR(
        opt, [int(steps * 0.5), int(steps * 0.75)], gamma=0.3)
    params = list(model.parameters())
    for _ in range(steps):
        opt.zero_grad()
        loss_ce = F.cross_entropy(model(x), y)
        g = torch.autograd.grad(loss_ce, params, create_graph=True)
        loss = cosine_loss(g, target) + 0.01 * tv(x)
        x.grad, = torch.autograd.grad(loss, x)
        opt.step()
        sched.step()
        with torch.no_grad():
            x.clamp_(LO, HI)
    return x.detach(), label


def to01(x):
    return (x * STD + MEAN).clamp(0, 1)


def mse(a, b):
    return float(((to01(a) - to01(b)) ** 2).mean())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=3)
    ap.add_argument("--steps", type=int, default=2000)
    ap.add_argument("--start", type=int, default=0, help="first MNIST test index")
    ap.add_argument("--noise-mult", type=float, default=0.0,
                    help="clip each client's gradient and add noise with multiplier z (0 = off)")
    args = ap.parse_args()

    _, test = load_mnist()
    model = make_model()
    model.eval()                      # no dropout/batchnorm anyway; keeps the gradient deterministic

    # Three clients, each holding one image. Keys are generated exactly like the real clients do.
    ids = [1, 2, 3]
    pairs = {i: generate_keypair() for i in ids}
    pubs = {i: pairs[i][1] for i in ids}

    rows = []
    stats = {"plain": [], "masked": [], "aggregate": [], "noise": []}
    label_ok = {"plain": 0, "masked": 0, "aggregate": 0}

    for t in range(args.trials):
        idx = args.start + t * 3
        samples = [test[idx + k] for k in range(3)]
        xs = [s[0].unsqueeze(0) for s in samples]
        ys = [torch.tensor([s[1]]) for s in samples]
        grads = [true_grads(model, xs[k], ys[k]) for k in range(3)]
        vecs = [flat(g).numpy().astype(np.float32) for g in grads]
        if args.noise_mult > 0:
            C = float(np.median([np.linalg.norm(v) for v in vecs]))
            rng = np.random.default_rng(1000 + t)
            vecs = [add_noise(clip_update(v, C)[0], C, args.noise_mult, 3, rng) for v in vecs]

        # What the coordinator would see with FedGuard: masked integers.
        masked = [mask_update(encode(vecs[k], 1), ids[k], pairs[ids[k]][0], pubs, round_id=1)
                  for k in range(3)]

        # Attacker's view in each case, converted back into per-parameter gradients.
        view_plain = grads[0]
        view_masked = unflat(torch.from_numpy(decode_sum(masked[0], 1).astype(np.float32)), model)
        total = masked[0] + masked[1] + masked[2]                     # wraps modulo 2^64, masks cancel
        view_agg = unflat(torch.from_numpy(decode_sum(total, 3).astype(np.float32)), model)

        print(f"\n=== trial {t + 1}/{args.trials}: images {idx}, {idx + 1}, {idx + 2} "
              f"(true labels {[int(y) for y in ys]}) ===", flush=True)

        rec_plain, lab_p = invert(model, view_plain, args.steps, seed=t)
        rec_masked, lab_m = invert(model, view_masked, args.steps, seed=t)
        rec_agg, lab_a = invert(model, view_agg, args.steps, seed=t)

        target_img = xs[0]
        m_plain = mse(rec_plain, target_img)
        m_masked = mse(rec_masked, target_img)
        # The aggregate mixes three images, so give the attacker credit for the closest one.
        m_aggs = [mse(rec_agg, xs[k]) for k in range(3)]
        m_agg = min(m_aggs)
        m_noise = mse(torch.randn(1, 1, 28, 28).clamp(LO, HI), target_img)

        stats["plain"].append(m_plain)
        stats["masked"].append(m_masked)
        stats["aggregate"].append(m_agg)
        stats["noise"].append(m_noise)
        label_ok["plain"] += int(lab_p == int(ys[0]))
        label_ok["masked"] += int(lab_m == int(ys[0]))
        label_ok["aggregate"] += int(lab_a in [int(y) for y in ys])

        print(f"  plain      MSE {m_plain:.4f}  guessed label {lab_p}", flush=True)
        print(f"  masked     MSE {m_masked:.4f}  guessed label {lab_m}", flush=True)
        print(f"  aggregate  MSE {m_agg:.4f}  guessed label {lab_a}  (closest of the 3 images)", flush=True)
        print(f"  random noise reference MSE {m_noise:.4f}", flush=True)

        rows.append((to01(target_img), to01(rec_plain), m_plain,
                     to01(rec_masked), m_masked, to01(rec_agg), m_agg))

    print("\n=== summary (mean over trials; lower MSE = better reconstruction) ===")
    for k in ("plain", "masked", "aggregate", "noise"):
        print(f"  {k:10s} mean MSE = {np.mean(stats[k]):.4f}")
    print(f"  label guessed correctly: plain {label_ok['plain']}/{args.trials}, "
          f"masked {label_ok['masked']}/{args.trials}")

    Path("results").mkdir(exist_ok=True)
    fig, axes = plt.subplots(args.trials, 4, figsize=(8, 2.1 * args.trials), squeeze=False)
    heads = ["Original", "Plain update", "FedGuard: 1 client", "FedGuard: aggregate"]
    for r, (orig, rp, mp, rm, mm, ra, ma) in enumerate(rows):
        for c, (img, title) in enumerate(zip(
                [orig, rp, rm, ra],
                ["", f"MSE {mp:.3f}", f"MSE {mm:.3f}", f"MSE {ma:.3f}"])):
            ax = axes[r][c]
            ax.imshow(img[0, 0].numpy(), cmap="gray", vmin=0, vmax=1)
            ax.set_xticks([])
            ax.set_yticks([])
            if r == 0:
                ax.set_title(heads[c], fontsize=9)
            if title:
                ax.set_xlabel(title, fontsize=8)
    plt.tight_layout()
    out = (f"results/gradient_inversion_z{args.noise_mult}.png"
           if args.noise_mult > 0 else "results/gradient_inversion.png")
    plt.savefig(out, dpi=150)
    print(f"\nsaved {out}")


if __name__ == "__main__":
    main()
