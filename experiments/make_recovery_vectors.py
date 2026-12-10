import sys
from pathlib import Path

import numpy as np
from cryptography.hazmat.primitives import serialization

HERE = Path(__file__).resolve().parent
sys.path.append(str(HERE.parent / "client"))

from fedguard_client.crypto.keys import private_from_bytes, private_to_bytes
from fedguard_client.crypto.masking import mask_update
from fedguard_client.crypto.shamir import share_to_bytes, split
from fedguard_client.fixedpoint import encode

OUT = (HERE.parent / "coordinator" / "src" / "test" / "resources"
       / "recovery-vectors.properties")
ROUND = 9
LENGTH = 32
K = 3
IDS = [10, 20, 30, 40, 50]
DROPPED = [30]
SURVIVORS = [i for i in IDS if i not in DROPPED]
RANK = {cid: n + 1 for n, cid in enumerate(IDS)}


def priv_bytes(i):
    return bytes((i * 17 + j * 5 + 11) % 256 for j in range(32))


def seed_bytes(i):
    return bytes((i * 13 + j * 3 + 1) % 256 for j in range(32))


def public_of(private):
    return private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw)


def words(arr):
    return ",".join(str(int(v)) for v in arr)


privs = {i: private_from_bytes(priv_bytes(i)) for i in IDS}
pubs = {i: public_of(privs[i]) for i in IDS}
rng = np.random.default_rng(1)
samples = {i: 100 + i for i in IDS}
raw = {i: encode(rng.normal(size=LENGTH).astype(np.float32), samples[i])
       for i in IDS}
masked = {i: mask_update(raw[i], i, privs[i], pubs, ROUND,
                         self_seed=seed_bytes(i)) for i in SURVIVORS}

expected = np.zeros(LENGTH, dtype=np.uint64)
for s in SURVIVORS:
    expected += raw[s]

lines = [
    f"round={ROUND}",
    f"length={LENGTH}",
    f"k={K}",
    "ids=" + ",".join(str(i) for i in IDS),
    "dropped=" + ",".join(str(i) for i in DROPPED),
    "survivors=" + ",".join(str(i) for i in SURVIVORS),
]
for i in IDS:
    lines.append(f"pub.{i}={pubs[i].hex()}")
for s in SURVIVORS:
    lines.append(f"masked.{s}={words(masked[s])}")
lines.append(f"expected={words(expected)}")
for s in SURVIVORS:
    lines.append(f"seed.{s}={seed_bytes(s).hex()}")
for d in DROPPED:
    secret = private_to_bytes(privs[d])
    lines.append(f"priv.{d}={secret.hex()}")
    key_shares = split(secret, K, len(IDS))
    for h in SURVIVORS:
        share = share_to_bytes(key_shares[RANK[h] - 1])
        lines.append(f"keyshare.{d}.{h}={share.hex()}")
for s in SURVIVORS:
    seed_shares = split(seed_bytes(s), K, len(IDS))
    for h in SURVIVORS:
        share = share_to_bytes(seed_shares[RANK[h] - 1])
        lines.append(f"seedshare.{s}.{h}={share.hex()}")

OUT.parent.mkdir(parents=True, exist_ok=True)
OUT.write_text("\n".join(lines) + "\n")
print("wrote", OUT, "with", len(lines), "lines")
