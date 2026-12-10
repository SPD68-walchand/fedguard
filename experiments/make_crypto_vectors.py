import sys
from pathlib import Path

import numpy as np
from cryptography.hazmat.primitives import serialization

HERE = Path(__file__).resolve().parent
sys.path.append(str(HERE.parent / "client"))

from fedguard_client.crypto.keys import private_from_bytes, shared_secret
from fedguard_client.crypto.masking import (
    derive_mask, derive_self_mask, pairwise_mask_total)

OUT = (HERE.parent / "coordinator" / "src" / "test" / "resources"
       / "crypto-vectors.properties")
ROUND = 7
SMALL = 16
BIG = 105_866


def priv_bytes(i):
    return bytes((i * 31 + j * 7 + 5) % 256 for j in range(32))


def public_of(private):
    return private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw)


def words(arr):
    return ",".join(str(int(v)) for v in arr)


privs = {i: private_from_bytes(priv_bytes(i)) for i in (1, 2, 3)}
pubs = {i: public_of(privs[i]) for i in (1, 2, 3)}
s12 = shared_secret(privs[1], pubs[2])
assert s12 == shared_secret(privs[2], pubs[1])
seed = bytes((i * 7 + 3) % 256 for i in range(32))

lines = [f"round={ROUND}", f"small={SMALL}", f"big={BIG}"]
for i in (1, 2, 3):
    lines.append(f"priv{i}={priv_bytes(i).hex()}")
    lines.append(f"pub{i}={pubs[i].hex()}")
lines.append(f"shared12={s12.hex()}")
lines.append(f"mask12={words(derive_mask(s12, ROUND, SMALL))}")
lines.append(f"selfseed={seed.hex()}")
lines.append(f"selfmask={words(derive_self_mask(seed, ROUND, SMALL))}")
total2 = pairwise_mask_total(2, privs[2], pubs, ROUND, SMALL)
lines.append(f"pairtotal2={words(total2)}")
big = derive_mask(s12, ROUND, BIG)
lines.append(f"bigsum12={int(big.sum(dtype=np.uint64))}")

OUT.parent.mkdir(parents=True, exist_ok=True)
OUT.write_text("\n".join(lines) + "\n")
print("wrote", OUT)
