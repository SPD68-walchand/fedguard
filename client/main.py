import base64
import os
import time

import torch

from fedguard_client import api
from fedguard_client.crypto.keys import generate_keypair
from fedguard_client.crypto.masking import mask_update
from fedguard_client.data import load_shard
from fedguard_client.fixedpoint import encode
from fedguard_client.model import SmallCNN
from fedguard_client.privacy.dp import privatize
from fedguard_client.trainer import local_train
from fedguard_client.weights import bytes_to_model, model_to_array

NAME = os.getenv("CLIENT_NAME", "client1")
INDEX = int(os.getenv("CLIENT_INDEX", "0"))
NUM_CLIENTS = int(os.getenv("NUM_CLIENTS", "3"))
ROUNDS = int(os.getenv("ROUNDS", "10"))
SECURE = os.getenv("SECURE", "false").lower() == "true"
PROTOCOL = os.getenv("PROTOCOL", "simple")          # simple | dropout
CLIP_NORM = float(os.getenv("CLIP_NORM", "0"))
NOISE_MULT = float(os.getenv("NOISE_MULTIPLIER", "0"))
POLL_SECONDS = 2


def wait_for_keys(round_id):
    while True:
        data = api.get_keys(round_id)
        if data["ready"]:
            return {k["clientId"]: base64.b64decode(k["publicKey"]) for k in data["keys"]}
        time.sleep(POLL_SECONDS)


def build_payload(flat, round_id, client_id, samples):
    if not SECURE:
        return flat.astype("<f4").tobytes()
    private, public = generate_keypair()
    api.post_key(round_id, client_id, public)
    peers = wait_for_keys(round_id)
    masked = mask_update(encode(flat, samples), client_id, private, peers, round_id)
    return masked.astype("<u8").tobytes()


def main():
    torch.manual_seed(INDEX)

    client_id = None
    while client_id is None:
        try:
            client_id = api.register(NAME)
        except Exception as e:
            print(f"[{NAME}] waiting for coordinator... ({e})", flush=True)
            time.sleep(3)

    shard = load_shard(INDEX, NUM_CLIENTS)
    print(f"[{NAME}] id={client_id}, {len(shard)} local samples, secure={SECURE}, "
          f"protocol={PROTOCOL}, clip={CLIP_NORM}, noise={NOISE_MULT}", flush=True)

    model = SmallCNN()
    last_round = 0
    completed = 0

    while completed < ROUNDS:
        round_id = api.current_round()["roundId"]
        if round_id == last_round:
            time.sleep(POLL_SECONDS)
            continue

        try:
            bytes_to_model(model, api.download_model(round_id))
        except Exception as e:
            print(f"[{NAME}] cannot download model for round {round_id}: {e}", flush=True)
            time.sleep(POLL_SECONDS)
            continue

        global_flat = model_to_array(model)
        local_train(model, shard)

        if PROTOCOL == "dropout":
            from fedguard_client.secure_client import run_round
            log = lambda msg: print(f"[{NAME}] round {round_id}: {msg}", flush=True)
            try:
                run_round(NAME, client_id, round_id, model, len(shard), log)
            except Exception as e:
                print(f"[{NAME}] round {round_id} failed: {e}", flush=True)
            last_round = round_id
            completed += 1
            continue

        flat = model_to_array(model)
        if CLIP_NORM > 0:
            flat, norm = privatize(flat, global_flat, CLIP_NORM, NOISE_MULT, NUM_CLIENTS)
            print(f"[{NAME}] round {round_id}: update norm {norm:.3f}", flush=True)
        payload = build_payload(flat, round_id, client_id, len(shard))
        resp = api.upload_update(round_id, client_id, len(shard), payload)
        print(f"[{NAME}] round {round_id}: upload -> {resp.status_code} {resp.text}", flush=True)
        last_round = round_id
        completed += 1

    print(f"[{NAME}] finished {ROUNDS} rounds", flush=True)


if __name__ == "__main__":
    main()
