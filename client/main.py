import os
import time

import torch

from fedguard_client import api
from fedguard_client.data import load_shard
from fedguard_client.model import SmallCNN
from fedguard_client.trainer import local_train
from fedguard_client.weights import bytes_to_model, model_to_bytes

NAME = os.getenv("CLIENT_NAME", "client1")
INDEX = int(os.getenv("CLIENT_INDEX", "0"))
NUM_CLIENTS = int(os.getenv("NUM_CLIENTS", "3"))
ROUNDS = int(os.getenv("ROUNDS", "10"))
POLL_SECONDS = 2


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
    print(f"[{NAME}] id={client_id}, {len(shard)} local samples", flush=True)

    model = SmallCNN()
    last_round = 0
    completed = 0

    while completed < ROUNDS:
        round_id = api.current_round()["roundId"]
        if round_id == last_round:          # already contributed; wait for the next round
            time.sleep(POLL_SECONDS)
            continue

        try:
            bytes_to_model(model, api.download_model(round_id))
        except Exception as e:
            print(f"[{NAME}] cannot download model for round {round_id}: {e}", flush=True)
            time.sleep(POLL_SECONDS)
            continue
        local_train(model, shard)
        resp = api.upload_update(round_id, client_id, len(shard), model_to_bytes(model))
        print(f"[{NAME}] round {round_id}: upload -> {resp.status_code} {resp.text}", flush=True)

        last_round = round_id
        completed += 1

    print(f"[{NAME}] finished {ROUNDS} rounds", flush=True)


if __name__ == "__main__":
    main()
