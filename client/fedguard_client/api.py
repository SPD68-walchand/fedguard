import os

import requests

BASE = os.getenv("COORDINATOR_URL", "http://localhost:8080")
TIMEOUT = 60


def register(name: str) -> int:
    r = requests.post(f"{BASE}/clients/register", json={"name": name}, timeout=TIMEOUT)
    r.raise_for_status()
    return r.json()["clientId"]


def current_round() -> dict:
    r = requests.get(f"{BASE}/rounds/current", timeout=TIMEOUT)
    r.raise_for_status()
    return r.json()


def download_model(round_id: int) -> bytes:
    r = requests.get(f"{BASE}/rounds/{round_id}/model", timeout=TIMEOUT)
    r.raise_for_status()
    return r.content


def upload_update(round_id: int, client_id: int, samples: int, payload: bytes) -> requests.Response:
    return requests.post(
        f"{BASE}/rounds/{round_id}/updates",
        params={"clientId": client_id, "samples": samples},
        data=payload,
        headers={"Content-Type": "application/octet-stream"},
        timeout=TIMEOUT,
    )

def post_key(round_id: int, client_id: int, public_key: bytes) -> None:
    r = requests.post(
        f"{BASE}/rounds/{round_id}/keys",
        params={"clientId": client_id},
        data=public_key,
        headers={"Content-Type": "application/octet-stream"},
        timeout=TIMEOUT,
    )
    r.raise_for_status()


def get_keys(round_id: int) -> dict:
    r = requests.get(f"{BASE}/rounds/{round_id}/keys", timeout=TIMEOUT)
    r.raise_for_status()
    return r.json()


# ---------------------------------------------------------------- secure protocol
import base64


def _secure(round_id, path):
    return f"{BASE}/secure/rounds/{round_id}/{path}"


def secure_post_keys(round_id, client_id, key_message):
    r = requests.post(_secure(round_id, "keys"), params={"clientId": client_id},
                      data=key_message,
                      headers={"Content-Type": "application/octet-stream"},
                      timeout=TIMEOUT)
    r.raise_for_status()


def secure_get_keys(round_id):
    """Returns (phase, [entries]) where each entry has bytes keys."""
    r = requests.get(_secure(round_id, "keys"), timeout=TIMEOUT)
    r.raise_for_status()
    body = r.json()
    entries = [{"clientId": k["clientId"], "rank": k["rank"],
                "maskKey": base64.b64decode(k["maskKey"]),
                "encKey": base64.b64decode(k["encKey"])} for k in body["keys"]]
    return body["phase"], entries


def secure_post_shares(round_id, client_id, messages):
    payload = {"messages": {str(p): base64.b64encode(b).decode()
                            for p, b in messages.items()}}
    r = requests.post(_secure(round_id, "shares"), params={"clientId": client_id},
                      json=payload, timeout=TIMEOUT)
    r.raise_for_status()


def secure_get_shares(round_id, client_id):
    """Returns {sender id: sealed bytes}, or None while the server says the phase is wrong."""
    r = requests.get(_secure(round_id, "shares"), params={"clientId": client_id},
                     timeout=TIMEOUT)
    if r.status_code == 409:
        return None
    r.raise_for_status()
    return {int(k): base64.b64decode(v) for k, v in r.json().items()}


def secure_upload(round_id, client_id, samples, payload):
    return requests.post(_secure(round_id, "updates"),
                         params={"clientId": client_id, "samples": samples},
                         data=payload,
                         headers={"Content-Type": "application/octet-stream"},
                         timeout=TIMEOUT)


def secure_status(round_id):
    r = requests.get(_secure(round_id, "status"), timeout=TIMEOUT)
    r.raise_for_status()
    return r.json()


def secure_post_unmask(round_id, client_id, key_shares, seed_shares):
    enc = lambda d: {str(k): base64.b64encode(v).decode() for k, v in d.items()}
    r = requests.post(_secure(round_id, "unmask"), params={"clientId": client_id},
                      json={"keyShares": enc(key_shares), "seedShares": enc(seed_shares)},
                      timeout=TIMEOUT)
    r.raise_for_status()
