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
