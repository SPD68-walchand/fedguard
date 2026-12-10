"""Runs one round of the dropout-tolerant protocol against the coordinator."""
import os
import time

from . import api
from .fixedpoint import encode
from .protocol import (
    ProtocolError, accept_keys, accept_shares, build_share_messages,
    build_unmask_answer, key_message, make_masked_update, new_round)
from .weights import model_to_array

POLL = float(os.getenv("POLL_SECONDS", "1"))
WAIT_LIMIT = float(os.getenv("WAIT_LIMIT_SECONDS", "600"))
KILL_AFTER = os.getenv("KILL_AFTER", "")          # test hook: "shares" exits after sharing


def _wait(what, fn):
    """Polls fn() until it returns something other than None."""
    start = time.time()
    while True:
        out = fn()
        if out is not None:
            return out
        if time.time() - start > WAIT_LIMIT:
            raise TimeoutError(f"gave up waiting for {what}")
        time.sleep(POLL)


def run_round(name, client_id, round_id, model, samples, log):
    """Returns the final phase of the round, as seen by this client."""
    state = new_round(round_id, client_id)
    flat = model_to_array(model)

    api.secure_post_keys(round_id, client_id, key_message(state))

    def keys_ready():
        phase, entries = api.secure_get_keys(round_id)
        if phase == "ABORTED":
            raise ProtocolError("round aborted during key exchange")
        return entries if entries else None

    entries = _wait("the participant list", keys_ready)
    accept_keys(state, entries)
    log(f"keys exchanged, {len(entries)} participants")

    api.secure_post_shares(round_id, client_id, build_share_messages(state))
    log("shares sent")
    if KILL_AFTER == "shares":
        log("KILL_AFTER=shares: exiting without uploading")
        os._exit(1)

    def shares_ready():
        status = api.secure_status(round_id)
        if status["phase"] == "ABORTED":
            raise ProtocolError("round aborted: " + status["outcome"])
        return api.secure_get_shares(round_id, client_id)

    accept_shares(state, _wait("the shares of the other clients", shares_ready))

    encoded = encode(flat, samples)
    masked = make_masked_update(state, encoded)
    resp = api.secure_upload(round_id, client_id, samples, masked.astype("<u8").tobytes())
    log(f"upload -> {resp.status_code} {resp.text}")
    if resp.status_code != 200:
        raise ProtocolError("upload refused")

    def unmask_phase():
        status = api.secure_status(round_id)
        if status["phase"] in ("UNMASK", "RECOVERED", "ABORTED"):
            return status
        return None

    status = _wait("the survivor list", unmask_phase)
    if status["phase"] == "UNMASK":
        key_shares, seed_shares = build_unmask_answer(
            state, status["survivors"], status["dropped"])
        api.secure_post_unmask(round_id, client_id, key_shares, seed_shares)
        log(f"answered the unmask request (dropped: {status['dropped']})")

    def finished():
        s = api.secure_status(round_id)
        return s if s["phase"] in ("RECOVERED", "ABORTED") else None

    final = _wait("the round to finish", finished)
    log(f"round finished: {final['phase']} ({final['outcome']})")
    return final["phase"]
