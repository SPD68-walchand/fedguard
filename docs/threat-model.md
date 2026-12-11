# FedGuard threat model (version 1)

Status: research prototype. Clients are simulated containers on one machine,
the data is MNIST, and none of the cryptography has been audited.

## 1. What FedGuard is trying to protect

Several clients train a shared model. The coordinator should learn only the
weighted average of the clients' updates, never any single client's update.

## 2. Assumptions

| Assumption | Detail |
|---|---|
| Server model | Honest-but-curious: it follows the protocol but tries to learn from what it sees |
| Colluding clients | Not defended against. If the server controls all clients but one, it can subtract their updates from the sum and read the last one |
| Clients | Each client trusts its own machine. A compromised client exposes its own data |
| Network | Plain HTTP between containers. No TLS |
| Registration | Anyone who can reach the server can register. No client authentication |
| Randomness | Keys come from the operating system (cryptography library) |

## 3. Protocol in one page

1. **Key exchange.** Each round, each client generates a fresh X25519 key pair
   and posts the public key. The coordinator reveals the keys only after the
   minimum number of clients (3) has posted, and refuses further keys.
2. **Masking.** For every other client, a client derives a shared secret
   (Diffie-Hellman), expands it with HKDF-SHA256 and ChaCha20 into a mask the
   size of the update, and adds it (if its id is lower) or subtracts it (if
   higher). The update is first converted to 64-bit fixed-point integers
   (scale 2^24) and multiplied by the client's sample count.
3. **Upload and sum.** The client uploads the masked integers. The coordinator
   adds them modulo 2^64. The pairwise masks cancel, leaving the weighted sum,
   which is divided by the total sample count to give the new global model.

The coordinator sees public keys, masked integers and sample counts. It never
sees a private key or a shared secret.

## 4. What is protected, and the evidence

| Claim | Evidence | Status |
|---|---|---|
| The server cannot read a single client's update from what it stores | A stored update is 846,928 bytes of random-looking 64-bit integers. A gradient-inversion attack on one masked update scored MSE 0.142 against 0.146 for random noise, and on a plain update 0.018 (10 trials) | Measured |
| The masks cancel exactly, so accuracy is not harmed | Unit test `test_masks_cancel_exactly`. 99.12% with masking against 99.19% without, 3 clients, 10 rounds | Measured |
| Fixed-point encoding keeps the weights accurate | Unit tests for the round trip and for the weighted average (3.75 example) | Unit tested |
| Masks are fresh every round | New key pairs each round and a round-specific HKDF label | Design |
| Federated learning matches centralized training | 99.19% networked, 99.16% simulated, 98.88% centralized | Measured |
| Updates from a client that did not take part in the key exchange are refused | Server checks in `UpdateService` | Design, tested by hand only |

## 5. What is NOT protected

### 5.1 The aggregate (measured)

Secure aggregation hides individual updates, not their sum. A gradient-inversion
attack on the sum of single-image clients still recovers one image per group.

| Clients in the sum | Attack MSE / random-noise MSE (1.00 = no leakage) |
|---|---|
| 1 | 0.11 |
| 3 | 0.41 |
| 10 | 0.46 |
| 30 | 0.49 |

Adding clients helped between 1 and 3 and then little. Clipping plus Gaussian
noise kept accuracy only up to a noise multiplier of 0.01 (98.77% against
98.93%), where the aggregate attack barely changed (MSE 0.034 to 0.049). At 0.03
the attack got worse (0.085) but accuracy fell to 94.17%.

Limits of this result: each simulated client held one image, so it is the
strongest case for the attacker. Real clients send an epoch of updates, which
should leak less, but that is untested. No formal privacy guarantee (no epsilon)
is claimed.

### 5.2 A client that drops out

If a client posts its key and then fails to upload, the round never completes:
the other clients' masks were built against it and no longer cancel, and the
coordinator has no timeout. A unit test (`test_missing_client_breaks_the_sum`)
shows the sum comes out wrong. All clients must upload.

Dropout recovery with Shamir secret sharing was designed and prototyped (see the
`dropout-prototype` tag). In a 5-client Docker run, one client was killed after
sharing and the four survivors finished the round (91.52% accuracy after round 1).
It is not part of version 1 and has had one real run.

### 5.3 An actively malicious server

| Attack | Effect | Defence in version 1 |
|---|---|---|
| Replace a client's public key with its own | Derives the shared secret, so it can remove that client's masks and read its update | None. Keys are not signed |
| Send different key lists to different clients | Splits the group | None |
| Change the sample counts | Skews the weighted average | None. Counts are sent in the clear |
| Run extra rounds or drop updates | Denial of service | None |

### 5.4 Collusion

If the server colludes with all clients but one, it can subtract their known
updates from the sum and read the last one. With 3 clients, two colluding
clients are enough to expose the third.

### 5.5 What the server still learns

- Which clients took part and when each message arrived.
- Each client's sample count.
- The aggregate, and the final model (membership inference on the model is untested).

### 5.6 Other attacks

- **Poisoning.** A client can send a bad update and masking hides it. Norm
  clipping exists in the client but is off by default, and there is no range proof.
- **Sybil clients.** There is no client authentication, so one machine can
  register many clients.
- **Replay.** Updates are tied to a round and a client, and duplicates are
  refused, but there is no signature on messages.

### 5.1 The aggregate (measured)

Secure aggregation hides individual updates, not their sum. A gradient-inversion
attack on the sum of single-image clients still recovers one image per group.

| Clients in the sum | Attack MSE / random-noise MSE (1.00 = no leakage) |
|---|---|
| 1 | 0.11 |
| 3 | 0.41 |
| 10 | 0.46 |
| 30 | 0.49 |

Adding clients helped between 1 and 3 and then little. Clipping plus Gaussian
noise kept accuracy only up to a noise multiplier of 0.01 (98.77% against
98.93%), where the aggregate attack barely changed (MSE 0.034 to 0.049). At 0.03
the attack got worse (0.085) but accuracy fell to 94.17%.

Limits of this result: each simulated client held one image, so it is the
strongest case for the attacker. Real clients send an epoch of updates, which
should leak less, but that is untested. No formal privacy guarantee (no epsilon)
is claimed.

### 5.2 A client that drops out

If a client posts its key and then fails to upload, the round never completes:
the other clients' masks were built against it and no longer cancel, and the
coordinator has no timeout. A unit test (`test_missing_client_breaks_the_sum`)
shows the sum comes out wrong. All clients must upload.

Dropout recovery with Shamir secret sharing was designed and prototyped (see the
`dropout-prototype` tag). In a 5-client Docker run, one client was killed after
sharing and the four survivors finished the round (91.52% accuracy after round 1).
It is not part of version 1 and has had one real run.

### 5.3 An actively malicious server

| Attack | Effect | Defence in version 1 |
|---|---|---|
| Replace a client's public key with its own | Derives the shared secret, so it can remove that client's masks and read its update | None. Keys are not signed |
| Send different key lists to different clients | Splits the group | None |
| Change the sample counts | Skews the weighted average | None. Counts are sent in the clear |
| Run extra rounds or drop updates | Denial of service | None |

### 5.4 Collusion

If the server colludes with all clients but one, it can subtract their known
updates from the sum and read the last one. With 3 clients, two colluding
clients are enough to expose the third.

### 5.5 What the server still learns

- Which clients took part and when each message arrived.
- Each client's sample count.
- The aggregate, and the final model (membership inference on the model is untested).

### 5.6 Other attacks

- **Poisoning.** A client can send a bad update and masking hides it. Norm
  clipping exists in the client but is off by default, and there is no range proof.
- **Sybil clients.** There is no client authentication, so one machine can
  register many clients.
- **Replay.** Updates are tied to a round and a client, and duplicates are
  refused, but there is no signature on messages.

## 6. Implementation limits

- Round state and uploaded updates are stored on disk and in PostgreSQL. A
  coordinator restart mid-round leaves a stuck round.
- The client trains first, then runs the key exchange, so a slow client holds
  up the others.
- Updates are held as 64-bit fixed-point integers with scale 2^24, which limits
  precision. A 0.07 point accuracy difference (99.12% against 99.19%) was seen
  and not isolated.
- Evaluation scale: 3 clients in the main runs, MNIST, one machine, one seed for
  most experiments.

## 7. Cost (measured on one laptop)

- Masked updates are 64-bit integers, so each upload is 50% larger than a plain
  float32 update (1,270,604 against 846,928 bytes per client per round at 3 clients).
- Masking time per client is 2.8 ms at 3 clients and 43.5 ms at 50, against 6.1 s
  for one local training epoch.
- Federated learning moves fewer bytes than sending MNIST once only below about
  18.5 rounds (plain) or 12.4 rounds (masked) at 3 clients. For larger images the
  crossover is far higher.

## 8. Future work

Dropout recovery (prototyped), signed public keys, TLS and client
authentication, per-example clipping, a realistic attack on full-epoch updates,
a range proof against poisoning, grouped masking for scale.
