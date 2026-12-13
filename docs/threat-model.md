# FedGuard threat model

Status: research prototype. Clients are simulated containers on one machine,
the data is MNIST, and none of the cryptography has been audited.

## 1. What FedGuard is trying to protect

Several clients train a shared model. The coordinator should learn only the
weighted average of the clients' updates, never any single client's update.

## 2. Assumptions

| Assumption | Detail |
|---|---|
| Server model | Honest-but-curious: it follows the protocol but tries to learn from what it sees |
| Colluding clients | Privacy is meant to hold while fewer than k clients collude with the server (k = n/2 + 1 in dropout mode). Not proven. In simple mode, if the server controls all clients but one it can read the last one |
| Clients | Each client trusts its own machine. A compromised client exposes its own data |
| Network | Plain HTTP between containers. No TLS |
| Registration | Anyone who can reach the server can register. No client authentication |
| Randomness | Keys, seeds and Shamir coefficients come from the operating system |

## 3. Two modes

| | Simple mode | Dropout mode |
|---|---|---|
| Selected by | PROTOCOL=simple, SECURE=true | PROTOCOL=dropout |
| Endpoints | /rounds/{id}/keys, /rounds/{id}/updates | /secure/rounds/{id}/... |
| Pairwise masks | Yes | Yes |
| Self-mask and Shamir shares | No | Yes |
| A client that stops after posting its key | The round never completes and the coordinator has no timeout | The round completes if at least k clients upload |
| Tested | 3 clients, 10 rounds in Docker | 3 to 5 clients in Docker, 1 round with up to two clients lost |

A plain (unmasked) mode also exists, only for baselines: it sends float32
weights and gives no privacy.

## 4. Protocols

### 4.1 Simple mode

1. Each client posts a fresh X25519 public key each round. The coordinator
   reveals the keys only after the minimum number of clients has posted.
2. For every other client, a client derives a shared secret (Diffie-Hellman),
   expands it with HKDF-SHA256 and ChaCha20 into a mask the size of the update,
   and adds it (lower id) or subtracts it (higher id). The update is first
   converted to 64-bit fixed-point integers (scale 2^24) and multiplied by the
   client's sample count.
3. The coordinator adds the uploads modulo 2^64. The masks cancel, and the sum
   is divided by the total sample count.

### 4.2 Dropout mode

Four phases per round. The set of participants is fixed when the key phase closes.

1. Keys. Each client posts two fresh X25519 public keys: a masking key and an
   encryption key. The phase closes when the expected number of clients has
   posted, or at the deadline if at least the minimum has.
2. Shares. Each client splits its masking private key and a random self-seed
   with Shamir secret sharing (threshold k = n/2 + 1) and sends each peer one
   sealed share. The shares are encrypted with AES-GCM under a key from the
   encryption pair, so the coordinator relays only ciphertext. The masking and
   encryption pairs are separate on purpose: the server can rebuild a dropped
   client's masking key, and that must not open the share messages.
3. Upload. The update gets the pairwise masks and a self-mask (from the
   self-seed). The coordinator adds uploads modulo 2^64.
4. Unmask. The coordinator announces who uploaded. Each survivor returns its
   share of every dropped client's masking key and its share of every
   survivor's self-seed. The server rebuilds those secrets, removes the
   leftover pairwise masks and every self-mask, and divides to get the
   weighted average.

Failure handling: a missing share set aborts the round. Missing uploads are
tolerated down to k survivors, below which the round aborts. An aborted round
carries the previous model forward so the next round can start.

### 4.3 The never-both rule

For every client, a survivor reveals either its share of that client's masking
key (client dropped) or its share of that client's self-seed (client uploaded),
never both. Both secrets together would expose the client's update. The rule is
enforced inside each client, because the server is the party being defended
against. The server checks it too, but only as a guard against bugs. A client
also refuses to answer if fewer than k clients uploaded, if it is itself listed
as dropped, or if the survivor and dropped lists are inconsistent.

## 5. What is protected, and the evidence

| Claim | Evidence | Status |
|---|---|---|
| The server cannot read a single client's update from what it stores | A stored update is 846,928 bytes of random-looking 64-bit integers. A gradient-inversion attack on one masked update scored MSE 0.142 against 0.146 for random noise, and on a plain update 0.018 (10 trials) | Measured |
| The masks cancel exactly, so accuracy is not harmed | Unit test test_masks_cancel_exactly. 99.12% masked against 99.19% plain, 3 clients, 10 rounds, re-checked after the dropout code was added | Measured |
| A round can finish after clients drop, down to the threshold | Unit tests in Python and Java (1 and 2 clients lost, results match). Docker, 5 clients, 1 round: control 92.12%, one client killed 91.52%, two killed (exactly k = 3 survivors) 94.34%. A wrong sum would score about 10% | Measured, one run each |
| Share messages cannot be read, altered, replayed into another round or passed off as another sender's | AES-GCM with round, sender and recipient bound as authenticated data. One test for each case | Unit tested |
| A rebuilt masking key does not open any share message | Separate encryption pair. Test test_a_rebuilt_mask_key_cannot_open_share_messages | Unit tested |
| A live client's update stays hidden even if the server wrongly calls it dropped | The self-mask remains after the pairwise masks are removed. Test test_key_share_alone_cannot_unmask_a_live_client | Unit tested at the algebra level |
| The Java server reproduces the Python masks, Shamir rebuild and unmasking exactly | Test vectors generated by Python and checked in Java, including a full dropout scenario | Unit tested |
| Federated learning matches centralized training | 99.19% networked, 99.16% simulated, 98.88% centralized | Measured |

The differences between the control and dropout runs (92.12%, 91.52%, 94.34%)
are within the variation of a single epoch and should not be read as a trend.

## 6. What is NOT protected

### 6.1 The aggregate (measured)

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

### 6.2 An actively malicious server

| Attack | Effect | Defence |
|---|---|---|
| Replace a client's public keys with its own | Derives shared secrets, removes that client's masks and reads its update | None. Keys are not signed. A client detects a change to its own keys but not to a peer's (documented by a test) |
| Tell different clients different survivor lists | Could trick a client into revealing both secrets of one client | None. Needs signed, consistent survivor lists |
| Declare a slow client dropped | Wrongly requests its key shares | The self-mask keeps its update hidden, but only while no client reveals both secrets |
| Send a corrupted share set | Bad reconstruction | Detected only when more than k clients answer (two different subsets must agree) |
| Change sample counts | Skews the weighted average | None. Counts are sent in the clear |

### 6.3 Collusion

With k or more clients colluding with the server, the server holds enough
shares to rebuild any secret those clients were given. With 3 clients (k = 2)
one colluding client plus the server is the limit, which is weak. In simple mode
the server and all other clients can read the last one.

### 6.4 What the server still learns

- Which clients took part, who dropped, and when each message arrived.
- Each client's sample count.
- The aggregate, and the final model. Membership inference on the model is untested.

### 6.5 Other attacks

- Poisoning. A client can send a bad update and masking hides it. Norm
  clipping exists in the client but is not part of the secure path, and there is
  no range proof.
- Denial of service. A client can stall a round by withholding messages.
  Dropout mode has deadlines. Simple mode has none.
- Sybil clients. There is no client authentication.

## 7. Implementation limits

- Python and Java both implement Shamir sharing, X25519, HKDF-SHA256 and
  ChaCha20 masks. They were checked against each other with test vectors, not
  audited. Shamir sharing is written from scratch over GF(2^521 - 1), is not
  constant time and does not detect a tampered share on its own.
- Dropout-mode round state is in memory. A coordinator restart loses the round
  in progress.
- The client trains first and then runs the key exchange, so the key deadline
  must be longer than the spread in training times.
- Dropout is tolerated only after the share phase. Earlier losses abort the round.
- If clients stay missing, the next round waits for the expected number of
  keys until the key deadline. In the Docker run a round continued with 4 of 5
  clients after that wait.
- The /secure HTTP controller has no automated test. It was exercised only by
  the Docker runs.
- Evaluation scale: 3 to 5 clients, MNIST, one machine, mostly one seed.

## 8. Cost (measured on one laptop)

- Masked updates are 64-bit integers, so each upload is 50% larger than a plain
  float32 update (1,270,604 against 846,928 bytes per client per round at 3 clients).
- Masking time per client is 2.8 ms at 3 clients and 43.5 ms at 50, against 6.1 s
  for one local training epoch.
- Federated learning moves fewer bytes than sending MNIST once only below about
  18.5 rounds (plain) or 12.4 rounds (masked) at 3 clients.
- Dropout mode adds a share exchange and an unmask phase, and a round with a
  lost client waits for the upload deadline (120 s in the Docker file). Its
  total cost was not measured.

## 9. Future work

Signed public keys and survivor lists, TLS and client authentication, a test
for the HTTP controller, per-example clipping, a realistic attack on full-epoch
updates, a range proof against poisoning, grouped masking for scale, and a
measurement of dropout cost.
