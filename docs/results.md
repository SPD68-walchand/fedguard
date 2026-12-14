# FedGuard results

All numbers come from runs on one laptop (CPU only), MNIST, one seed unless
stated. The model is a small CNN with 105,866 weights (423,464 bytes as float32).
Test accuracy is on the 10,000 MNIST test images.

## 1. Accuracy

| Setup | Accuracy | Command |
|---|---|---|
| Centralized, 5 epochs | 98.88% | python centralized_baseline.py (in experiments/) |
| FedAvg simulation, 5 clients, 10 rounds, IID | 99.16% | python fedavg_simulation.py |
| Networked FedAvg in Docker, 3 clients, 10 rounds (plain) | 99.19% | SECURE=false docker compose up --build, then python evaluate_global_model.py 10 |
| Networked, secure aggregation, 3 clients, 10 rounds | 99.12% | docker compose up --build, then python evaluate_global_model.py 10 |

The masked and plain runs were repeated after the dropout code was merged and
gave the same numbers (99.12% and 99.19%). An earlier attempt at the plain
re-run ran masked by mistake because the compose file had no SECURE switch yet;
it was repeated after the fix.

## 2. What the server stores

A stored masked update is 846,928 bytes (105,866 values as 64-bit integers).
The first values of one stored update were 5641553699468637141,
1351717682441909946 and 286581896390173003, around 10^18, while real scaled
weights are around 10^6 to 10^8. To check, read a stored update file
(data/updates/round-1/client-1.bin) as little-endian int64 with numpy and print
the first three values. This works on a run made with SECURE=true and
PROTOCOL=simple.

## 3. Gradient-inversion attack

Command: python gradient_inversion.py --trials 10 (in experiments/).
Lower MSE means a better reconstruction. Random noise scores about 0.146.

| What the attacker sees | Mean MSE | Label guessed correctly |
|---|---|---|
| One client's plain update | 0.018 | 10 of 10 |
| One client's masked update | 0.142 | 0 of 10 (the guess was always class 2, which carries no information) |
| The sum of 3 masked updates | 0.035 | not applicable |

Each simulated client held a single image and sent one gradient. That is the
strongest case for the attacker. Real clients send an epoch of updates, which
should leak less. That was not tested.

## 4. Group size

Command: python group_size_attack.py (5 trials, nested groups, one image per
client, the real masking pipeline). Ratio = attack best-match MSE divided by the
best-match MSE of random noise (1.00 means no leakage).

| Clients in the sum | Attack best MSE | Noise best MSE | Ratio |
|---|---|---|---|
| 1 | 0.0158 | 0.1480 | 0.11 |
| 3 | 0.0459 | 0.1115 | 0.41 |
| 10 | 0.0513 | 0.1111 | 0.46 |
| 30 | 0.0531 | 0.1079 | 0.49 |

Most of the protection arrives between 1 and 3 clients and then flattens. The
attacker still recovers about one image per group.

## 5. Clipping and noise

Accuracy: python dp_sweep.py (3 clients, 5 rounds, clip norm 10.559 = the
median round-1 update norm).

| Setting | Accuracy after 5 rounds |
|---|---|
| No clip, no noise | 98.93% |
| Clip only | 98.93% |
| Clip + noise z = 0.001 | 98.87% |
| Clip + noise z = 0.003 | 98.91% |
| Clip + noise z = 0.01 | 98.77% |
| Clip + noise z = 0.03 | 94.17% |

Attack on the sum of 3 (5 trials each): python gradient_inversion.py --trials 5
--noise-mult Z. Without noise the aggregate MSE for the same five trials was
about 0.034.

| z | Aggregate attack MSE |
|---|---|
| 0.001 | 0.0356 |
| 0.003 | 0.0350 |
| 0.01 | 0.0492 |
| 0.03 | 0.0850 |

No setting both kept accuracy and stopped the attack. No formal privacy
guarantee (no epsilon) is claimed.

## 6. Cost

Command: python benchmark_cost.py --train-time (in experiments/).

| Clients | Masking time per client per round | Bytes per client per round, plain | Bytes, masked | Extra |
|---|---|---|---|---|
| 3 | 2.8 ms | 846,928 | 1,270,604 | 50% |
| 5 | 4.2 ms | 846,928 | 1,270,724 | 50% |
| 10 | 8.5 ms | 846,928 | 1,271,024 | 50% |
| 20 | 17.1 ms | 846,928 | 1,271,624 | 50% |
| 50 | 43.5 ms | 846,928 | 1,273,424 | 50% |

One local training epoch on 20,000 images took 6.1 s. X25519 key generation took
0.10 ms and fixed-point encoding 0.99 ms.

Data to model against model to data (calculated, not measured): sending the
whole MNIST training set once is 47,100,000 bytes. Federated learning moves
fewer bytes than that only below this many rounds:

| Clients | Plain | Masked |
|---|---|---|
| 3 | 18.5 | 12.4 |
| 10 | 5.6 | 3.7 |
| 30 | 1.9 | 1.2 |

For 150 KB images the 3-client crossover is about 3,555 rounds (plain). The
transfer-time estimates assumed 10 Mbps per client, which is an assumption.

## 7. Non-IID data

Command: python noniid_experiment.py (3 clients, 10 rounds, one seed, plain FedAvg).

| Split | Final accuracy | Rounds to reach 97% |
|---|---|---|
| IID | 99.18% | 2 |
| Dirichlet 0.5 | 98.77% | 2 |
| Dirichlet 0.1 | 98.10% | 5 |
| Shards of 2 digits | 97.30% | 8 |
| Dirichlet 0.1 + FedProx (mu 0.1) | 96.51% | more than 10 |
| Shards of 2 digits + FedProx (mu 0.1) | 95.40% | more than 10 |

Skew slowed convergence and added round-to-round wobble, but accuracy recovered.
FedProx with mu = 0.1 lowered accuracy here. Only one mu and one split per
setting were tried.

## 8. Dropout recovery

Command: docker compose -f docker-compose.dropout.yml up --build, with KILL5=
(nobody killed), nothing set (client5 killed), or KILL4=shares (both killed);
5 clients, 1 round, threshold 3. Killed clients exit after sharing and before
uploading.

| Run | Uploads | Round 1 accuracy |
|---|---|---|
| Control, nobody killed | 5 | 92.12% |
| client5 killed | 4 | 91.52% (a separate earlier run) |
| client4 and client5 killed (exactly the threshold) | 3 | 94.34% |

All three runs ended in RECOVERED. A wrong unmasked sum would score about 10%.
The differences are within the variation of a single epoch and are not a trend.
In the one-kill run, round 2 started with 4 clients and finished at 97.91%.

## 9. Tests

| Suite | Count | Command |
|---|---|---|
| Python | 58 passed | python -m pytest tests -q (in client/) |
| Java | 5 + 8 + 20 + 10 passed | mvn -q test -Dtest=CryptoParityTest,RecoveryParityTest,RoundProtocolTest,SecureRoundServiceTest (in coordinator/) |

The Java and Python code were checked against each other with test vectors
generated by Python.

## 10. What these numbers do not show

- Each experiment is a single run or a handful of trials. Differences of a few
  tenths of a point are within run-to-run variation.
- All clients are simulated on one machine, with MNIST.
- The attack uses single-image clients, the strongest case for the attacker.
- No formal privacy guarantee is claimed.
- The cost of dropout recovery in time was not measured.
- The /secure HTTP layer has no automated test.
