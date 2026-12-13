# Regression check on the dropout branch (3 clients, 10 rounds)

| Run | Round 10 accuracy | Before the branch |
|---|---|---|
| Plain (SECURE=false) | 99.19% | 99.19% |
| Masked (SECURE=true) | 99.12% | 99.12% |

Both runs used the original endpoints (`protocol=simple`, no `/secure/` requests).
An earlier attempt at the plain run ran masked by mistake because the compose
file had no SECURE switch yet; it was repeated after the fix.

# Dropout runs (5 clients, 1 round, Docker, docker-compose.dropout.yml)

| Run | Uploads | Round 1 accuracy |
|---|---|---|
| Control (KILL5= , nobody killed) | 5 | 92.12% |
| client5 killed after sharing | 4 | 91.52% |
| client4 and client5 killed after sharing | 3 (the threshold) | 94.34% |

All three finished as RECOVERED. A wrong unmasked sum would score about 10%.
One run per case, so differences of a few points are within normal variation.
