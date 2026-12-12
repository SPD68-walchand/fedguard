# Regression check on the dropout branch (3 clients, 10 rounds)

| Run | Round 10 accuracy | Before the branch |
|---|---|---|
| Plain (SECURE=false) | 99.19% | 99.19% |
| Masked (SECURE=true) | 99.12% | 99.12% |

Both runs used the original endpoints (`protocol=simple`, no `/secure/` requests).
An earlier attempt at the plain run ran masked by mistake because the compose
file had no SECURE switch yet; it was repeated after the fix.
