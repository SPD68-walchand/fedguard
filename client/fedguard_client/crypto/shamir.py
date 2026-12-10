"""Shamir secret sharing over the prime field GF(2^521 - 1)."""
import secrets

PRIME = 2**521 - 1      # a Mersenne prime
X_BYTES = 2             # share index
Y_BYTES = 66            # one field element


def split(secret, k, n):
    """Split `secret` (up to 64 bytes) into n shares; any k rebuild it."""
    if not 1 <= k <= n:
        raise ValueError("need 1 <= k <= n")
    if n >= 2 ** (8 * X_BYTES):
        raise ValueError("too many shares")
    value = int.from_bytes(secret, "big")
    if value >= PRIME:
        raise ValueError("secret too large")
    coeffs = [value] + [secrets.randbelow(PRIME) for _ in range(k - 1)]
    shares = []
    for x in range(1, n + 1):
        y = 0
        for c in reversed(coeffs):        # Horner's rule
            y = (y * x + c) % PRIME
        shares.append((x, y))
    return shares


def combine(shares, length):
    """Rebuild the secret, as `length` bytes, from at least k shares.

    With fewer than k shares the result is a meaningless number: Shamir
    cannot tell you that you had too few. It also cannot detect a
    tampered share, so shares must be authenticated by the caller.
    """
    xs = [x for x, _ in shares]
    if len(set(xs)) != len(xs):
        raise ValueError("duplicate share index")
    if any(x == 0 for x in xs):
        raise ValueError("share index 0 is not allowed")
    total = 0
    for i, (xi, yi) in enumerate(shares):
        num, den = 1, 1
        for j, (xj, _) in enumerate(shares):
            if i != j:
                num = num * (-xj) % PRIME
                den = den * (xi - xj) % PRIME
        total = (total + yi * num * pow(den, -1, PRIME)) % PRIME
    try:
        return total.to_bytes(length, "big")
    except OverflowError:
        raise ValueError("shares do not rebuild a valid secret") from None


def share_to_bytes(share):
    x, y = share
    return x.to_bytes(X_BYTES, "big") + y.to_bytes(Y_BYTES, "big")


def share_from_bytes(data):
    if len(data) != X_BYTES + Y_BYTES:
        raise ValueError("bad share length")
    return (int.from_bytes(data[:X_BYTES], "big"),
            int.from_bytes(data[X_BYTES:], "big"))
