import secrets
import string

LOWER = string.ascii_lowercase
UPPER = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?"


def generate_password(length: int = 20, use_symbols: bool = True) -> str:
    """Generate a random password using a cryptographically secure RNG.

    Guarantees at least one character from each enabled character set.
    """
    pools = [LOWER, UPPER, DIGITS]
    if use_symbols:
        pools.append(SYMBOLS)

    if length < len(pools):
        raise ValueError(f"length must be at least {len(pools)}")

    alphabet = "".join(pools)

    # One guaranteed character from each pool, the rest from the full alphabet
    chars = [secrets.choice(pool) for pool in pools]
    chars += [secrets.choice(alphabet) for _ in range(length - len(pools))]

    # Shuffle securely so the guaranteed characters are not always first
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)