"""
utils.py — Matematické pomocné funkcie
"""

import hashlib
import hmac
import os
from math import gcd


def mod_inverse(a, m):
    """Modulárny inverz a⁻¹ mod m. Vráti None ak neexistuje."""
    a = a % m
    if a == 0:
        return None
    try:
        return pow(a, -1, m)
    except (ValueError, TypeError):
        # fallback — rozšírený Euklidov algoritmus
        a0, m0 = a, m
        x0, x1 = 1, 0
        while m0 > 0:
            q = a0 // m0
            a0, m0 = m0, a0 - q * m0
            x0, x1 = x1, x0 - q * x1
        return (x0 % m) if a0 == 1 else None


def factorize(n):
    """Rozklad na prvočíselné faktory. Vráti dict {prvočíslo: exponent}."""
    factors = {}
    d = 2
    tmp = n
    while d * d <= tmp:
        while tmp % d == 0:
            factors[d] = factors.get(d, 0) + 1
            tmp //= d
        d += 1
    if tmp > 1:
        factors[tmp] = factors.get(tmp, 0) + 1
    return factors


def is_smooth(n, bound=1000):
    """Vráti True ak všetky prvočíselné faktory n sú ≤ bound."""
    tmp = n
    d = 2
    while d * d <= tmp:
        while tmp % d == 0:
            if d > bound:
                return False
            tmp //= d
        d += 1
    return tmp <= bound


def crt(residues, moduli):
    """Čínska veta o zvyškoch. Vráti x také, že x ≡ r_i (mod m_i)."""
    N = 1
    for m in moduli:
        N *= m
    x = 0
    for r, m in zip(residues, moduli):
        Ni = N // m
        inv = mod_inverse(Ni, m)
        if inv is None:
            raise ValueError(f"Moduly nie sú navzájom nesúdeliteľné: {moduli}")
        x += r * Ni * inv
    return x % N


# ── hashovanie ────────────────────────────────────────────────────────────────

def hash_message(message: str, mod: int) -> int:
    """
    SHA-256 hash správy redukovaný mod n.
    Nikdy nevracia 0 (pre ECDSA je z=0 problematické).
    """
    digest = hashlib.sha256(message.encode("utf-8")).hexdigest()
    z = int(digest, 16) % mod
    return z if z != 0 else 1


def hash_bytes(data: bytes, mod: int) -> int:
    """Rovnaké ako hash_message, ale vstup sú priamo bajty."""
    digest = hashlib.sha256(data).hexdigest()
    z = int(digest, 16) % mod
    return z if z != 0 else 1


# ── bezpečné generovanie náhodných čísel ─────────────────────────────────────

def random_scalar(n: int) -> int:
    """
    Kryptograficky bezpečné náhodné k z intervalu [1, n-1].
    Používa os.urandom() — vhodné pre ECDSA podpisovanie.
    """
    byte_len = (n.bit_length() + 7) // 8
    while True:
        k = int.from_bytes(os.urandom(byte_len), 'big')
        if 1 <= k < n:
            return k


def deterministic_k(private_key: int, z: int, n: int) -> int:
    """
    Deterministické generovanie k podľa RFC 6979.
    Zabraňuje úniku súkromného kľúča pri opakovanom použití k.

    Algoritmus:
      V = 0x01 * 32
      K = 0x00 * 32
      K = HMAC(K, V || 0x00 || int2bytes(d) || int2bytes(z))
      V = HMAC(K, V)
      K = HMAC(K, V || 0x01 || int2bytes(d) || int2bytes(z))
      V = HMAC(K, V)
      loop: V = HMAC(K, V), k = bytes2int(V), vrát k ak 1 ≤ k < n
    """
    byte_len = (n.bit_length() + 7) // 8

    def int_to_bytes(x):
        return x.to_bytes(byte_len, 'big')

    def hmac_sha256(key, msg):
        return hmac.new(key, msg, hashlib.sha256).digest()

    bx = int_to_bytes(private_key) + int_to_bytes(z)
    V = b'\x01' * 32
    K = b'\x00' * 32

    K = hmac_sha256(K, V + b'\x00' + bx)
    V = hmac_sha256(K, V)
    K = hmac_sha256(K, V + b'\x01' + bx)
    V = hmac_sha256(K, V)

    for _ in range(1000):  # ochrana pred nekonečnou slučkou
        V = hmac_sha256(K, V)
        k = int.from_bytes(V, 'big')

        # Pre malé n (edukačné krivky) redukujeme k mod n
        # aby sme sa vyhli prakticky nulovej šanci padnúť do [1, n-1]
        if n < (1 << 128):
            k = k % n

        if 1 <= k < n:
            return k
        K = hmac_sha256(K, V + b'\x00')
        V = hmac_sha256(K, V)

    raise RuntimeError("RFC 6979: nepodarilo sa vygenerovať k")


# ── prvočísla ─────────────────────────────────────────────────────────────────

def is_prime(n):
    """Deterministický test prvočíselnosti (trial division)."""
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0 or n % 3 == 0:
        return False
    i = 5
    while i * i <= n:
        if n % i == 0 or n % (i + 2) == 0:
            return False
        i += 6
    return True