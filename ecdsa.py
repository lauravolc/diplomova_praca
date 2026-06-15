"""
ecdsa.py — Elliptic Curve Digital Signature Algorithm
"""

from ecc import EllipticCurve
from utils import hash_message, hash_bytes, random_scalar, deterministic_k, mod_inverse


class ECDSAKey:
    def __init__(self, curve: EllipticCurve, G: tuple, n: int, d: int = None):
        self.curve = curve
        self.G = G
        self.n = n

        if not curve.is_on_curve(G):
            raise ValueError("Generátor G neleží na krivke.")
        if n < 2:
            raise ValueError("Rád n musí byť aspoň 2.")

        if d is None:
            self.d = random_scalar(n)
        else:
            if not (1 <= d < n):
                raise ValueError(f"Súkromný kľúč d musí byť v [1, n-1]. d={d}, n={n}.")
            self.d = d

        self.Q = curve.scalar_multiply(self.d, G)
        if self.Q is None:
            raise ValueError("Verejný kľúč Q = d·G je bod v nekonečne — zvoľte iné d.")

    # ── podpisovanie ──────────────────────────────────────────────────────────

    def sign(self, message: str, deterministic: bool = True) -> tuple:
        z = hash_message(message, self.n)
        return self._sign_hash(z, deterministic)

    def sign_bytes(self, data: bytes, deterministic: bool = True) -> tuple:
        z = hash_bytes(data, self.n)
        return self._sign_hash(z, deterministic)

    def _sign_hash(self, z: int, deterministic: bool) -> tuple:
        # Najprv skús deterministické k (RFC 6979)
        if deterministic:
            k = deterministic_k(self.d, z, self.n)
            r, s = self._try_sign(k, z)
            if r is not None:
                return (r, s)
            # k nevyšlo — fallback na náhodné

        # Náhodné k — vyskúša až 10 000 krát
        for _ in range(10_000):
            k = random_scalar(self.n)
            r, s = self._try_sign(k, z)
            if r is not None:
                return (r, s)

        raise RuntimeError("Nepodarilo sa vygenerovať platný podpis — skúste iné parametre.")

    def _try_sign(self, k: int, z: int):
        """Jeden pokus s daným k. Vráti (r, s) alebo (None, None)."""
        R = self.curve.scalar_multiply(k, self.G)
        if R is None:
            return None, None
        r = R[0] % self.n
        if r == 0:
            return None, None
        k_inv = mod_inverse(k, self.n)
        if k_inv is None:
            return None, None
        s = (k_inv * (z + self.d * r)) % self.n
        if s == 0:
            return None, None
        return r, s

    # ── overenie ──────────────────────────────────────────────────────────────

    def verify(self, message: str, signature: tuple) -> bool:
        z = hash_message(message, self.n)
        return self._verify_hash(z, signature)

    def verify_bytes(self, data: bytes, signature: tuple) -> bool:
        z = hash_bytes(data, self.n)
        return self._verify_hash(z, signature)

    def _verify_hash(self, z: int, signature: tuple) -> bool:
        r, s = signature
        if not (1 <= r < self.n) or not (1 <= s < self.n):
            return False
        s_inv = mod_inverse(s, self.n)
        if s_inv is None:
            return False
        u1 = (z * s_inv) % self.n
        u2 = (r * s_inv) % self.n
        point1 = self.curve.scalar_multiply(u1, self.G)
        point2 = self.curve.scalar_multiply(u2, self.Q)
        X = self.curve.add(point1, point2)
        if X is None:
            return False
        return (X[0] % self.n) == r

    # ── export kľúčov ─────────────────────────────────────────────────────────

    def public_key_bytes(self, compressed: bool = True) -> bytes:
        return self.curve.point_to_bytes(self.Q, compressed=compressed)

    def private_key_bytes(self) -> bytes:
        byte_len = (self.n.bit_length() + 7) // 8
        return self.d.to_bytes(byte_len, 'big')

    @classmethod
    def from_private_bytes(cls, curve, G, n, data: bytes):
        d = int.from_bytes(data, 'big')
        return cls(curve, G, n, d=d)

    def public_key_hex(self, compressed: bool = True) -> str:
        return self.public_key_bytes(compressed).hex()

    def private_key_hex(self) -> str:
        return self.private_key_bytes().hex()

    def __repr__(self):
        return (
            f"ECDSAKey(\n"
            f"  curve={self.curve}\n"
            f"  n={self.n}\n"
            f"  d={self.d}  [súkromný]\n"
            f"  Q={self.Q}  [verejný]\n"
            f")"
        )


# ── štandardné krivky ─────────────────────────────────────────────────────────

def make_test_curve():
    """Malá testovacia krivka: y² ≡ x³+2x+2 (mod 17), G=(5,1), n=19"""
    curve = EllipticCurve(a=2, b=2, p=17)
    return curve, (5, 1), 19


def make_secp256k1():
    p  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
    Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
    Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
    n  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    return EllipticCurve(a=0, b=7, p=p), (Gx, Gy), n


def make_p256():
    p  = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
    a  = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC
    b  = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
    Gx = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
    Gy = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
    n  = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    return EllipticCurve(a=a, b=b, p=p), (Gx, Gy), n