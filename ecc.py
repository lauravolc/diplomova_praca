"""
ecc.py — Eliptická krivka nad GF(p)
Základná matematika pre ECDSA, ECDH a iné ECC protokoly.
"""


class EllipticCurve:
    def __init__(self, a, b, p, check_singular=True):
        self.a = a
        self.b = b
        self.p = p

        if check_singular and (4 * a**3 + 27 * b**2) % p == 0:
            raise ValueError(
                f"Singulárna krivka: 4a³+27b² ≡ 0 (mod {p}). "
                "Nie je vhodná pre ECC."
            )

    # ── základné pomocné metódy ──────────────────────────────────────────────

    def _mod(self, x):
        return x % self.p

    def mod_inverse(self, x):
        x = self._mod(x)
        if x == 0:
            return None
        try:
            return pow(x, -1, self.p)
        except (ValueError, TypeError):
            # fallback — rozšírený Euklidov algoritmus
            a0, m0 = x, self.p
            x0, x1 = 1, 0
            while m0 > 0:
                q = a0 // m0
                a0, m0 = m0, a0 - q * m0
                x0, x1 = x1, x0 - q * x1
            return x0 % self.p if a0 == 1 else None

    # ── body na krivke ───────────────────────────────────────────────────────

    def is_on_curve(self, P):
        """Overí či bod P leží na krivke."""
        if P is None:
            return True
        x, y = P
        return self._mod(y * y) == self._mod(x**3 + self.a * x + self.b)

    def negate(self, P):
        """Vráti opačný bod -P."""
        if P is None:
            return None
        return (P[0], self._mod(-P[1]))

    # ── grupové operácie ─────────────────────────────────────────────────────

    def add(self, P, Q):
        """Sčítanie dvoch bodov P + Q na krivke."""
        if P is None:
            return Q
        if Q is None:
            return P
        x1, y1 = P
        x2, y2 = Q

        # P + (-P) = O (bod v nekonečne)
        if x1 == x2 and self._mod(y1 + y2) == 0:
            return None

        if P != Q:
            inv = self.mod_inverse(x2 - x1)
            if inv is None:
                return None
            lam = self._mod((y2 - y1) * inv)
        else:
            if y1 == 0:
                return None
            inv = self.mod_inverse(2 * y1)
            if inv is None:
                return None
            lam = self._mod((3 * x1 * x1 + self.a) * inv)

        x3 = self._mod(lam * lam - x1 - x2)
        y3 = self._mod(lam * (x1 - x3) - y1)
        return (x3, y3)

    def scalar_multiply(self, k, P):
        """Skalárne násobenie k·P algoritmom double-and-add."""
        if k == 0:
            return None
        if k < 0:
            return self.scalar_multiply(-k, self.negate(P))
        result = None
        current = P
        while k:
            if k & 1:
                result = self.add(result, current)
            current = self.add(current, current)
            k >>= 1
        return result

    # ── generovanie bodov ────────────────────────────────────────────────────

    def generate_points(self):
        """
        Vráti zoznam všetkých bodov na krivke vrátane bodu O (None).
        Pre prvočíselné p používa Tonelliho-Shanksov algoritmus
        namiesto brute-force dvojitého cyklu — výrazne rýchlejší.
        """
        pts = []
        for x in range(self.p):
            rhs = (x**3 + self.a * x + self.b) % self.p
            y = self._sqrt_mod(rhs)
            if y is not None:
                pts.append((x, y))
                y2 = self._mod(-y)
                if y2 != y:
                    pts.append((x, y2))
        pts.append(None)
        return pts

    def _sqrt_mod(self, n):
        """
        Odmocnina mod p (Tonelli-Shanks).
        Vráti y také, že y² ≡ n (mod p), alebo None ak neexistuje.
        """
        n = self._mod(n)
        if n == 0:
            return 0
        # Eulerovo kritérium: n^((p-1)/2) mod p musí byť 1
        if pow(n, (self.p - 1) // 2, self.p) != 1:
            return None
        # Jednoduchý prípad: p ≡ 3 (mod 4)
        if self.p % 4 == 3:
            return pow(n, (self.p + 1) // 4, self.p)
        # Tonelli-Shanks pre p ≡ 1 (mod 4)
        q, s = self.p - 1, 0
        while q % 2 == 0:
            q //= 2
            s += 1
        z = 2
        while pow(z, (self.p - 1) // 2, self.p) != self.p - 1:
            z += 1
        m, c, t, r = s, pow(z, q, self.p), pow(n, q, self.p), pow(n, (q + 1) // 2, self.p)
        while True:
            if t == 1:
                return r
            i, tmp = 1, (t * t) % self.p
            while tmp != 1:
                tmp = (tmp * tmp) % self.p
                i += 1
            b = pow(c, 1 << (m - i - 1), self.p)
            m, c, t, r = i, (b * b) % self.p, (t * b * b) % self.p, (r * b) % self.p

    # ── rád bodu ─────────────────────────────────────────────────────────────

    def order_of_point(self, P, max_order=50_000):
        """Vráti rád bodu P (najmenšie n > 0 také, že n·P = O)."""
        if P is None:
            return 1
        Q = P
        for n in range(1, max_order + 1):
            if Q is None:
                return n
            Q = self.add(Q, P)
        return None  # rád > max_order

    def is_generator(self, G, n):
        """
        Overí či G je generátor rádu n:
        - G leží na krivke
        - n·G = O (bod v nekonečne)
        """
        if not self.is_on_curve(G):
            return False
        return self.scalar_multiply(n, G) is None

    # ── serializácia bodov (pre ECDSA kľúče) ─────────────────────────────────

    def point_to_bytes(self, P, compressed=True):
        """
        Serializácia bodu do bajtov (SEC formát).
        compressed=True  → 33 bajtov: 0x02/0x03 + x
        compressed=False → 65 bajtov: 0x04 + x + y
        """
        if P is None:
            return b'\x00'
        x, y = P
        byte_len = (self.p.bit_length() + 7) // 8
        x_bytes = x.to_bytes(byte_len, 'big')
        if compressed:
            prefix = b'\x02' if y % 2 == 0 else b'\x03'
            return prefix + x_bytes
        else:
            y_bytes = y.to_bytes(byte_len, 'big')
            return b'\x04' + x_bytes + y_bytes

    def point_from_bytes(self, data):
        """
        Deserializácia bodu zo SEC formátu.
        Podporuje compressed (0x02/0x03) aj uncompressed (0x04).
        """
        if data == b'\x00':
            return None
        byte_len = (self.p.bit_length() + 7) // 8
        prefix = data[0]
        if prefix == 0x04:
            # uncompressed
            x = int.from_bytes(data[1:1 + byte_len], 'big')
            y = int.from_bytes(data[1 + byte_len:], 'big')
            return (x, y)
        elif prefix in (0x02, 0x03):
            # compressed — treba dopočítať y
            x = int.from_bytes(data[1:], 'big')
            rhs = (x**3 + self.a * x + self.b) % self.p
            y = self._sqrt_mod(rhs)
            if y is None:
                raise ValueError("Bod neleží na krivke.")
            if (y % 2) != (prefix & 1):
                y = self._mod(-y)
            return (x, y)
        else:
            raise ValueError(f"Neznámy prefix: {prefix:#04x}")

    # ── porovnanie kriviek ───────────────────────────────────────────────────

    def __eq__(self, other):
        if not isinstance(other, EllipticCurve):
            return False
        return self.a == other.a and self.b == other.b and self.p == other.p

    def __repr__(self):
        return (
            f"EllipticCurve(y² ≡ x³ + {self.a}·x + {self.b}  mod {self.p})"
        )