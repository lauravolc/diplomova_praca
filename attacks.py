"""
attacks.py — Implementácia útokov na slabé eliptické krivky.
"""

from math import isqrt
from ecc import EllipticCurve
from utils import mod_inverse, factorize, crt, is_smooth


class AttackResult:
    def __init__(self, name, success, private_key=None, steps=None, explanation=""):
        self.name = name
        self.success = success
        self.private_key = private_key
        self.steps = steps or []
        self.explanation = explanation

    def to_dict(self):
        return {
            "attack": self.name,
            "success": self.success,
            "private_key": self.private_key,
            "steps": self.steps,
            "explanation": self.explanation,
        }


# ── Detekcia zraniteľností ─────────────────────────────────────

def detect_vulnerabilities(a, b, p, Gx, Gy, n):
    result = {"singular": False, "vulnerabilities": [], "factors": {}, "curve_order": None, "anomalous": False}
    disc = (4 * a**3 + 27 * b**2) % p
    if disc == 0:
        result["singular"] = True
        result["vulnerabilities"].append({
            "type": "singular", "severity": "critical",
            "title": "Singulárna krivka",
            "description": f"Diskriminant 4a³+27b² ≡ {disc} (mod {p}). ECDLP sa redukuje na ℤ/pℤ.",
        })
        return result
    try:
        curve = EllipticCurve(a, b, p)
        G = (Gx, Gy)
        if not curve.is_on_curve(G):
            result["vulnerabilities"].append({
                "type": "invalid_point", "severity": "error",
                "title": "Neplatný bod G",
                "description": f"Bod G=({Gx},{Gy}) neleží na krivke.",
            })
            return result
    except Exception:
        result["singular"] = True
        return result

    if p <= 500:
        pts = curve.generate_points()
        curve_order = len(pts)
        result["curve_order"] = curve_order
        if curve_order == p:
            result["anomalous"] = True
            result["vulnerabilities"].append({
                "type": "anomalous", "severity": "critical",
                "title": "Anomálna krivka — Smart útok",
                "description": f"#E(F{p}) = {curve_order} = p. Smart útok (p-adický logaritmus) rieši ECDLP v O(log p)!",
            })

    if n <= 10_000:
        result["vulnerabilities"].append({
            "type": "small_order", "severity": "critical" if n <= 200 else "high",
            "title": f"Malý rád generátora (n = {n})",
            "description": f"n = {n} je malý — brute force skúsi všetkých {n} kandidátov.",
        })

    factors = factorize(n)
    result["factors"] = {str(k): v for k, v in factors.items()}
    max_prime = max(factors.keys()) if factors else 1
    if max_prime <= 1000 and len(factors) >= 1 and n > 1:
        result["vulnerabilities"].append({
            "type": "pohlig_hellman", "severity": "high",
            "title": "Hladký rád — Pohlig-Hellman útok",
            "description": (
                f"Rád n = {n} = "
                + " × ".join(f"{f}^{e}" if e > 1 else str(f) for f, e in factors.items())
                + f". Max prvočíselný faktor = {max_prime}. Pohlig-Hellman rozloží ECDLP."
            ),
        })

    if n <= 100_000:
        result["vulnerabilities"].append({
            "type": "bsgs", "severity": "medium",
            "title": f"Baby-step Giant-step (n = {n})",
            "description": f"Všeobecný O(√n) ≈ O({isqrt(n)+1}) krokov. Funguje na ľubovoľnej krivke.",
        })

    return result


# ── 1. Brute Force ─────────────────────────────────────────────

def brute_force(curve, G, n, Q):
    steps = []
    current = G
    for d in range(1, n + 1):
        entry = {"d": d, "point": list(current) if current else None, "match": (current == Q)}
        steps.append(entry)
        if current == Q:
            return AttackResult("Brute Force", True, d, steps, f"Súkromný kľúč d = {d}. Overenie: ✓")
        current = curve.add(current, G)
        if len(steps) > 10_000:
            break
    return AttackResult("Brute Force", False, None, steps, "Kľúč nenájdený.")


# ── 2. Baby-step Giant-step ────────────────────────────────────

def baby_giant(curve, G, n, Q):
    m = isqrt(n) + 1
    steps = {"m": m, "baby": [], "giant": [], "match": None}
    table = {}
    current = None
    for j in range(m):
        table[current] = j
        steps["baby"].append({"j": j, "point": list(current) if current else None})
        current = curve.add(current, G)
    mG = curve.scalar_multiply(m, G)
    neg_mG = curve.negate(mG)
    gamma = Q
    for i in range(m + 1):
        steps["giant"].append({"i": i, "point": list(gamma) if gamma else None})
        if gamma in table:
            j = table[gamma]
            d = (i * m + j) % n or n
            steps["match"] = {"i": i, "j": j, "m": m, "d": d}
            return AttackResult("Baby-step Giant-step", True, d, steps, f"Zhoda: i={i}, j={j} → d={d}")
        gamma = curve.add(gamma, neg_mG)
    return AttackResult("Baby-step Giant-step", False, None, steps, "Zhoda nenájdená.")


# ── 3. Pohlig-Hellman ──────────────────────────────────────────

def pohlig_hellman(curve, G, n, Q):
    factors = factorize(n)
    subresults = []
    residues = []
    moduli = []
    for prime, exp in factors.items():
        pk = prime ** exp
        cofactor = n // pk
        P1 = curve.scalar_multiply(cofactor, G)
        Q1 = curve.scalar_multiply(cofactor, Q)
        gamma = curve.scalar_multiply(prime ** (exp - 1), P1)
        gamma_table = {}
        tmp = None
        for i in range(prime):
            gamma_table[tmp] = i
            tmp = curve.add(tmp, gamma)
        x = 0
        for k in range(exp):
            exp_k = prime ** (exp - 1 - k)
            xP1 = curve.scalar_multiply(x, P1) if x > 0 else None
            diff = curve.add(Q1, curve.negate(xP1)) if xP1 else Q1
            h_k_pt = curve.scalar_multiply(exp_k, diff)
            d_k = gamma_table.get(h_k_pt, 0)
            x = x + d_k * (prime ** k)
        subresults.append({"prime": prime, "exp": exp, "pk": pk, "cofactor": cofactor,
                           "P1": list(P1) if P1 else None, "Q1": list(Q1) if Q1 else None, "residue": x})
        residues.append(x)
        moduli.append(pk)
    try:
        d = crt(residues, moduli)
    except Exception as e:
        return AttackResult("Pohlig-Hellman", False, None, subresults, str(e))
    check = curve.scalar_multiply(d, G)
    success = (check == Q)
    return AttackResult("Pohlig-Hellman", success, d if success else None, subresults,
                        f"CRT: d ≡ {residues} mod {moduli} → d = {d}. {'✓' if success else '✗'}")


# ── 4. Smart's Attack (anomálna krivka) ───────────────────────

def smart_attack(curve, G, Q):
    """
    Smart útok na anomálnu krivku (#E(Fp) = p).

    Algoritmus (projektívne súradnice nad Z/p⁴Z):
      1. Zdvihneme G, Q pomocou Hensel lifting
      2. Vypočítame p·G̃ a p·Q̃ v projektívnych súradniciach
      3. Formálny logaritmus: φ(P̃) = −X / Y  (unit-časť podľa p-adickej valuácie)
      4. d = φ(Q̃) / φ(G̃)  mod p
    """
    p = curve.p
    a, b = curve.a, curve.b
    N = p ** 4
    steps = []
    Gx, Gy = G
    Qx, Qy = Q

    steps.append({"stage": "lift", "info": f"Zdvíhame body na Z/p⁴Z  (p = {p})"})

    # Hensel lifting: y z Fp na Z/p⁴Z
    def hensel(x, y0):
        y = y0; mod = p
        for _ in range(4):
            mod2 = mod * mod
            diff = (pow(x, 3) + a * x + b - y * y) % mod2
            if diff % mod != 0:
                break
            y += (diff // mod * pow((2 * y) % p, -1, p) % p) * mod
            mod = mod2
        return y % N

    Gy4 = hensel(Gx, Gy)
    Qy4 = hensel(Qx, Qy)

    steps.append({
        "stage": "lifted",
        "G_lift": [Gx, int(Gy4)],
        "Q_lift": [Qx, int(Qy4)],
        "info": f"G̃ = ({Gx}, {Gy4} mod p⁴),  Q̃ = ({Qx}, {Qy4} mod p⁴)",
    })

    # Projektívne sčítanie (Y²Z = X³ + aXZ² + bZ³) nad Z/mZ
    def padd(P, R, m):
        X1, Y1, Z1 = P; X2, Y2, Z2 = R
        if Z1 % m == 0: return R
        if Z2 % m == 0: return P
        U1 = (Y2*Z1 - Y1*Z2) % m
        U2 = (X2*Z1 - X1*Z2) % m
        if U2 % m == 0:
            if U1 % m == 0:
                W = (a*Z1**2 + 3*X1**2) % m
                S = (Y1*Z1) % m
                B = (X1*Y1*S) % m
                H = (W**2 - 8*B) % m
                return (2*H*S % m, (W*(4*B - H) - 8*Y1**2*S**2) % m, 8*S**3 % m)
            return (0, 1, 0)
        Vsq = U2**2 % m; Vcu = U2*Vsq % m
        A = (U1**2*Z1*Z2 - Vcu - 2*Vsq*X1*Z2) % m
        return (U2*A % m, (U1*(Vsq*X1*Z2 - A) - Vcu*Y1*Z2) % m, Vcu*Z1*Z2 % m)

    def pscalar(k, P, m):
        R = (0, 1, 0); C = P
        while k:
            if k & 1: R = padd(R, C, m)
            C = padd(C, C, m)
            k >>= 1
        return R

    pG_proj = pscalar(p, (Gx % N, Gy4, 1), N)
    pQ_proj = pscalar(p, (Qx % N, Qy4, 1), N)
    XG, YG, ZG = pG_proj
    XQ, YQ, ZQ = pQ_proj

    steps.append({
        "stage": "p_mult",
        "pG": [int(XG), int(YG), int(ZG)],
        "pQ": [int(XQ), int(YQ), int(ZQ)],
        "info": f"p·G̃ = ({XG}:{YG}:{ZG}),  p·Q̃ = ({XQ}:{YQ}:{ZQ})",
    })

    # Formálny logaritmus: φ(P) = −X/Y (unit-časť s korekciou p-adickej valuácie)
    def vpow(n):
        v = 0; n = abs(n)
        while n > 0 and n % p == 0: v += 1; n //= p
        return v

    def phi(X, Y):
        vX = vpow(X); vY = vpow(Y)
        if Y == 0 or vX <= vY: return None, None
        Xu = (X // p**vX) % p
        Yu = (Y // p**vY) % p
        if Yu == 0: return None, None
        return (-Xu * pow(Yu, -1, p)) % p, vX - vY

    phiG, vG = phi(int(XG), int(YG))
    phiQ, vQ = phi(int(XQ), int(YQ))

    if phiG is None or phiQ is None or phiG == 0 or vG != vQ:
        return AttackResult(
            "Smart's Attack", False, None, steps,
            "Formálny logaritmus zlyhal — krivka nemusí byť anomálna alebo parametre sú neplatné."
        )

    steps.append({
        "stage": "log",
        "phi_G": int(phiG),
        "phi_Q": int(phiQ),
        "info": f"φ(G̃) = {phiG},  φ(Q̃) = {phiQ}  (v_p = {vG})",
    })

    d = (phiQ * pow(int(phiG), -1, p)) % p

    steps.append({
        "stage": "result",
        "d": int(d),
        "info": f"d = φ(Q̃)·φ(G̃)⁻¹ mod {p} = {phiQ}·{pow(int(phiG),-1,p)} mod {p} = {d}",
    })

    check = curve.scalar_multiply(d, G)
    success = (check == Q)
    return AttackResult(
        "Smart's Attack",
        success,
        d if success else None,
        steps,
        f"Súkromný kľúč d = {d}. {'Overenie: ✓' if success else 'Overenie: ✗ (skontroluj parametre)'}",
    )