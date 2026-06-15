"""
server.py — HTTP server pre ECC Analyzer
"""

import json
import os
import hashlib
import secrets
from math import gcd
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse

from ecc import EllipticCurve
from ecdsa import ECDSAKey
from attacks import (
    detect_vulnerabilities,
    brute_force,
    baby_giant,
    pohlig_hellman,
    smart_attack,
)


PORT = int(os.environ.get("PORT", 8001))
STATIC = os.path.join(os.path.dirname(__file__), "static")

MIME = {
    ".html": "text/html; charset=utf-8",
    ".css":  "text/css",
    ".js":   "application/javascript",
    ".ico":  "image/x-icon",
}


class Handler(BaseHTTPRequestHandler):

    def log_message(self, format, *args):
        # potlačí verbose logy v termináli — zakomentuj ak chceš vidieť requesty
        pass

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/":
            path = "/index.html"
        fp = os.path.join(STATIC, path.lstrip("/"))

        if os.path.isfile(fp):
            ext = os.path.splitext(fp)[1]
            mime = MIME.get(ext, "application/octet-stream")
            with open(fp, "rb") as f:
                data = f.read()
            self._send(200, mime, data)
        else:
            self._send(404, "text/plain", b"404 Not found")

    def do_OPTIONS(self):
        # CORS preflight
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "POST, GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        try:
            payload = json.loads(body)
        except json.JSONDecodeError:
            self._json({"error": "Neplatný JSON"}, 400)
            return

        path = urlparse(self.path).path
        routes = {
            "/api/analyze": self._route_analyze,
            "/api/attack/brute": self._route_brute,
            "/api/attack/bsgs": self._route_bsgs,
            "/api/attack/pohlig": self._route_pohlig,
            "/api/attack/smart": self._route_smart,
            "/api/curve_points": self._route_curve_points,
            "/api/generate_keypair": self._route_generate_keypair,
            "/api/stress_test": self._route_stress_test,

            "/api/ecdsa/keypair": self._route_ecdsa_keypair,
            "/api/ecdsa/sign": self._route_ecdsa_sign,
            "/api/ecdsa/verify": self._route_ecdsa_verify,

            # --- SECURE CHAT ROUTY ---
            "/api/chat/init": self._route_chat_init,
            "/api/chat/send": self._route_chat_send,
            "/api/chat/decrypt_verify": self._route_chat_decrypt_verify,
        }

        fn = routes.get(path)
        if fn:
            fn(payload)
        else:
            self._json({"error": f"Neznáma cesta: {path}"}, 404)

    def _route_ecdsa_keypair(self, d):
        """Vygeneruje ECDSA kľúče: súkromný kľúč d a verejný kľúč Q = d·G."""
        import random

        try:
            a = int(d["a"])
            b = int(d["b"])
            p = int(d["p"])
            Gx = int(d["Gx"])
            Gy = int(d["Gy"])
            n = int(d["n"])

            curve = EllipticCurve(a, b, p, check_singular=False)
            G = (Gx, Gy)

            if not curve.is_on_curve(G):
                self._json({"error": "Bod G neleží na krivke."}, 400)
                return

            private_key = random.randint(1, n - 1)
            Q = curve.scalar_multiply(private_key, G)

            if Q is None:
                self._json({"error": "Verejný kľúč Q vyšiel ako bod v nekonečne. Skús iné parametre."}, 400)
                return

            self._json({
                "d": private_key,
                "Qx": Q[0],
                "Qy": Q[1]
            })

        except Exception as e:
            self._json({"error": str(e)}, 400)
    # ── ECDSA ─────────────────────────────────────────────────────────────────

    def _route_ecdsa_sign(self, d):
        """
        POST /api/ecdsa/sign
        Vstup: { a, b, p, Gx, Gy, n, d, message }
        Výstup: { r, s, hash, Qx, Qy }
        """
        try:
            curve = EllipticCurve(int(d["a"]), int(d["b"]), int(d["p"]), check_singular=False)
            G = (int(d["Gx"]), int(d["Gy"]))
            n = int(d["n"])
            private_key = int(d["d"])
            message = str(d["message"])

            # Normalizuj d do [1, n-1]
            private_key = private_key % n
            if private_key == 0:
                private_key = 1

            key = ECDSAKey(curve, G, n, d=private_key)
            r, s = key.sign(message, deterministic=True)

            from utils import hash_message
            z = hash_message(message, n)

            self._json({
                "r":   r,
                "s":   s,
                "hash": hex(z),
                "Qx":  key.Q[0],
                "Qy":  key.Q[1],
            })
        except Exception as e:
            self._json({"error": str(e)}, 400)

    def _route_ecdsa_verify(self, d):
        try:
            curve = EllipticCurve(int(d["a"]), int(d["b"]), int(d["p"]), check_singular=False)
            G = (int(d["Gx"]), int(d["Gy"]))
            n = int(d["n"])
            r = int(d["r"])
            s = int(d["s"])
            message = str(d["message"])

            Qx = int(d.get("Qx", 0))
            Qy = int(d.get("Qy", 0))
            d_val = int(d.get("d", 0))

            # Ak Qx/Qy nie sú platné, vypočítaj Q = d·G
            if (Qx == 0 and Qy == 0) and d_val > 0:
                d_norm = d_val % n or 1
                Q = curve.scalar_multiply(d_norm, G)
            elif Qx > 0 or Qy > 0:
                Q = (Qx, Qy)
            else:
                self._json({"valid": False, "error": "Chýba Q alebo d."})
                return

            key = ECDSAKey.__new__(ECDSAKey)
            key.curve = curve
            key.G = G
            key.n = n
            key.d = None
            key.Q = Q

            valid = key.verify(message, (r, s))
            self._json({"valid": valid})
        except Exception as e:
            self._json({"error": str(e)}, 400)




    def _route_stress_test(self, d):
        """
        POST /api/stress_test
        Vstup: { a, b, p, Gx, Gy, n, count, priv_d }
        Výstup: { results: [{i, sign_ms, verify_ms, valid}], total_ms, avg_sign, avg_verify, errors }
        """
        import time
        try:
            from utils import hash_message, random_scalar
            curve = EllipticCurve(int(d["a"]), int(d["b"]), int(d["p"]), check_singular=False)
            G = (int(d["Gx"]), int(d["Gy"]))
            n = int(d["n"])
            count = min(int(d.get("count", 100)), 500)  # max 500
            priv = int(d.get("priv_d", 0))
            if not (1 <= priv < n):
                priv = random_scalar(n)

            from ecdsa import ECDSAKey
            key = ECDSAKey(curve, G, n, d=priv)

            results = []
            errors = 0
            total_start = time.perf_counter()

            for i in range(count):
                msg = f"stresstest_sprava_{i}"

                # Podpisovanie
                t0 = time.perf_counter()
                try:
                    sig = key.sign(msg, deterministic=False)
                    sign_ms = (time.perf_counter() - t0) * 1000
                except Exception:
                    errors += 1
                    results.append({"i": i, "sign_ms": 0, "verify_ms": 0, "valid": False, "error": True})
                    continue

                # Overenie
                t1 = time.perf_counter()
                valid = key.verify(msg, sig)
                verify_ms = (time.perf_counter() - t1) * 1000

                if not valid:
                    errors += 1

                results.append({
                    "i": i,
                    "sign_ms": round(sign_ms, 3),
                    "verify_ms": round(verify_ms, 3),
                    "valid": valid,
                })

            total_ms = round((time.perf_counter() - total_start) * 1000, 1)
            sign_times = [r["sign_ms"] for r in results if not r.get("error")]
            verify_times = [r["verify_ms"] for r in results if not r.get("error")]

            self._json({
                "results": results,
                "total_ms": total_ms,
                "avg_sign": round(sum(sign_times) / len(sign_times), 3) if sign_times else 0,
                "avg_verify": round(sum(verify_times) / len(verify_times), 3) if verify_times else 0,
                "max_sign": round(max(sign_times), 3) if sign_times else 0,
                "min_sign": round(min(sign_times), 3) if sign_times else 0,
                "errors": errors,
                "count": count,
                "ops_per_sec": round(count / (total_ms / 1000), 1) if total_ms > 0 else 0,
            })
        except Exception as e:
            self._json({"error": str(e)}, 400)

    # ── Secure Chat: ECDH + šifrovanie + ECDSA podpis ───────────

    def _hash_for_ecdsa(self, message: str, n: int):
        """
        SHA-256 digest skrátený na bitovú dĺžku rádu n.
        Používa sa pri ECDSA podpise a overení.
        """
        digest_hex = hashlib.sha256(message.encode("utf-8")).hexdigest()
        h = int(digest_hex, 16)

        n_bits = n.bit_length()
        h_bits = h.bit_length()

        z = h >> (h_bits - n_bits) if h_bits > n_bits else h
        return z, digest_hex

    def _parse_chat_params(self, d):
        """
        Načíta parametre krivky a skontroluje základné podmienky.
        """
        a = int(d["a"])
        b = int(d["b"])
        p = int(d["p"])
        Gx = int(d["Gx"])
        Gy = int(d["Gy"])
        n = int(d["n"])

        curve = EllipticCurve(a, b, p, check_singular=True)
        G = (Gx, Gy)

        if not curve.is_on_curve(G):
            raise ValueError("Generátor G neleží na krivke.")

        if n <= 1:
            raise ValueError("Rád n musí byť väčší ako 1.")

        if curve.scalar_multiply(n, G) is not None:
            raise ValueError("Zadané n nie je rád bodu G. Skontroluj parametre.")

        return curve, G, n

    def _make_ecc_keypair(self, curve, G, n):
        """
        Vygeneruje ECC kľúčový pár:
        d = súkromný kľúč
        Q = d·G = verejný kľúč
        """
        for _ in range(200):
            d_secret = secrets.randbelow(n - 1) + 1
            Q = curve.scalar_multiply(d_secret, G)

            if Q is not None:
                return {
                    "d": d_secret,
                    "Qx": Q[0],
                    "Qy": Q[1],
                }

        raise ValueError("Nepodarilo sa vygenerovať platný ECC kľúčový pár.")

    def _derive_shared_key(self, curve, private_key, other_public_key):
        """
        ECDH:
        Alica počíta S = dA · QB
        Bob počíta   S = dB · QA

        Obaja dostanú rovnaký bod S.
        Z bodu S sa cez SHA-256 odvodí symetrický kľúč.
        """
        if not curve.is_on_curve(other_public_key):
            raise ValueError("Verejný kľúč druhej strany neleží na krivke.")

        S = curve.scalar_multiply(private_key, other_public_key)

        if S is None:
            raise ValueError("ECDH zlyhalo: spoločné tajomstvo je bod v nekonečne.")

        key_material = f"{S[0]}:{S[1]}:ECC_CHAT_V1".encode("utf-8")
        key_hex = hashlib.sha256(key_material).hexdigest()

        return key_hex, S

    def _keystream(self, key_hex, nonce_hex, length):
        """
        Edukačný SHA-256 keystream.
        Produkčne by sa namiesto toho použilo AES-GCM alebo ChaCha20-Poly1305.
        """
        key_bytes = bytes.fromhex(key_hex)
        nonce_bytes = bytes.fromhex(nonce_hex)

        out = b""
        counter = 0

        while len(out) < length:
            block_input = key_bytes + nonce_bytes + counter.to_bytes(4, "big")
            out += hashlib.sha256(block_input).digest()
            counter += 1

        return out[:length]

    def _xor_crypt(self, key_hex, nonce_hex, data_bytes):
        """
        Šifrovanie/dešifrovanie cez XOR s odvodeným keystreamom.
        Tá istá funkcia sa používa na encrypt aj decrypt.
        """
        stream = self._keystream(key_hex, nonce_hex, len(data_bytes))
        return bytes(a ^ b for a, b in zip(data_bytes, stream))

    def _canonical_chat_text(self, package):
        """
        Kanonický text, ktorý sa podpisuje cez ECDSA.
        Podpisujeme hlavne ciphertext, nonce, odosielateľa a prijímateľa.
        Ak niekto upraví exportovaný JSON, podpis prestane sedieť.
        """
        return (
            f"ECC_CHAT_V1|"
            f"{package['from']}|"
            f"{package['to']}|"
            f"{package['nonce']}|"
            f"{package['ciphertext']}"
        )

    def _ecdsa_sign_values(self, curve, G, n, private_key, message):
        """
        Vytvorí ECDSA podpis pre text message.
        Vracia r, s a výpočtové detaily.
        """
        if not (1 <= private_key < n):
            raise ValueError("Súkromný kľúč musí byť v rozsahu 1 ≤ d < n.")

        z, digest_hex = self._hash_for_ecdsa(message, n)

        for _ in range(500):
            k = secrets.randbelow(n - 1) + 1

            if gcd(k, n) != 1:
                continue

            K = curve.scalar_multiply(k, G)

            if K is None:
                continue

            r = K[0] % n

            if r == 0:
                continue

            k_inv = pow(k, -1, n)
            s = (k_inv * (z + r * private_key)) % n

            if s == 0:
                continue

            if gcd(s, n) != 1:
                continue

            return {
                "r": r,
                "s": s,
                "z": z,
                "digest": digest_hex,
                "k_demo": k,
                "Kx": K[0],
                "Ky": K[1],
            }

        raise ValueError("Nepodarilo sa vytvoriť ECDSA podpis. Skús iný bod G alebo prvočíselné n.")

    def _ecdsa_verify_values(self, curve, G, n, public_key, message, r, s):
        """
        Overí ECDSA podpis.
        """
        if not curve.is_on_curve(public_key):
            raise ValueError("Verejný kľúč podpisovateľa neleží na krivke.")

        if not (0 < r < n and 0 < s < n):
            return False, {
                "error": "r alebo s je mimo rozsahu 1..n-1"
            }

        if gcd(s, n) != 1:
            return False, {
                "error": "s nemá inverziu modulo n"
            }

        z, digest_hex = self._hash_for_ecdsa(message, n)

        w = pow(s, -1, n)
        u1 = (z * w) % n
        u2 = (r * w) % n

        P1 = curve.scalar_multiply(u1, G)
        P2 = curve.scalar_multiply(u2, public_key)

        # Dôležité: v tvojej triede EllipticCurve je metóda add(), nie add_points().
        P = curve.add(P1, P2)

        v = None if P is None else P[0] % n
        valid = (v == r)

        return valid, {
            "z": z,
            "digest": digest_hex,
            "w": w,
            "u1": u1,
            "u2": u2,
            "Px": None if P is None else P[0],
            "Py": None if P is None else P[1],
            "v": v,
        }

    def _route_chat_init(self, d):
        """
        Vygeneruje Alicu a Boba:
        - ECC kľúče
        - ECDH spoločné tajomstvo
        """
        try:
            curve, G, n = self._parse_chat_params(d)

            alice = self._make_ecc_keypair(curve, G, n)
            bob = self._make_ecc_keypair(curve, G, n)

            alice_public = (alice["Qx"], alice["Qy"])
            bob_public = (bob["Qx"], bob["Qy"])

            key_alice, S_alice = self._derive_shared_key(curve, alice["d"], bob_public)
            key_bob, S_bob = self._derive_shared_key(curve, bob["d"], alice_public)

            self._json({
                "alice": alice,
                "bob": bob,
                "shared_point_alice": [S_alice[0], S_alice[1]],
                "shared_point_bob": [S_bob[0], S_bob[1]],
                "same_secret": key_alice == key_bob,

                # Ukazujeme iba začiatok kľúča, aby bolo vidieť, že sa zhoduje.
                "shared_key_preview": key_alice[:24] + "...",
                "explanation": "ECDH: Alica počíta dA·QB, Bob počíta dB·QA. Výsledok je rovnaký bod."
            })

        except Exception as e:
            self._json({"error": str(e)}, 400)

    def _route_chat_send(self, d):
        """
        Zašifruje a podpíše správu.
        Vstup:
        - sender_d
        - sender_Qx, sender_Qy
        - receiver_Qx, receiver_Qy
        - message
        """
        try:
            curve, G, n = self._parse_chat_params(d)

            sender = d.get("sender", "alice")
            receiver = d.get("receiver", "bob")

            sender_d = int(d["sender_d"])
            sender_Q = (int(d["sender_Qx"]), int(d["sender_Qy"]))
            receiver_Q = (int(d["receiver_Qx"]), int(d["receiver_Qy"]))

            message = d.get("message", "")

            if not curve.is_on_curve(sender_Q):
                raise ValueError("Verejný kľúč odosielateľa neleží na krivke.")

            if not curve.is_on_curve(receiver_Q):
                raise ValueError("Verejný kľúč prijímateľa neleží na krivke.")

            shared_key, S = self._derive_shared_key(curve, sender_d, receiver_Q)

            nonce = secrets.token_hex(16)
            plaintext_bytes = message.encode("utf-8")

            ciphertext_bytes = self._xor_crypt(shared_key, nonce, plaintext_bytes)
            ciphertext_hex = ciphertext_bytes.hex()

            package = {
                "version": "ECC_CHAT_V1",
                "from": sender,
                "to": receiver,
                "nonce": nonce,
                "ciphertext": ciphertext_hex,
                "sender_public_key": [sender_Q[0], sender_Q[1]],
                "receiver_public_key": [receiver_Q[0], receiver_Q[1]],
            }

            text_to_sign = self._canonical_chat_text(package)
            sig = self._ecdsa_sign_values(curve, G, n, sender_d, text_to_sign)

            package["signature"] = {
                "r": sig["r"],
                "s": sig["s"],
            }

            package["signature_details"] = {
                "z": sig["z"],
                "digest": sig["digest"],
                "k_demo": sig["k_demo"],
                "K": [sig["Kx"], sig["Ky"]],
                "signed_text": text_to_sign,
            }

            self._json({
                "package": package,
                "shared_point": [S[0], S[1]],
                "shared_key_preview": shared_key[:24] + "...",
                "explanation": "Správa bola zašifrovaná cez ECDH odvodený kľúč a podpísaná ECDSA podpisom."
            })

        except Exception as e:
            self._json({"error": str(e)}, 400)

    def _route_chat_decrypt_verify(self, d):
        """
        Dešifruje správu a overí ECDSA podpis.
        Prijímateľ použije svoj súkromný kľúč a verejný kľúč odosielateľa.
        """
        try:
            curve, G, n = self._parse_chat_params(d)

            receiver_d = int(d["receiver_d"])
            package = d["package"]

            sender_Q = (
                int(package["sender_public_key"][0]),
                int(package["sender_public_key"][1])
            )

            r = int(package["signature"]["r"])
            s = int(package["signature"]["s"])

            text_to_verify = self._canonical_chat_text(package)

            valid_signature, verify_details = self._ecdsa_verify_values(
                curve,
                G,
                n,
                sender_Q,
                text_to_verify,
                r,
                s
            )

            # Ak podpis nesedí, správu vôbec nedešifrujeme.
            # Tým simulujeme bezpečné správanie: poškodený alebo upravený balík sa odmietne.
            if not valid_signature:
                self._json({
                    "plaintext": None,
                    "valid_signature": False,
                    "verify_details": verify_details,
                    "shared_point": None,
                    "shared_key_preview": None,
                    "explanation": "Podpis je neplatný, preto správa nebola dešifrovaná."
                })
                return

            shared_key, S = self._derive_shared_key(curve, receiver_d, sender_Q)

            nonce = package["nonce"]
            ciphertext_bytes = bytes.fromhex(package["ciphertext"])

            plaintext_bytes = self._xor_crypt(shared_key, nonce, ciphertext_bytes)

            try:
                plaintext = plaintext_bytes.decode("utf-8")
            except UnicodeDecodeError:
                plaintext = "<dešifrovanie zlyhalo — nesprávny kľúč alebo poškodený ciphertext>"
            self._json({
                "plaintext": plaintext,
                "valid_signature": valid_signature,
                "verify_details": verify_details,
                "shared_point": [S[0], S[1]],
                "shared_key_preview": shared_key[:24] + "...",
                "explanation": "Podpis sa overuje nad ciphertextom, nonce a metadátami správy."
            })

        except Exception as e:
            self._json({"error": str(e)}, 400)

    # ── Analýza a krivka ──────────────────────────────────────────────────────

    def _route_analyze(self, d):
        try:
            a, b, p = int(d["a"]), int(d["b"]), int(d["p"])
            Gx, Gy, n = int(d["Gx"]), int(d["Gy"]), int(d["n"])
            result = detect_vulnerabilities(a, b, p, Gx, Gy, n)
            self._json(result)
        except Exception as e:
            self._json({"error": str(e)}, 400)

    def _route_curve_points(self, d):
        try:
            a, b, p = int(d["a"]), int(d["b"]), int(d["p"])
            curve = EllipticCurve(a, b, p, check_singular=False)
            pts = curve.generate_points()
            points = [
                {"x": P[0], "y": P[1], "order": curve.order_of_point(P, 10_000)}
                for P in pts if P is not None
            ]
            self._json({"count": len(pts), "points": points})
        except Exception as e:
            self._json({"error": str(e)}, 400)

    def _route_generate_keypair(self, d):
        try:
            curve = EllipticCurve(int(d["a"]), int(d["b"]), int(d["p"]), check_singular=False)
            G = (int(d["Gx"]), int(d["Gy"]))
            n = int(d["n"])
            key = ECDSAKey(curve, G, n)   # d sa vygeneruje náhodne
            self._json({"d": key.d, "Qx": key.Q[0], "Qy": key.Q[1]})
        except Exception as e:
            self._json({"error": str(e)}, 400)

    # ── Útoky ─────────────────────────────────────────────────────────────────

    def _route_brute(self, d):
        curve, G, n, Q = self._parse_attack(d)
        self._json(brute_force(curve, G, n, Q).to_dict())

    def _route_bsgs(self, d):
        curve, G, n, Q = self._parse_attack(d)
        self._json(baby_giant(curve, G, n, Q).to_dict())

    def _route_pohlig(self, d):
        curve, G, n, Q = self._parse_attack(d)
        self._json(pohlig_hellman(curve, G, n, Q).to_dict())

    def _route_smart(self, d):
        curve = EllipticCurve(int(d["a"]), int(d["b"]), int(d["p"]), check_singular=False)
        res = smart_attack(
            curve,
            (int(d["Gx"]), int(d["Gy"])),
            (int(d["Qx"]), int(d["Qy"]))
        )
        self._json(res.to_dict())

    def _parse_attack(self, d):
        curve = EllipticCurve(int(d["a"]), int(d["b"]), int(d["p"]), check_singular=False)
        G = (int(d["Gx"]), int(d["Gy"]))
        Q = (int(d["Qx"]), int(d["Qy"]))
        n = int(d["n"])
        return curve, G, n, Q

    # ── HTTP helpers ──────────────────────────────────────────────────────────

    def _json(self, obj, status=200):
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self._send(status, "application/json", data)

    def _send(self, status, ctype, data: bytes):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    print(f"ECC Analyzer — http://localhost:{PORT}")
    HTTPServer(("", PORT), Handler).serve_forever()
