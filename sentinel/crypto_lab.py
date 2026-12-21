"""Teaching versions of RSA and Diffie-Hellman, plus real encryption for incident reports.

The small-number functions show the maths and are NOT secure. `seal` and `unseal` use the
audited `cryptography` library.
"""
import base64
import hashlib
import json
import math
import os
import re
from functools import lru_cache

import numpy as np
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, hmac, padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding as apad, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from PIL import Image, ImageDraw

from .data import DATA

LIMIT = 100_000


def is_prime(n):
    return n > 1 and all(n % d for d in range(2, math.isqrt(n) + 1))


def rsa_steps(p, q, e, message):
    p, q, e, message = int(p), int(q), int(e), int(message)
    if max(p, q) > LIMIT:
        raise ValueError(f"Keep p and q below {LIMIT:,} for this demo.")
    if not (is_prime(p) and is_prime(q)) or p == q:
        raise ValueError("p and q must be two different primes.")
    n, phi = p * q, (p - 1) * (q - 1)
    if not 1 < e < phi or math.gcd(e, phi) != 1:
        raise ValueError(f"e must be between 1 and {phi} and share no factor with it.")
    if not 0 <= message < n:
        raise ValueError(f"The message must be a number from 0 to {n - 1}.")
    d = pow(e, -1, phi)
    c = pow(message, e, n)
    return {"n": n, "phi": phi, "d": d, "cipher": c, "plain": pow(c, d, n)}


def dh_steps(p, g, a, b):
    p, g, a, b = int(p), int(g), int(a), int(b)
    if p > LIMIT:
        raise ValueError(f"Keep p below {LIMIT:,} for this demo.")
    if not is_prime(p) or p < 5:
        raise ValueError("p must be a prime of at least 5.")
    if not (1 < g < p and 0 < a < p and 0 < b < p):
        raise ValueError("g, a and b must be smaller than p, and g must be above 1.")
    A, B = pow(g, a, p), pow(g, b, p)
    # Eve sees p, g and A. With a prime this small she can simply try every exponent.
    eve = next(x for x in range(1, p) if pow(g, x, p) == A)
    return {"A": A, "B": B, "alice": pow(B, a, p), "bob": pow(A, b, p),
            "eve_exponent": eve, "eve_secret": pow(B, eve, p)}


# ------------------------------------------------------------ ECB versus CBC
def ecb_cbc_images(size=256):
    """Encrypt the pixels of one picture in both modes: ECB keeps the outline visible."""
    img = Image.new("L", (size, size), 235)
    d = ImageDraw.Draw(img)
    s = size / 256
    d.arc([78 * s, 30 * s, 178 * s, 170 * s], 180, 360, fill=60, width=int(20 * s))
    d.rectangle([48 * s, 104 * s, 208 * s, 220 * s], fill=60)
    d.ellipse([112 * s, 136 * s, 144 * s, 168 * s], fill=235)
    d.rectangle([122 * s, 156 * s, 134 * s, 196 * s], fill=235)
    raw, key = np.asarray(img).tobytes(), os.urandom(32)

    def run(mode):
        enc = Cipher(algorithms.AES(key), mode).encryptor()
        return enc.update(raw) + enc.finalize()

    ecb, cbc = run(modes.ECB()), run(modes.CBC(os.urandom(16)))

    def repeats(data):
        blocks = [data[i:i + 16] for i in range(0, len(data), 16)]
        return 1 - len(set(blocks)) / len(blocks)

    images = [img] + [Image.frombytes("L", (size, size), x) for x in (ecb, cbc)]
    return images, repeats(ecb), repeats(cbc)


# ----------------------------------------------------------------- passwords
@lru_cache(maxsize=1)
def common_passwords():
    lines = (DATA / "common_passwords.txt").read_text(encoding="utf-8").split()
    return {w.lower(): i + 1 for i, w in reversed(list(enumerate(lines)))}


LEET = str.maketrans("@4301$5!7", "aaeoissit")
# Assumed offline guessing speeds for one attacker with GPUs; order of magnitude only.
SPEEDS = {"MD5 (fast, wrong choice)": 1e11, "scrypt (slow, right choice)": 1e4}


def check_password(pw):
    if not pw:
        raise ValueError("Type a password to test. Do not use a real one.")
    pools = [(r"[a-z]", 26), (r"[A-Z]", 26), (r"\d", 10), (r"[^A-Za-z0-9]", 33)]
    bits = len(pw) * math.log2(sum(size for rx, size in pools if re.search(rx, pw)))
    notes, common = [], common_passwords()
    low = pw.lower()
    stem = re.sub(r"[\W\d_]+$", "", low)
    for form, extra in ((low, 0), (low.translate(LEET), 4), (stem, 10), (stem.translate(LEET), 14)):
        if len(form) >= 4 and form in common:
            guess = math.log2(common[form] + 1) + extra
            if guess < bits:
                bits = guess
                notes.append(f"Built on a very common password (number {common[form]:,} on the leaked list).")
            break
    if len(set(pw)) <= 3:
        bits = min(bits, 12)
        notes.append("Uses three or fewer different characters.")
    if re.search(r"(0123|1234|2345|3456|4567|5678|6789|abcd|qwer|asdf)", low):
        bits = min(bits, max(12, bits - 15))
        notes.append("Contains a keyboard or number sequence.")
    if len(pw) < 12:
        notes.append("Shorter than 12 characters. Length helps more than symbols do.")
    label = "Weak" if bits < 40 else "Fair" if bits < 60 else "Strong" if bits < 80 else "Very strong"
    crack = {name: 2 ** bits / 2 / speed for name, speed in SPEEDS.items()}
    return {"bits": bits, "label": label, "notes": notes, "crack_seconds": crack}


def hash_password(pw):
    """The same password twice gives different hashes, because each gets its own random salt."""
    def one():
        salt = os.urandom(16)
        h = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
        return f"scrypt${salt.hex()}${h.hex()}"
    return {"md5": hashlib.md5(pw.encode()).hexdigest(), "scrypt_1": one(), "scrypt_2": one()}


# -------------------------------------------------- sealed incident reports
def new_keypair():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()


_OAEP = apad.OAEP(mgf=apad.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
_FIELDS = ("wrapped_key", "iv", "ciphertext", "hmac")


def _mac(key, data):
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(data)
    return h


def seal(plaintext, private_pem):
    """AES-256-CBC for secrecy, HMAC-SHA256 for integrity, RSA-OAEP to protect the keys."""
    public = serialization.load_pem_private_key(private_pem.encode(), None).public_key()
    enc_key, mac_key, iv = os.urandom(32), os.urandom(32), os.urandom(16)
    pad = padding.PKCS7(128).padder()
    data = pad.update(plaintext.encode()) + pad.finalize()
    enc = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).encryptor()
    ct = enc.update(data) + enc.finalize()
    tag = _mac(mac_key, iv + ct).finalize()
    parts = (public.encrypt(enc_key + mac_key, _OAEP), iv, ct, tag)
    return json.dumps({k: base64.b64encode(v).decode() for k, v in zip(_FIELDS, parts)}, indent=2)


def unseal(envelope, private_pem):
    """Check the HMAC before decrypting, so an altered report is refused."""
    try:
        obj = json.loads(envelope)
        wrapped, iv, ct, tag = (base64.b64decode(obj[k], validate=True) for k in _FIELDS)
        keys = serialization.load_pem_private_key(private_pem.encode(), None).decrypt(wrapped, _OAEP)
        _mac(keys[32:], iv + ct).verify(tag)
        dec = Cipher(algorithms.AES(keys[:32]), modes.CBC(iv)).decryptor()
        unpad = padding.PKCS7(128).unpadder()
        return (unpad.update(dec.update(ct) + dec.finalize()) + unpad.finalize()).decode()
    except (ValueError, KeyError, TypeError, InvalidSignature) as err:
        raise ValueError("Report rejected: it was altered or sealed with another key.") from err
