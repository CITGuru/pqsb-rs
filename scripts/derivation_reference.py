"""docs/derivation.md as a program: a seed phrase to a lock's seed, ordinary key and commitments.

Written from that page alone, with Python's standard library (hashlib must have RIPEMD-160). It is a check of the
page and of the crate's vectors, not a wallet: it takes no care of the secrets it handles.

usage: python3 scripts/derivation_reference.py
"""
import hashlib
import hmac
import unicodedata

P = 2**256 - 2**32 - 977
Q = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798, 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
def add(a, b):
    if a is None: return b
    if b is None: return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0: return None
    l = (3 * a[0] * a[0] * pow(2 * a[1], -1, P) if a == b else (b[1] - a[1]) * pow(b[0] - a[0], -1, P)) % P
    x = (l * l - a[0] - b[0]) % P
    return x, (l * (a[0] - x) - a[1]) % P
def mul(k):
    out, base = None, G
    while k:
        if k & 1: out = add(out, base)
        base, k = add(base, base), k >> 1
    return out
def der_int(n):
    b = n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")
    return (b"\x00" if b[0] & 0x80 else b"") + b
def der_sig(r, s):
    r, s = der_int(r), der_int(s)
    return bytes([0x30, len(r) + len(s) + 4, 2, len(r)]) + r + bytes([2, len(s)]) + s + b"\x01"
hash160 = lambda b: hashlib.new("ripemd160", hashlib.sha256(b).digest()).digest()

def lock(seed, commitments, pins, lengths, tags=None):
    """tags: the (schedule, joins) of a lock with tags, whose pins are 0; None for a lock with pins."""
    prefix = b"pqsb-rs/v1" + b"".join(n.to_bytes(4, "big") for n in (commitments, pins, len(lengths))) + bytes(lengths)
    if tags: prefix += b"tags" + b"".join(bytes([len(text)]) + text.encode() for text in tags)
    def draw(label, index, attempt):
        msg = prefix + bytes([len(label)]) + label + index.to_bytes(4, "big") + attempt.to_bytes(4, "big")
        return int.from_bytes(hmac.new(seed, msg, hashlib.sha512).digest()[:32], "big")
    def below(label, index, limit):
        attempt = 0
        while True:
            c = draw(label, index, attempt) & ((1 << limit.bit_length()) - 1)
            if c < limit: return c
            attempt += 1
    b = max(lengths) - 28
    lowest = 1 << (8 * b - 1)
    L = lowest - 1
    highest = Q // 2 - L
    width = (highest - lowest + 1) // commitments
    free = width - (2 * L + 1)
    assert free.bit_length() > 200
    cells = list(range(commitments))
    for last in range(commitments - 1, 0, -1):
        chosen = below(b"cell", last, last + 1)
        cells[last], cells[chosen] = cells[chosen], cells[last]
    scalars = [lowest + width * cells[i] + below(b"scalar", i, free) for i in range(commitments)]
    attempt = 0
    while not 0 < (key := draw(b"key", 0, attempt)) < Q: attempt += 1
    pub = mul(key)
    r = mul(pow(2, -1, Q))[0]
    coms = [hash160(der_sig(r, s)) for s in scalars]
    return bytes([2 + (pub[1] & 1)]) + pub[0].to_bytes(32, "big"), coms


def lock_seed(phrase, passphrase, path):
    salt = ("mnemonic" + unicodedata.normalize("NFKD", passphrase)).encode()
    seed = hashlib.pbkdf2_hmac("sha512", unicodedata.normalize("NFKD", phrase).encode(), salt, 2048, 64)
    node = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    key, chain = int.from_bytes(node[:32], "big"), node[32:]
    for step in path:
        data = b"\x00" + key.to_bytes(32, "big") + (step + 2**31).to_bytes(4, "big")
        node = hmac.new(chain, data, hashlib.sha512).digest()
        key, chain = (int.from_bytes(node[:32], "big") + key) % Q, node[32:]
    return hmac.new(b"pqsb-rs lock seed v1", key.to_bytes(32, "big") + chain, hashlib.sha512).digest()[:32]


PHRASE = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
PINS = (79, 4, [56] + [59] * 8)
TAGS = (113, 0, [56] + [59] * 7, ("AllBlCllllf", "422"))
for name, coin, layout in (("pins", 1, PINS), ("pins", 0, PINS), ("tags", 1, TAGS)):
    seed = lock_seed(PHRASE, "", [7773, coin, 0, 0, 0])
    key, coms = lock(seed, *layout)
    print(f"m/7773'/{coin}'/0'/0'/0', the level-80 lock with {name}")
    print("  lock seed          ", seed.hex())
    print("  ordinary public key", key.hex())
    print("  commitment 0       ", coms[0].hex())
    print("  commitment", len(coms) - 1, "     ", coms[-1].hex())
    print("  commitments, hashed", hashlib.sha256(b"".join(coms)).hexdigest())
