# Generates ../x25519_reference_tests.nv.
# Run with `python3 -I gen_x25519.py`, then `novo fmt ../x25519_reference_tests.nv`.
#
# Two independent oracles must agree on every row before it is written:
# OpenSSL's X25519 (through the `cryptography` package) and a transcription
# of RFC 7748 section 5's ladder over Python integers.  OpenSSL refuses an
# all-zero result, so the rows whose result is zero are checked against the
# integer ladder alone.
import os, random
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

P = 2**255 - 19
A24 = 121665

def decode_scalar(b):
    b = bytearray(b)
    b[0] &= 248; b[31] &= 127; b[31] |= 64
    return int.from_bytes(b, 'little')

def ladder(k, u):
    x1 = u % P  # bit 255 is masked by the caller
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        if swap: x2, x3 = x3, x2; z2, z3 = z3, z2
        swap = kt
        a = (x2 + z2) % P; aa = a * a % P
        b = (x2 - z2) % P; bb = b * b % P
        e = (aa - bb) % P
        c = (x3 + z3) % P; d = (x3 - z3) % P
        da = d * a % P; cb = c * b % P
        x3 = (da + cb) ** 2 % P
        z3 = x1 * ((da - cb) ** 2) % P
        x2 = aa * bb % P
        z2 = e * (aa + A24 * e) % P
    if swap: x2, x3 = x3, x2; z2, z3 = z3, z2
    return x2 * pow(z2, P - 2, P) % P

def ref(scalar, u):
    ub = bytearray(u); ub[31] &= 127
    return ladder(decode_scalar(scalar), int.from_bytes(ub, 'little')).to_bytes(32, 'little')

def ossl(scalar, u):
    sk = X25519PrivateKey.from_private_bytes(scalar)
    try:
        return sk.exchange(X25519PublicKey.from_public_bytes(u))
    except ValueError:
        return None

def both(scalar, u):
    r = ref(scalar, u); o = ossl(scalar, u)
    if o is None:
        assert r == bytes(32), "openssl refused a non-zero result"
    else:
        assert o == r, "oracles disagree"
    return r

def base(scalar):
    sk = X25519PrivateKey.from_private_bytes(scalar)
    o = sk.public_key().public_bytes_raw()
    nine = (9).to_bytes(32, 'little')
    assert ref(scalar, nine) == o
    return o

random.seed(7748)
rb = lambda: bytes(random.randrange(256) for _ in range(32))
H = lambda b: b.hex()

rows = []   # (scalar, u, out)
# RFC 7748 section 5.2, the two published vectors
rows.append((bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
             bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"), None))
rows.append((bytes.fromhex("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"),
             bytes.fromhex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493"), None))
for _ in range(30):
    rows.append((rb(), rb(), None))
# edge u values: 0, 1, p-1, p, p+1, 2^255-1 (bit 255 set), 9 with bit 255
edge_u = [0, 1, 2, 9, P - 1, P, P + 1, 2**255 - 1, 2**255 + 9, 2**256 - 1]
for u in edge_u:
    rows.append((rb(), (u % 2**256).to_bytes(32, 'little'), None))
# order-8 points and friends, from the known low-order list
low = ["0000000000000000000000000000000000000000000000000000000000000000",
       "0100000000000000000000000000000000000000000000000000000000000000",
       "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
       "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
       "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
       "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
       "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"]
outs = []
for l in low:
    s = rb(); outs.append((s, bytes.fromhex(l)))
rows = [(s, u, both(s, u)) for (s, u, _) in rows]
low_rows = [(s, u, both(s, u)) for (s, u) in outs]
assert all(o == bytes(32) for _, _, o in low_rows)

# public keys from the base point
base_rows = []
for _ in range(20):
    s = rb(); base_rows.append((s, base(s)))
# RFC 7748 section 6.1
a = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
b = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
ka = base(a); kb = base(b)
assert ka.hex() == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
assert kb.hex() == "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
shared = both(a, kb); assert shared == both(b, ka)
assert shared.hex() == "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"

def hexlist(label, items):
    return items


HEAD = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'reference_tests.nv.in')).read()

def table(name, rows):
    lines = ["fn %s() -> [Str]" % name, "    ["]
    flat = []
    for r in rows:
        flat.extend(x.hex() for x in r)
    for k in range(0, len(flat), 3):
        lines.append('        "%s", "%s", "%s",' % tuple(flat[k:k+3]) if len(flat[k:k+3]) == 3 else '        ' + ', '.join('"%s"' % x for x in flat[k:k+3]) + ',')
    lines.append("    ]")
    return "\n".join(lines) + "\n"

body = HEAD
body += "\n" + table("product_table", rows)
body += "\n" + table("low_order_table", low_rows)
body += "\n" + table("base_table", [(s, k, k) for s, k in base_rows])
open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'x25519_reference_tests.nv'), 'w').write(body)
print(len(rows), len(low_rows), len(base_rows))
