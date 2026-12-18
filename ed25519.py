"""Pure-Python Ed25519 sign/verify (RFC 8032), stdlib only.

Used for signed update manifests: the release private key stays OFFLINE
(never in the repo/CI secrets ideally; see SIGNING.md), only the public
key is embedded in updater.py. Verification is the hot path in the app;
signing exists for the maintainer's offline release tool
(tools/sign_manifest.py). Constant-time is not claimed for signing;
verify operates on public data only.
"""
import hashlib

_q = 2**255 - 19
_l = 2**252 + 27742317777372353535851937790883648493
_d = (-121665 * pow(121666, _q - 2, _q)) % _q
_I = pow(2, (_q - 1) // 4, _q)

def _H(m): return hashlib.sha512(m).digest()
def _expmod(b, e): return pow(b, e, _q)
def _inv(x): return pow(x, _q - 2, _q)
_By = (4 * _inv(5)) % _q
_Bx = None
def _xrecover(y):
    xx = (y*y - 1) * _inv(_d*y*y + 1)
    x = pow(xx, (_q + 3) // 8, _q)
    if (x*x - xx) % _q != 0: x = (x * _I) % _q
    if x % 2 != 0: x = _q - x
    return x
_Bx = _xrecover(_By)
_B = (_Bx % _q, _By)

def _edwards(P, Q):
    x1, y1 = P; x2, y2 = Q
    t = _d * x1 * x2 * y1 * y2 % _q
    return ((x1*y2 + x2*y1) * _inv(1 + t) % _q,
            (y1*y2 + x1*x2) * _inv(1 - t) % _q)

def _scalarmult(P, e):
    # Extended twisted-Edwards coordinates (a=-1): no inversions in loop.
    def add(P, Q):
        X1,Y1,Z1,T1 = P; X2,Y2,Z2,T2 = Q
        A=(Y1-X1)*(Y2-X2)%_q; B=(Y1+X1)*(Y2+X2)%_q
        C=2*_d*T1*T2%_q; D=2*Z1*Z2%_q
        E=(B-A)%_q; F=(D-C)%_q; G=(D+C)%_q; H=(B+A)%_q
        return (E*F%_q, G*H%_q, F*G%_q, E*H%_q)
    x,y = P
    Q = (0,1,1,0); R = (x,y,1,x*y%_q)
    while e:
        if e & 1: Q = add(Q,R)
        R = add(R,R); e >>= 1
    X,Y,Z,T = Q; zi=_inv(Z)
    return (X*zi%_q, Y*zi%_q)

def _encodeint(y): return y.to_bytes(32, "little")
def _encodepoint(P):
    x, y = P
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i*8+j] << j for j in range(8)) for i in range(32))
def _bit(h, i): return (h[i//8] >> (i % 8)) & 1
def _decodeint(s): return int.from_bytes(s, "little")
def _decodepoint(s):
    if len(s) != 32: raise ValueError("bad point length")
    y = sum(2**i * _bit(s, i) for i in range(255))
    x = _xrecover(y)
    if x & 1 != _bit(s, 255): x = _q - x
    P = (x, y)
    # on-curve check
    if (-x*x + y*y - 1 - _d*x*x*y*y) % _q != 0:
        raise ValueError("point not on curve")
    return P

def public_key(seed: bytes) -> bytes:
    if len(seed) != 32: raise ValueError("seed must be 32 bytes")
    h = _H(seed)
    a = 2**254 + sum(2**i * _bit(h, i) for i in range(3, 254))
    return _encodepoint(_scalarmult(_B, a))

def sign(seed: bytes, msg: bytes) -> bytes:
    if len(seed) != 32: raise ValueError("seed must be 32 bytes")
    h = _H(seed)
    a = 2**254 + sum(2**i * _bit(h, i) for i in range(3, 254))
    pk = _encodepoint(_scalarmult(_B, a))
    r = _decodeint(_H(h[32:64] + msg)) % _l
    R = _scalarmult(_B, r)
    S = (r + _decodeint(_H(_encodepoint(R) + pk + msg)) * a) % _l
    return _encodepoint(R) + _encodeint(S)

def verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        if len(pk) != 32 or len(sig) != 64: return False
        if _decodeint(sig[:32]) & ((1<<255)-1) >= _q: return False
        if _decodeint(pk) & ((1<<255)-1) >= _q: return False
        R = _decodepoint(sig[:32]); A = _decodepoint(pk)
        # reject small-order public keys (cofactor check)
        if _scalarmult(A, 8) == (0, 1): return False
        S = _decodeint(sig[32:64])
        if S >= _l: return False
        h = _decodeint(_H(sig[:32] + pk + msg)) % _l
        return _scalarmult(_B, S) == _edwards(R, _scalarmult(A, h))
    except Exception:
        return False
