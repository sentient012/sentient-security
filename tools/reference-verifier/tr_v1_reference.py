#!/usr/bin/env python3
"""
Independent reference implementation of `sentient-tr-v1` (Sentient 0.13.0, SMAX-001 / B1).

WHAT THIS IS
------------
A second implementation of the protocol, written from `docs/triple-ratchet-v1.md` and
`docs/ratchet-state-versioning.md`, in a different language and against a different cryptographic stack than the
shipped TypeScript code. It exists to answer two questions that no amount of testing the production implementation
can answer:

  1. Is the specification complete enough for somebody who did not write the first implementation to build a
     conforming one?  (Interoperability.)
  2. Does the production implementation actually compute the bytes the specification says it computes?
     (Known-answer vectors at the primitive level.)

WHAT THIS IS NOT
----------------
It is not a security proof, and interoperating with it proves nothing about security: two implementations that agree
on a flawed protocol agree on a flaw. Independence here is about *implementation*, not about review.

INDEPENDENCE, CONCRETELY
------------------------
* Every key schedule, MAC construction, chunk codec, canonical-JSON encoder, state machine and AEAD framing below is
  written here, from the prose specification. No production file, artefact or bundled module is imported, loaded or
  executed, and no value produced by the production code is used as an input except the wire messages themselves.
* Cryptographic primitives come from `cryptography` (OpenSSL): X25519, SHA-256, HMAC, HKDF, ML-KEM-768 and
  ChaCha20-Poly1305. These are *primitive* libraries, not implementations of this protocol. Using an independent
  library for a standard primitive is the point: it is the protocol logic that must be re-derived.
* XChaCha20-Poly1305 is composed here from HChaCha20 (implemented in this file) and OpenSSL's ChaCha20-Poly1305,
  which is the standard libsodium construction and differs from the path the production code takes
  (`@noble/ciphers`).
* The GF(2^8) Reed-Solomon chunk codec is re-implemented here from the AES field definition.

DEPENDENCIES (provenance in docs/README next to this file)
----------------------------------------------------------
    Python 3.10+, `cryptography` >= 45 (OpenSSL 3.5+ provides ML-KEM-768), standard library only otherwise.

USAGE
-----
    python tr_v1_reference.py kat  <vectors.json>     # verify primitive-level known answers
    python tr_v1_reference.py interop                 # speak the line-JSON interop protocol on stdin/stdout
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import struct
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# ---------------------------------------------------------------------------------------------
# Protocol constants (docs/triple-ratchet-v1.md §1-§2). These are the wire contract.
# ---------------------------------------------------------------------------------------------
PROTOCOL = "sentient-tr-v1"
DR_INFO = PROTOCOL + ":dr-root"
SCKA_INIT_INFO = PROTOCOL + ":Chain Start"
SCKA_RK_INFO = PROTOCOL + ":Chain Add Epoch"
SCKA_CHAINS_INFO = PROTOCOL + ":Epoch Chains"
SCKA_AUTH_INFO = PROTOCOL + ":Epoch Auth"
TR_INFO = PROTOCOL + ":hybrid-message-key"
MSG_INFO = PROTOCOL + ":aead"

MAX_SKIP = 1000
MAX_STORED_SKIPPED = 2000
MAX_PLAINTEXT_BYTES = 64 * 1024
ML_KEM_EK_BYTES = 1184
ML_KEM_CT_BYTES = 1088
MAC_BYTES = 32
EK_PAYLOAD_BYTES = ML_KEM_EK_BYTES + MAC_BYTES  # 1216
CT_PAYLOAD_BYTES = ML_KEM_CT_BYTES + MAC_BYTES  # 1120
DEFAULT_CHUNK_BYTES = 160
PQ_RECV_EPOCHS_RETAINED = 3
MAX_CHUNKS = 255

B64 = base64.b64encode
B64D = base64.b64decode
ZERO32 = b"\x00" * 32


class RefError(Exception):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(code + (": " + detail if detail else ""))
        self.code = code
        self.detail = detail


# ---------------------------------------------------------------------------------------------
# Byte encodings
# ---------------------------------------------------------------------------------------------
def b64(data: bytes) -> str:
    return B64(data).decode("ascii")


def unb64(text: str) -> bytes:
    return B64D(text.encode("ascii"))


def canon(value) -> bytes:
    """Canonical JSON: object keys sorted, no spaces -- the same bytes the specification pins.

    Only integers and ASCII strings occur in canonicalised structures (a JWS-free protocol: no floats, no booleans),
    so this is byte-identical to the production encoder without emulating its float formatting.
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def ct_equal(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(a, b)


# ---------------------------------------------------------------------------------------------
# KDFs (docs §3)
# ---------------------------------------------------------------------------------------------
def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def kdf_rk(rk: bytes, dh_out: bytes):
    out = hkdf(dh_out, rk, DR_INFO.encode(), 64)
    return out[:32], out[32:]


def kdf_ck(ck: bytes):
    return (
        hmac.new(ck, b"\x01", hashlib.sha256).digest(),
        hmac.new(ck, b"\x02", hashlib.sha256).digest(),
    )


def epoch_keys(root: bytes, role: str):
    out = hkdf(root, ZERO32, SCKA_CHAINS_INFO.encode(), 64)
    auth = hkdf(root, ZERO32, SCKA_AUTH_INFO.encode(), 32)
    i2r, r2i = out[:32], out[32:]
    if role == "initiator":
        return i2r, r2i, auth
    return r2i, i2r, auth


def kdf_hybrid(ec_mk: bytes, pq_mk: bytes) -> bytes:
    return hkdf(ec_mk, pq_mk, TR_INFO.encode(), 32)


def aead_keys(mk: bytes):
    out = hkdf(mk, ZERO32, MSG_INFO.encode(), 56)
    return out[:32], out[32:56]


def transition_mac(auth: bytes, kind: str, epoch: int, body: bytes, bind: bytes = b"") -> bytes:
    msg = canon({"v": PROTOCOL, "kind": kind, "epoch": epoch}) + body + bind
    return hmac.new(auth, msg, hashlib.sha256).digest()


# ---------------------------------------------------------------------------------------------
# XChaCha20-Poly1305 = HChaCha20(key, nonce[:16]) -> ChaCha20-Poly1305(0^4 || nonce[16:])
# ---------------------------------------------------------------------------------------------
def _rotl32(v: int, n: int) -> int:
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF


def _quarter(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = _rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = _rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotl32(s[b] ^ s[c], 7)


def hchacha20(key: bytes, nonce16: bytes) -> bytes:
    if len(key) != 32 or len(nonce16) != 16:
        raise RefError("hchacha", "bad lengths")
    s = list(struct.unpack("<4I", b"expand 32-byte k")) + list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", nonce16))
    for _ in range(10):
        _quarter(s, 0, 4, 8, 12)
        _quarter(s, 1, 5, 9, 13)
        _quarter(s, 2, 6, 10, 14)
        _quarter(s, 3, 7, 11, 15)
        _quarter(s, 0, 5, 10, 15)
        _quarter(s, 1, 6, 11, 12)
        _quarter(s, 2, 7, 8, 13)
        _quarter(s, 3, 4, 9, 14)
    return struct.pack("<8I", *(s[0:4] + s[12:16]))


def xchacha_seal(key: bytes, nonce24: bytes, ad: bytes, plaintext: bytes) -> bytes:
    sub = hchacha20(key, nonce24[:16])
    return ChaCha20Poly1305(sub).encrypt(b"\x00\x00\x00\x00" + nonce24[16:], plaintext, ad)


def xchacha_open(key: bytes, nonce24: bytes, ad: bytes, ciphertext: bytes) -> bytes:
    sub = hchacha20(key, nonce24[:16])
    return ChaCha20Poly1305(sub).decrypt(b"\x00\x00\x00\x00" + nonce24[16:], ciphertext, ad)


# ---------------------------------------------------------------------------------------------
# GF(2^8) erasure code (docs §2, "Chunk i of a payload ...")
# ---------------------------------------------------------------------------------------------
EXP = [0] * 512
LOG = [0] * 256
_x = 1
for _i in range(255):
    EXP[_i] = _x
    LOG[_x] = _i
    _x ^= _x << 1
    if _x & 0x100:
        _x ^= 0x11B
for _i in range(255, 512):
    EXP[_i] = EXP[_i - 255]


def gf_mul(a: int, b: int) -> int:
    return 0 if a == 0 or b == 0 else EXP[LOG[a] + LOG[b]]


def gf_div(a: int, b: int) -> int:
    if b == 0:
        raise RefError("gf256", "division by zero")
    return 0 if a == 0 else EXP[LOG[a] + 255 - LOG[b]]


def data_chunks(length: int, chunk_size: int) -> int:
    k = -(-length // chunk_size)
    if k > MAX_CHUNKS:
        raise RefError("erasure_params", "too many chunks")
    return k


def basis_at(points, x: int):
    out = []
    for m, xm in enumerate(points):
        num = 1
        den = 1
        for j, xj in enumerate(points):
            if j == m:
                continue
            num = gf_mul(num, x ^ xj)
            den = gf_mul(den, xm ^ xj)
        out.append(gf_div(num, den))
    return out


def encode_chunk(payload: bytes, chunk_size: int, index: int) -> bytes:
    k = data_chunks(len(payload), chunk_size)
    if not (0 <= index < MAX_CHUNKS):
        raise RefError("erasure_index")
    data = lambda m, j: payload[m * chunk_size + j] if m * chunk_size + j < len(payload) else 0
    if index < k:
        return bytes(data(index, j) for j in range(chunk_size))
    coeff = basis_at([m + 1 for m in range(k)], index + 1)
    out = bytearray(chunk_size)
    for j in range(chunk_size):
        acc = 0
        for m in range(k):
            acc ^= gf_mul(coeff[m], data(m, j))
        out[j] = acc
    return bytes(out)


def decode_chunks(chunks, length: int, chunk_size: int):
    k = data_chunks(length, chunk_size)
    have = sorted((i, c) for i, c in chunks.items() if 0 <= i < MAX_CHUNKS and len(c) == chunk_size)
    if len(have) < k:
        return None
    use = have[:k]
    points = [i + 1 for i, _ in use]
    out = bytearray(k * chunk_size)
    index_of = {i: c for i, c in use}
    for m in range(k):
        if m in index_of:
            out[m * chunk_size : (m + 1) * chunk_size] = index_of[m]
            continue
        coeff = basis_at(points, m + 1)
        for j in range(chunk_size):
            acc = 0
            for t in range(k):
                acc ^= gf_mul(coeff[t], use[t][1][j])
            out[m * chunk_size + j] = acc
    return bytes(out[:length])


# ---------------------------------------------------------------------------------------------
# Ratchet state machine (docs §3). Mirrors the specified transitions, not the production code layout:
# secrets are held as bytes here, and a KEM key pair is held as a key pair (the specification does not
# require the proposer to serialise a seed -- that is an implementation detail of the shipped code).
# ---------------------------------------------------------------------------------------------
def proposer_of(epoch: int) -> str:
    return "initiator" if epoch % 2 == 1 else "responder"


def new_x25519():
    priv = x25519.X25519PrivateKey.generate()
    return priv, priv.public_key().public_bytes_raw()


def dh(priv, pub: bytes) -> bytes:
    return priv.exchange(x25519.X25519PublicKey.from_public_bytes(pub))


def init_pq(role: str, sk_pq: bytes, chunk: int = DEFAULT_CHUNK_BYTES):
    root = hkdf(sk_pq, ZERO32, SCKA_INIT_INFO.encode(), 32)
    send, recv, auth = epoch_keys(root, role)
    return {
        "epoch": 0,
        "sendEpoch": 0,
        "root": root,
        "auth": auth,
        "send": {"ck": send, "n": 0},
        "pendingSend": None,
        "recv": {0: {"ck": recv, "n": 0}},
        "out": None,
        "inc": None,
        "chunk": chunk,
    }


class State:
    """One party's session state. Field names follow the specification's state machine."""

    def __init__(self):
        self.role = None
        self.ad = b""
        self.dhs_priv = None
        self.dhs_pub = b""
        self.dhr = None
        self.rk = b""
        self.cks = None
        self.ckr = None
        self.ns = 0
        self.nr = 0
        self.pn = 0
        self.skipped = []  # list[(scope, mk)]
        self.pq = None
        self.gen = 0

    def clone(self):
        """Explicit deep copy. The specification's functions are pure: nothing commits on a failure, so every
        transition works on a copy and the input state is never modified."""
        s = State()
        s.role = self.role
        s.ad = self.ad
        s.dhs_priv = self.dhs_priv
        s.dhs_pub = self.dhs_pub
        s.dhr = self.dhr
        s.rk = self.rk
        s.cks = self.cks
        s.ckr = self.ckr
        s.ns, s.nr, s.pn = self.ns, self.nr, self.pn
        s.skipped = list(self.skipped)
        pq = self.pq
        out = None
        if pq["out"] is not None:
            o = pq["out"]
            out = {k: v for k, v in o.items() if k != "priv"}
            if "priv" in o:
                # The KEM private key is held as the 64-byte FIPS 203 seed, which is what the protocol
                # transmits/stores; re-deriving the key object keeps the copy exact and non-shared.
                out["priv"] = mlkem.MLKEM768PrivateKey.from_seed_bytes(o["priv"].private_bytes_raw())
        s.pq = {
            "epoch": pq["epoch"],
            "sendEpoch": pq["sendEpoch"],
            "root": pq["root"],
            "auth": pq["auth"],
            "send": {"ck": pq["send"]["ck"], "n": pq["send"]["n"]},
            "pendingSend": None if pq["pendingSend"] is None else dict(pq["pendingSend"]),
            "recv": {k: {"ck": v["ck"], "n": v["n"]} for k, v in pq["recv"].items()},
            "out": out,
            "inc": None if pq["inc"] is None else {"epoch": pq["inc"]["epoch"], "kind": pq["inc"]["kind"], "got": dict(pq["inc"]["got"])},
            "chunk": pq["chunk"],
        }
        s.gen = self.gen
        return s


def store_skipped(state: State, scope: str, mk: bytes):
    state.skipped.append((scope, mk))
    while len(state.skipped) > MAX_STORED_SKIPPED:
        state.skipped.pop(0)


def take_skipped(state: State, scope: str):
    for i, (s, mk) in enumerate(state.skipped):
        if s == scope:
            state.skipped.pop(i)
            return mk
    return None


def skip_ec(state: State, until: int):
    if state.ckr is None:
        return
    if until - state.nr > MAX_SKIP:
        raise RefError("too_many_skipped")
    ck = state.ckr
    while state.nr < until:
        mk, ck = kdf_ck(ck)
        store_skipped(state, "ec|%s|%d" % (b64(state.dhr), state.nr), mk)
        state.nr += 1
    state.ckr = ck


def pq_recv_key(state: State, epoch: int, n: int) -> bytes:
    cached = take_skipped(state, "pq|%d|%d" % (epoch, n))
    if cached is not None:
        return cached
    chain = state.pq["recv"].get(epoch)
    if chain is None:
        raise RefError("pq_epoch_unknown")
    if n < chain["n"]:
        raise RefError("pq_key_used")
    if n - chain["n"] > MAX_SKIP:
        raise RefError("too_many_skipped")
    ck = chain["ck"]
    for i in range(chain["n"], n):
        mk, ck = kdf_ck(ck)
        store_skipped(state, "pq|%d|%d" % (epoch, i), mk)
    mk, ck = kdf_ck(ck)
    state.pq["recv"][epoch] = {"ck": ck, "n": n + 1}
    return mk


def advance(state: State, epoch: int, ss: bytes, adopt_send: bool):
    pq = state.pq
    if epoch != pq["epoch"] + 1:
        raise RefError("pq_epoch_order")
    root = hkdf(ss, pq["root"], SCKA_RK_INFO.encode(), 32)
    send, recv, auth = epoch_keys(root, state.role)
    oldest = epoch - PQ_RECV_EPOCHS_RETAINED
    pq["epoch"] = epoch
    pq["root"] = root
    pq["recv"][epoch] = {"ck": recv, "n": 0}
    if adopt_send:
        pq["sendEpoch"] = epoch
        pq["send"] = {"ck": send, "n": 0}
        pq["auth"] = auth
        pq["pendingSend"] = None
    else:
        pq["pendingSend"] = {"epoch": epoch, "ck": send, "auth": auth}
    for key in [k for k in pq["recv"] if k < oldest]:
        del pq["recv"][key]
    state.skipped = [(s, mk) for (s, mk) in state.skipped if not (s.startswith("pq|") and int(s.split("|")[1]) < oldest)]


def process_pq(state: State, header: dict):
    pq = state.pq
    if pq["pendingSend"] and header["pqEpoch"] >= pq["pendingSend"]["epoch"]:
        pq["sendEpoch"] = pq["pendingSend"]["epoch"]
        pq["send"] = {"ck": pq["pendingSend"]["ck"], "n": 0}
        pq["auth"] = pq["pendingSend"]["auth"]
        pq["pendingSend"] = None
        if pq["out"] and pq["out"]["kind"] == "ct":
            pq["out"] = None

    c = header.get("pq")
    if not c:
        return
    expected = None
    if c["k"] == "ek" and c["e"] == pq["epoch"] + 1 and not pq["pendingSend"] and proposer_of(c["e"]) != state.role:
        expected = "ek"
    elif c["k"] == "ct" and pq["out"] and pq["out"]["kind"] == "ek" and c["e"] == pq["out"]["epoch"]:
        expected = "ct"
    if expected is None:
        return  # stale, duplicate or out-of-turn chunk
    if pq["inc"] is None or pq["inc"]["epoch"] != c["e"] or pq["inc"]["kind"] != c["k"]:
        pq["inc"] = {"epoch": c["e"], "kind": c["k"], "got": {}}
    if len(pq["inc"]["got"]) >= MAX_CHUNKS:
        return
    pq["inc"]["got"][str(c["i"])] = c["d"]
    length = EK_PAYLOAD_BYTES if expected == "ek" else CT_PAYLOAD_BYTES
    chunks = {int(i): unb64(d) for i, d in pq["inc"]["got"].items()}
    payload = decode_chunks(chunks, length, pq["chunk"])
    if payload is None:
        return
    auth = pq["auth"]
    if expected == "ek":
        ek, mac = payload[:ML_KEM_EK_BYTES], payload[ML_KEM_EK_BYTES:]
        if not ct_equal(mac, transition_mac(auth, "ek", c["e"], ek)):
            raise RefError("pq_auth")
        ek_pub = mlkem.MLKEM768PublicKey.from_public_bytes(ek)
        ss, ct = ek_pub.encapsulate()
        ct_mac = transition_mac(auth, "ct", c["e"], ct, sha256(ek))
        advance(state, c["e"], ss, False)
        pq["out"] = {"epoch": c["e"], "kind": "ct", "payload": ct + ct_mac, "next": 0}
        pq["inc"] = None
    else:
        out = pq["out"]
        ct, mac = payload[:ML_KEM_CT_BYTES], payload[ML_KEM_CT_BYTES:]
        if not ct_equal(mac, transition_mac(auth, "ct", c["e"], ct, out["ekHash"])):
            raise RefError("pq_auth")
        ss = out["priv"].decapsulate(ct)
        advance(state, c["e"], ss, True)
        pq["out"] = None
        pq["inc"] = None


def needs_proposal(state: State) -> bool:
    pq = state.pq
    return pq["out"] is None and pq["pendingSend"] is None and pq["sendEpoch"] == pq["epoch"] and proposer_of(pq["epoch"] + 1) == state.role


def message_ad(state: State, header: dict) -> bytes:
    return state.ad + canon(header)


def validate_header(h):
    if not isinstance(h, dict) or h.get("v") != PROTOCOL:
        raise RefError("version")
    allowed = {"v", "dh", "pn", "n", "pqEpoch", "pqN", "pq"}
    if set(h.keys()) - allowed:
        raise RefError("header_shape")
    for key in ("pn", "n", "pqEpoch", "pqN"):
        if not isinstance(h.get(key), int) or h[key] < 0:
            raise RefError("header_shape")
    if len(unb64(h["dh"])) != 32:
        raise RefError("header_dh")
    c = h.get("pq")
    if c is not None:
        if not isinstance(c, dict) or not isinstance(c.get("e"), int) or c["e"] < 1 or c.get("k") not in ("ek", "ct"):
            raise RefError("header_pq")
        if not isinstance(c.get("i"), int) or c["i"] >= MAX_CHUNKS or not isinstance(c.get("d"), str) or len(c["d"]) > 4096:
            raise RefError("header_pq")


def encrypt(state: State, plaintext: str):
    if state.cks is None:
        raise RefError("not_ready")
    data = plaintext.encode("utf-8")
    if len(data) > MAX_PLAINTEXT_BYTES:
        raise RefError("too_large")
    state = state.clone()
    pq = state.pq
    if needs_proposal(state):
        kem_priv = mlkem.MLKEM768PrivateKey.generate()
        ek = kem_priv.public_key().public_bytes_raw()
        epoch = pq["epoch"] + 1
        mac = transition_mac(pq["auth"], "ek", epoch, ek)
        pq["out"] = {
            "epoch": epoch,
            "kind": "ek",
            "payload": ek + mac,
            "next": 0,
            "priv": kem_priv,
            "ekHash": sha256(ek),
        }
    ec_mk, state.cks = kdf_ck(state.cks)
    pq_mk, pq["send"]["ck"] = kdf_ck(pq["send"]["ck"])
    header = {"v": PROTOCOL, "dh": b64(state.dhs_pub), "pn": state.pn, "n": state.ns, "pqEpoch": pq["sendEpoch"], "pqN": pq["send"]["n"]}
    if pq["out"] is not None:
        out = pq["out"]
        header["pq"] = {"e": out["epoch"], "k": out["kind"], "i": out["next"], "d": b64(encode_chunk(out["payload"], pq["chunk"], out["next"]))}
        out["next"] = (out["next"] + 1) % MAX_CHUNKS
    pq["send"]["n"] += 1
    state.ns += 1
    state.gen += 1
    mk = kdf_hybrid(ec_mk, pq_mk)
    key, nonce = aead_keys(mk)
    ciphertext = xchacha_seal(key, nonce, message_ad(state, header), data)
    return state, {"header": header, "nonce": b64(nonce), "ciphertext": b64(ciphertext)}


def decrypt(state: State, message: dict):
    header = message.get("header")
    validate_header(header)
    if not isinstance(message.get("nonce"), str) or not isinstance(message.get("ciphertext"), str):
        raise RefError("message_shape")
    state = state.clone()
    if header.get("pq") is not None and len(unb64(header["pq"]["d"])) != state.pq["chunk"]:
        raise RefError("header_pq")
    if header["pqEpoch"] + PQ_RECV_EPOCHS_RETAINED < state.pq["epoch"]:
        raise RefError("pq_epoch_expired")
    if header["pqEpoch"] > state.pq["epoch"]:
        raise RefError("pq_epoch_ahead")

    ec_mk = take_skipped(state, "ec|%s|%d" % (header["dh"], header["n"]))
    if ec_mk is None:
        # A different ratchet public key means the sender has taken a DH step: derive the receiving chain,
        # then a new sending chain (docs §3, the classical part is an unmodified Double Ratchet).
        new_ratchet_key = state.dhr is None or header["dh"] != b64(state.dhr)
        if new_ratchet_key:
            skip_ec(state, header["pn"])
            state.pn = state.ns
            state.ns = 0
            state.nr = 0
            state.dhr = unb64(header["dh"])
            dh1 = dh(state.dhs_priv, state.dhr)
            r1_rk, r1_ck = kdf_rk(state.rk, dh1)
            state.ckr = r1_ck
            kp_priv, kp_pub = new_x25519()
            state.dhs_priv, state.dhs_pub = kp_priv, kp_pub
            dh2 = dh(kp_priv, state.dhr)
            r2_rk, r2_ck = kdf_rk(r1_rk, dh2)
            state.rk = r2_rk
            state.cks = r2_ck
        if header["n"] < state.nr:
            raise RefError("ec_key_used")
        skip_ec(state, header["n"])
        step_mk, state.ckr = kdf_ck(state.ckr)
        state.nr += 1
        ec_mk = step_mk

    pq_mk = pq_recv_key(state, header["pqEpoch"], header["pqN"])
    mk = kdf_hybrid(ec_mk, pq_mk)
    key, nonce = aead_keys(mk)
    if message["nonce"] != b64(nonce):
        raise RefError("nonce_mismatch")
    try:
        plain = xchacha_open(key, nonce, message_ad(state, header), unb64(message["ciphertext"]))
    except Exception:
        raise RefError("authentication")
    try:
        text = plain.decode("utf-8")
    except UnicodeDecodeError:
        raise RefError("utf8")
    process_pq(state, header)
    state.gen += 1
    return state, text


# ---------------------------------------------------------------------------------------------
# Session constructors (docs §1, §3): the caller supplies the PQXDH outputs (skEc, skPq, ad).
# ---------------------------------------------------------------------------------------------
def init_initiator(sk_ec: bytes, sk_pq: bytes, ad: bytes, responder_pub: bytes, chunk: int = DEFAULT_CHUNK_BYTES) -> State:
    s = State()
    s.role = "initiator"
    s.ad = ad
    priv, pub = new_x25519()
    s.dhs_priv, s.dhs_pub = priv, pub
    s.dhr = responder_pub
    dh_out = dh(priv, responder_pub)
    s.rk, s.cks = kdf_rk(sk_ec, dh_out)
    s.pq = init_pq("initiator", sk_pq, chunk)
    return s


def init_responder(sk_ec: bytes, sk_pq: bytes, ad: bytes, chunk: int = DEFAULT_CHUNK_BYTES) -> State:
    s = State()
    s.role = "responder"
    s.ad = ad
    priv, pub = new_x25519()
    s.dhs_priv, s.dhs_pub = priv, pub
    s.dhr = None
    s.rk = sk_ec
    s.cks = None
    s.ckr = None
    s.pq = init_pq("responder", sk_pq, chunk)
    return s


# ---------------------------------------------------------------------------------------------
# Known-answer verification of the primitive layer.
# ---------------------------------------------------------------------------------------------
def run_kat(path: str) -> int:
    with open(path, "r", encoding="utf-8") as handle:
        vectors = json.load(handle)
    failures = []
    checked = 0

    for case in vectors.get("kdfHybrid", []):
        mk = kdf_hybrid(unb64(case["ecMk"]), unb64(case["pqMk"]))
        key, nonce = aead_keys(mk)
        for name, got, want in (("mk", mk, case["mk"]), ("aeadKey", key, case["aeadKey"]), ("nonce", nonce, case["nonce"])):
            checked += 1
            if b64(got) != want:
                failures.append(("kdfHybrid/%s/%s" % (case["name"], name), want, b64(got)))

    for case in vectors.get("kdfRk", []):
        rk, ck = kdf_rk(unb64(case["rk"]), unb64(case["dhOut"]))
        for name, got, want in (("rk", rk, case["rkOut"]), ("ck", ck, case["ckOut"])):
            checked += 1
            if b64(got) != want:
                failures.append(("kdfRk/%s/%s" % (case["name"], name), want, b64(got)))

    for case in vectors.get("kdfCk", []):
        mk, ck = kdf_ck(unb64(case["ck"]))
        for name, got, want in (("mk", mk, case["mk"]), ("ck", ck, case["ckOut"])):
            checked += 1
            if b64(got) != want:
                failures.append(("kdfCk/%s/%s" % (case["name"], name), want, b64(got)))

    for case in vectors.get("epochSchedule", []):
        root = unb64(case["root"])
        for role in ("initiator", "responder"):
            send, recv, auth = epoch_keys(root, role)
            for name, got, want in (("send", send, case[role]["send"]), ("recv", recv, case[role]["recv"]), ("auth", auth, case[role]["auth"])):
                checked += 1
                if b64(got) != want:
                    failures.append(("epochSchedule/%s/%s/%s" % (case["name"], role, name), want, b64(got)))

    for case in vectors.get("advance", []):
        root = hkdf(unb64(case["ss"]), unb64(case["rootPrev"]), SCKA_RK_INFO.encode(), 32)
        checked += 1
        if b64(root) != case["rootOut"]:
            failures.append(("advance/%s/root" % case["name"], case["rootOut"], b64(root)))
        for role in ("initiator", "responder"):
            send, recv, auth = epoch_keys(root, role)
            for name, got, want in (("send", send, case[role]["send"]), ("recv", recv, case[role]["recv"]), ("auth", auth, case[role]["auth"])):
                checked += 1
                if b64(got) != want:
                    failures.append(("advance/%s/%s/%s" % (case["name"], role, name), want, b64(got)))

    for case in vectors.get("initPq", []):
        pq = init_pq(case["role"], unb64(case["skPq"]), case.get("chunk", DEFAULT_CHUNK_BYTES))
        checks = [
            ("root", b64(pq["root"]), case["root"]),
            ("auth", b64(pq["auth"]), case["auth"]),
            ("send", b64(pq["send"]["ck"]), case["send"]),
            ("recv0", b64(pq["recv"][0]["ck"]), case["recv0"]),
        ]
        for name, got, want in checks:
            checked += 1
            if got != want:
                failures.append(("initPq/%s/%s" % (case["name"], name), want, got))

    for case in vectors.get("transitionMac", []):
        got = transition_mac(unb64(case["auth"]), case["kind"], case["epoch"], unb64(case["body"]), unb64(case["bind"]) if case.get("bind") else b"")
        checked += 1
        if b64(got) != case["mac"]:
            failures.append(("transitionMac/%s" % case["name"], case["mac"], b64(got)))

    for case in vectors.get("erasureChunk", []):
        for index, want in case["chunks"].items():
            got = b64(encode_chunk(unb64(case["payload"]), case["chunk"], int(index)))
            checked += 1
            if got != want:
                failures.append(("erasureChunk/%s/%s" % (case["name"], index), want, got))
        # Any K distinct chunks must reconstruct the payload (docs §2). Two subsets are checked: the lowest
        # indices (data chunks first) and the highest (which forces Lagrange reconstruction from parity).
        chunks = {int(i): unb64(v) for i, v in case["chunks"].items()}
        payload = unb64(case["payload"])
        k = data_chunks(len(payload), case["chunk"])
        if len(chunks) < k:
            failures.append(("erasureChunk/%s/fixture" % case["name"], "%d chunks" % k, "%d chunks" % len(chunks)))
            checked += 1
        else:
            ordered = sorted(chunks.items())
            for label, subset in (("low", dict(ordered[:k])), ("high", dict(ordered[-k:]))):
                checked += 1
                if decode_chunks(subset, len(payload), case["chunk"]) != payload:
                    failures.append(("erasureChunk/%s/decode-%s" % (case["name"], label), "payload", "mismatch"))

    for case in vectors.get("canonicalHeader", []):
        checked += 1
        got = b64(canon(case["header"]))
        if got != case["canonical"]:
            failures.append(("canonicalHeader/%s" % case["name"], case["canonical"], got))

    for case in vectors.get("messageAd", []):
        checked += 1
        got = b64(unb64(case["adPrefix"]) + canon(case["header"]))
        if got != case["ad"]:
            failures.append(("messageAd/%s" % case["name"], case["ad"], got))

    for case in vectors.get("mlKemSeed", []):
        # The production proposer keeps only a 64-byte FIPS 203 seed; the encapsulation key it proposes must be
        # recomputable from that seed by an independent ML-KEM implementation.
        derived = mlkem.MLKEM768PrivateKey.from_seed_bytes(unb64(case["seed"]))
        ek = derived.public_key().public_bytes_raw()
        checked += 1
        if b64(ek) != case["ek"]:
            failures.append(("mlKemSeed/%s/ek" % case["name"], case["ek"], b64(ek)))
        checked += 1
        if b64(sha256(ek)) != case["ekHash"]:
            failures.append(("mlKemSeed/%s/ekHash" % case["name"], case["ekHash"], b64(sha256(ek))))

    report = {
        "vectors": path,
        "protocol": vectors.get("protocol"),
        "checked": checked,
        "failures": len(failures),
        "detail": [{"case": c, "expected": e, "got": g} for c, e, g in failures],
    }
    print(json.dumps(report, indent=2))
    return 0 if not failures else 1


# ---------------------------------------------------------------------------------------------
# Interop: line-delimited JSON over stdin/stdout, driven by tools/reference-verifier/verify-interop.mjs
# ---------------------------------------------------------------------------------------------
def run_interop() -> int:
    state = None
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        request = json.loads(line)
        op = request.get("op")
        try:
            if op == "init_responder":
                state = init_responder(unb64(request["skEc"]), unb64(request["skPq"]), unb64(request["ad"]), request.get("chunk", DEFAULT_CHUNK_BYTES))
                reply = {"ok": True, "ratchetPub": b64(state.dhs_pub), "role": state.role}
            elif op == "init_initiator":
                state = init_initiator(unb64(request["skEc"]), unb64(request["skPq"]), unb64(request["ad"]), unb64(request["responderPub"]), request.get("chunk", DEFAULT_CHUNK_BYTES))
                reply = {"ok": True, "ratchetPub": b64(state.dhs_pub), "role": state.role}
            elif op == "encrypt":
                state, message = encrypt(state, request["plaintext"])
                reply = {"ok": True, "message": message}
            elif op == "decrypt":
                state, text = decrypt(state, request["message"])
                reply = {"ok": True, "plaintext": text}
            elif op == "status":
                reply = {
                    "ok": True,
                    "role": state.role,
                    "epoch": state.pq["epoch"],
                    "sendEpoch": state.pq["sendEpoch"],
                    "gen": state.gen,
                    "transmitting": None if state.pq["out"] is None else {"epoch": state.pq["out"]["epoch"], "kind": state.pq["out"]["kind"]},
                    "collecting": None if state.pq["inc"] is None else {"epoch": state.pq["inc"]["epoch"], "kind": state.pq["inc"]["kind"], "chunks": len(state.pq["inc"]["got"])},
                    "awaitingConfirmation": None if state.pq["pendingSend"] is None else state.pq["pendingSend"]["epoch"],
                }
            elif op == "stateDigest":
                # A digest of the *derived* secrets, so the driver can compare two implementations without either
                # exporting a key it would not otherwise have.
                parts = [
                    state.rk, state.cks or b"", state.ckr or b"",
                    state.pq["root"], state.pq["auth"], state.pq["send"]["ck"],
                ]
                reply = {"ok": True, "digest": sha256(b"|".join(parts)).hex()}
            elif op == "quit":
                sys.stdout.write(json.dumps({"ok": True}) + "\n")
                sys.stdout.flush()
                return 0
            else:
                raise RefError("unknown_op")
        except RefError as error:
            reply = {"ok": False, "error": error.code, "detail": error.detail}
        except Exception as error:  # noqa: BLE001 - reported to the driver, never swallowed silently
            reply = {"ok": False, "error": "internal", "detail": "%s: %s" % (type(error).__name__, error)}
        sys.stdout.write(json.dumps(reply) + "\n")
        sys.stdout.flush()
    return 0


def main(argv) -> int:
    if len(argv) < 2:
        print("usage: tr_v1_reference.py kat <vectors.json> | interop", file=sys.stderr)
        return 2
    if argv[1] == "kat":
        if len(argv) < 3:
            print("usage: tr_v1_reference.py kat <vectors.json>", file=sys.stderr)
            return 2
        return run_kat(argv[2])
    if argv[1] == "interop":
        return run_interop()
    print("unknown command", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
