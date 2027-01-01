#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Hungyu Lin and contributors
"""ikewhy - find out which IKEv2 setting stops an IPsec VPN from connecting.

It needs no login on the peer. It offers everything, sees what the peer picks, and
if the peer refuses your settings it looks for the nearest ones that it accepts.
Only the first phase (IKE_SA_INIT, RFC 7296) can be checked this way.

Run it only against gateways that you own or are allowed to test.

Home page: https://github.com/Denny-Lin/ikewhy
"""
from __future__ import annotations

import argparse
import errno
import itertools
import math
import os
import re
import secrets
import socket
import struct
import sys
import time
from dataclasses import dataclass, replace

# --- Algorithms (IANA "IKEv2 Parameters") -----------------------------------


@dataclass(frozen=True)
class Alg:
    name: str
    id: int
    weak: bool = False
    keylen: int = 0
    aead: bool = False


ENCR = [
    Alg("aes256gcm16", 20, keylen=256, aead=True),
    Alg("aes128gcm16", 20, keylen=128, aead=True),
    Alg("aes192gcm16", 20, keylen=192, aead=True),
    Alg("chacha20poly1305", 28, aead=True),
    Alg("aes256gcm12", 19, keylen=256, aead=True),
    Alg("aes128gcm12", 19, keylen=128, aead=True),
    Alg("aes256gcm8", 18, keylen=256, aead=True),
    Alg("aes128gcm8", 18, keylen=128, aead=True),
    Alg("aes256", 12, keylen=256),
    Alg("aes192", 12, keylen=192),
    Alg("aes128", 12, keylen=128),
    Alg("aes256ctr", 13, keylen=256),
    Alg("aes128ctr", 13, keylen=128),
    Alg("3des", 3, weak=True),
    Alg("des", 2, weak=True),
]
PRF = [
    Alg("sha256", 5),
    Alg("sha384", 6),
    Alg("sha512", 7),
    Alg("sha1", 2, weak=True),
    Alg("md5", 1, weak=True),
]
INTEG = [
    Alg("sha256", 12),
    Alg("sha384", 13),
    Alg("sha512", 14),
    Alg("sha1", 2, weak=True),
    Alg("md5", 1, weak=True),
]
DH = [
    Alg("19", 19),
    Alg("20", 20),
    Alg("21", 21),
    Alg("31", 31),
    Alg("14", 14),
    Alg("15", 15),
    Alg("16", 16),
    Alg("17", 17),
    Alg("18", 18),
    Alg("24", 24, weak=True),
    Alg("5", 5, weak=True),
    Alg("2", 2, weak=True),
    Alg("1", 1, weak=True),
]
TABLE = {"encr": ENCR, "prf": PRF, "integ": INTEG, "dh": DH}
TRANSFORM_TYPE = {"encr": 1, "prf": 2, "integ": 3, "dh": 4}
ALIASES = {
    "aes256cbc": "aes256", "aes192cbc": "aes192", "aes128cbc": "aes128",
    "aes256gcm": "aes256gcm16", "aes192gcm": "aes192gcm16", "aes128gcm": "aes128gcm16",
    "aes256gcm128": "aes256gcm16", "aes192gcm128": "aes192gcm16", "aes128gcm128": "aes128gcm16",
    "aes256gcm96": "aes256gcm12", "aes128gcm96": "aes128gcm12",
    "aes256gcm64": "aes256gcm8", "aes128gcm64": "aes128gcm8",
    "chacha20": "chacha20poly1305", "sha": "sha1",
    "sha2256": "sha256", "sha2384": "sha384", "sha2512": "sha512",
    "modp768": "1", "modp1024": "2", "modp1536": "5", "modp2048": "14",
    "modp3072": "15", "modp4096": "16", "modp6144": "17", "modp8192": "18",
    "modp2048s256": "24",
    "ecp256": "19", "ecp384": "20", "ecp521": "21",
    "x25519": "31", "curve25519": "31",
}


class SettingsError(ValueError):
    pass


def parse_settings(text: str) -> dict:
    """'aes256-sha256-dh14' -> one algorithm for each kind of setting.

    Without a prf of its own ('aes256-sha256-prfsha384-dh14') the hash is used for
    both jobs, as most firewalls do. Combined-mode ciphers such as aes256gcm16 have
    no integrity setting, so there the hash is the prf.
    """
    found: dict[str, str] = {}
    if "," in text:
        raise SettingsError("give one combination at a time, without commas")
    for raw in re.split("[-;]", text.lower().strip().rstrip("!")):  # ! and ; as in ipsec.conf
        token = re.sub(r"^aes(gcm|ctr|cbc)(\d+)$", r"aes\2\1", raw.strip().replace("_", ""))
        group = re.fullmatch(r"(?:dh|group)_?(\d+)", raw.strip())  # but not dh2_0
        kind = None
        if group:
            token, kind = group[1], "dh"
        elif token.startswith("prf"):
            token, kind = token[3:], "prf"
        elif token.isdigit():  # 'sha-1' must not become DH group 1
            raise SettingsError(f"unknown setting: {raw!r} (write a DH group like dh14, and a "
                                "hash like sha256)")
        token = ALIASES.get(token, token)
        kinds = [kind] if kind else ["encr", "integ", "dh"]
        kind = next((k for k in kinds if any(a.name == token for a in TABLE[k])), None)
        if kind is None:
            raise SettingsError(f"unknown setting: {raw!r}" + (
                " (write aes256 or aes256gcm16)" if token in ("aes", "cbc", "gcm") else ""))
        if kind in found:
            raise SettingsError(f"given twice: {raw!r}")
        found[kind] = token
    if not {"encr", "dh"} <= found.keys() or not {"prf", "integ"} & found.keys():
        raise SettingsError("need encryption, hash and DH group, like aes256-sha256-dh14")

    def pick(kind, name):
        return next(a for a in TABLE[kind] if a.name == name)

    encr = pick("encr", found["encr"])
    if encr.aead and {"prf", "integ"} <= found.keys():
        raise SettingsError(f"{encr.name} has no integrity hash of its own; leave out the hash "
                            f"and keep the PRF: {encr.name}-prf{found['prf']}-dh{found['dh']}")
    if not encr.aead and "integ" not in found:
        raise SettingsError(f"{encr.name} also needs a hash, like {encr.name}-sha256-dh14")
    return {"encr": encr, "prf": pick("prf", found.get("prf") or found["integ"]),
            "integ": None if encr.aead else pick("integ", found["integ"]),
            "dh": pick("dh", found["dh"])}


# --- Key exchange: real public values, because peers check them --------------


def _pi_bits(bits: int) -> int:
    """floor(pi * 2**bits), by Machin's formula with guard bits."""
    one = 1 << (bits + 64)

    def arctan_inv(x):
        total = term = one // x
        n, sign = 3, -1
        while term:
            term //= x * x
            total += sign * (term // n)
            n, sign = n + 2, -sign
        return total

    return (4 * (4 * arctan_inv(5) - arctan_inv(239))) >> 64


# RFC 2409 / RFC 3526: p = 2^n - 2^(n-64) - 1 + 2^64 * (floor(2^(n-130) * pi) + c)
_MODP = {1: (768, 149686), 2: (1024, 129093), 5: (1536, 741804), 14: (2048, 124476),
         15: (3072, 1690314), 16: (4096, 240904), 17: (6144, 929484), 18: (8192, 4743158),
         24: (2048, 0)}
# RFC 5114, section 2.3: the prime and the generator of group 24
_PRIME_24 = int(
    "87a8e61db4b6663cffbbd19c651959998ceef608660dd0f25d2ceed4435e3b00e00df8f1d61957d4"
    "faf7df4561b2aa3016c3d91134096faa3bf4296d830e9a7c209e0c6497517abd5a8a9d306bcf67ed"
    "91f9e6725b4758c022e0b1ef4275bf7b6c5bfc11d45f9088b941f54eb1e59bb8bc39a0bf12307f5c"
    "4fdb70c581b23f76b63acae1caa6b7902d52526735488a0ef13c6d9a51bfa4ab3ad8347796524d8e"
    "f6a167b5a41825d967e144e5140564251ccacb83e6b486f6b3ca3f7971506026c0b857f689962856"
    "ded4010abd0be621c3a3960a54e710c375f26375d7014103a4b54330c198af126116d2276e11715f"
    "693877fad7ef09cadb094ae91e1a1597", 16)
_GENERATOR_24 = int(
    "3fb32c9b73134d0b2e77506660edbd484ca7b18f21ef205407f4793a1a0ba12510dbc15077be463f"
    "ff4fed4aac0bb555be3a6c1b0c6b47b1bc3773bf7e8c6f62901228f8c28cbb18a55ae31341000a65"
    "0196f931c77a57f2ddf463e5e9ec144b777de62aaab8a8628ac376d282d6ed3864e67982428ebc83"
    "1d14348f6f2f9193b5045af2767164e1dfc967c1fb3f2e55a4bd1bffe83b9c80d052b985d182ea0a"
    "db2a3b7313d3fe14c8484b1e052588b9b7d2bbd2df016199ecd06e1557cd0915b3353bbb64e0ec37"
    "7fd028370df92b52c7891428cdc67eb6184b523d1db246c32f63078490f00ef8d647d148d4795451"
    "5e2327cfef98c582664b4c0f6cc41659", 16)


def modp_prime(group: int) -> int:
    if group == 24:
        return _PRIME_24
    n, c = _MODP[group]
    return 2**n - 2**(n - 64) - 1 + 2**64 * (_pi_bits(n - 130) + c)


# FIPS 186 curves: size in bytes, p, b, Gx, Gy (a = -3)
_ECP = {
    19: (32, 2**256 - 2**224 + 2**192 + 2**96 - 1,
         0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b,
         0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
         0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5),
    20: (48, 2**384 - 2**128 - 2**96 + 2**32 - 1,
         0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef,
         0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7,
         0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f),
    21: (66, 2**521 - 1,
         0x0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00,
         0x00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66,
         0x011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650),
}


def ec_mul(group: int, k: int, point):
    p = _ECP[group][1]

    def add(a, b):
        if a is None:
            return b
        if b is None:
            return a
        if a[0] == b[0]:
            if (a[1] + b[1]) % p == 0:
                return None
            s = (3 * a[0] * a[0] - 3) * pow(2 * a[1], p - 2, p) % p
        else:
            s = (b[1] - a[1]) * pow(b[0] - a[0], p - 2, p) % p
        x = (s * s - a[0] - b[0]) % p
        return x, (s * (a[0] - x) - a[1]) % p

    result = None
    while k:
        if k & 1:
            result = add(result, point)
        point = add(point, point)
        k >>= 1
    return result


def x25519(scalar: bytes, u: bytes) -> bytes:
    """RFC 7748, section 5."""
    p = 2**255 - 19
    k = int.from_bytes(scalar, "little") & ~7 & (2**255 - 1) | 2**254
    x1 = int.from_bytes(u, "little") & (2**255 - 1)
    x2, z2, x3, z3 = 1, 0, x1, 1
    swap = 0
    for t in range(254, -1, -1):
        bit = k >> t & 1
        if swap ^ bit:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b, c, d = x2 + z2, x2 - z2, x3 + z3, x3 - z3
        aa, bb, da, cb = a * a % p, b * b % p, d * a % p, c * b % p
        e = aa - bb
        x3, z3 = (da + cb) ** 2 % p, x1 * (da - cb) ** 2 % p
        x2, z2 = aa * bb % p, e * (aa + 121665 * e) % p
    return (x2 * pow(z2, p - 2, p) % p).to_bytes(32, "little")


def public_size(group: int) -> int:
    if group in _MODP:
        return _MODP[group][0] // 8
    return 2 * _ECP[group][0] if group in _ECP else 32


_public_cache: dict[int, bytes] = {}


def public_value(group: int) -> bytes:
    """A fresh key per run is enough: no session is ever completed."""
    if group not in _public_cache:
        if group in _MODP:
            p = modp_prime(group)
            value = pow(_GENERATOR_24 if group == 24 else 2, secrets.randbits(512) | 1 << 511, p)
            data = value.to_bytes(_MODP[group][0] // 8, "big")
        elif group in _ECP:
            size, p, _, gx, gy = _ECP[group]
            x, y = ec_mul(group, secrets.randbits(size * 8 - 16) | 1, (gx, gy))
            data = x.to_bytes(size, "big") + y.to_bytes(size, "big")
        else:
            data = x25519(secrets.token_bytes(32), (9).to_bytes(32, "little"))
        _public_cache[group] = data
    return _public_cache[group]


# --- IKE_SA_INIT messages (RFC 7296, section 3) -------------------------------

SA, KE, NONCE, NOTIFY = 33, 34, 40, 41
N_INVALID_SYNTAX, N_NO_PROPOSAL, N_INVALID_KE, N_COOKIE = 7, 14, 17, 16390
N_INVALID_VERSION = 5
ERRORS = {1: "UNSUPPORTED_CRITICAL_PAYLOAD", 4: "INVALID_IKE_SPI", 9: "INVALID_MESSAGE_ID", 24: "AUTHENTICATION_FAILED", 43: "TEMPORARY_FAILURE"}
N_REDIRECT, N_PUZZLE, N_USE_PPK = 16407, 16434, 16435  # RFC 5685, RFC 8019, RFC 8784
N_INTERMEDIATE, N_USE_PPK_INT = 16438, 16445  # RFC 9242, RFC 9867

# An offer is a list of proposals; a proposal maps a kind to the algorithms offered.


def build_request(spi: bytes, nonce: bytes, offer: list, ke_group: int, cookie=None) -> bytes:
    sa = b""
    for number, proposal in enumerate(offer, 1):
        items = [(kind, alg) for kind in TRANSFORM_TYPE for alg in proposal.get(kind, ())]
        body = b""
        for i, (kind, alg) in enumerate(items):
            attr = struct.pack("!HH", 0x800E, alg.keylen) if alg.keylen else b""
            body += struct.pack("!BBHBBH", 0 if i == len(items) - 1 else 3, 0, 8 + len(attr),
                                TRANSFORM_TYPE[kind], 0, alg.id) + attr
        sa += struct.pack("!BBHBBBB", 0 if number == len(offer) else 2, 0, 8 + len(body),
                          number, 1, 0, len(items)) + body
    payloads = [(SA, sa), (KE, struct.pack("!HH", ke_group, 0) + public_value(ke_group)),
                (NONCE, nonce),
                # Peers that insist on a post-quantum key refuse everything without the
                # first of these, or the other two in the newer way. The rest ignore them.
                *((NOTIFY, struct.pack("!BBH", 0, 0, number))
                  for number in (N_USE_PPK, N_INTERMEDIATE, N_USE_PPK_INT))]
    if cookie is not None:
        payloads.insert(0, (NOTIFY, struct.pack("!BBH", 0, 0, N_COOKIE) + cookie))
    body = b""
    for i, (_, data) in enumerate(payloads):
        following = payloads[i + 1][0] if i + 1 < len(payloads) else 0
        body += struct.pack("!BBH", following, 0, 4 + len(data)) + data
    return spi + bytes(8) + struct.pack("!BBBBII", payloads[0][0], 0x20, 34, 0x08, 0,
                                        28 + len(body)) + body


# The most that fits in one Ethernet packet with IPv6 and the port 4500 marker.
MAX_PACKET = 1448
SAFE_PACKET = 1232  # fits every path that can carry IPv6
INTEG_SIZE = 8  # of an integrity setting in an answer


class BadReply(ValueError):
    pass


def parse_reply(data: bytes, spi: bytes) -> dict:
    """Return the version and, for IKEv2, the notifies and other payloads."""
    if len(data) < 28 or data[:8] != spi:
        raise BadReply("not an answer to this request")
    kind, version, exchange, flags, msgid, length = struct.unpack("!BBBBII", data[16:28])
    if length != len(data):
        raise BadReply("wrong message length")
    if version >> 4 == 1:
        return {"version": 1}
    if version >> 4 != 2:
        raise BadReply(f"IKE version {version >> 4}")
    if exchange != 34 or flags & 0x28 != 0x20 or msgid != 0:
        raise BadReply("not an IKE_SA_INIT response")
    notify: dict[int, bytes] = {}
    payloads: dict[int, bytes] = {}
    pos = 28
    while kind:
        if pos + 4 > len(data):
            raise BadReply("truncated payload")
        following, _, size = struct.unpack("!BBH", data[pos:pos + 4])
        if size < 4 or pos + size > len(data):
            raise BadReply("bad payload length")
        body = data[pos + 4:pos + size]
        if kind == NOTIFY:
            if len(body) < 4 or len(body) < 4 + body[1]:
                raise BadReply("bad notify")
            notify[struct.unpack("!H", body[2:4])[0]] = body[4 + body[1]:]
        elif kind in (SA, KE, NONCE):
            if kind in payloads:
                raise BadReply("a payload is there twice")
            payloads[kind] = body
        elif data[pos + 1] & 0x80 and not 33 <= kind <= 48:
            raise BadReply(f"an unknown critical payload ({kind})")
        kind, pos = following, pos + size
    if pos != len(data):
        raise BadReply("extra data after the last payload")
    return {"version": 2, "notify": notify, "payloads": payloads, "spi": data[8:16]}


def read_choice(reply: dict, offer: list) -> dict:
    """The settings the peer chose, after checking that this is a complete acceptance."""
    payloads = reply["payloads"]
    if set(payloads) != {SA, KE, NONCE}:
        raise BadReply("an incomplete acceptance")
    if reply["spi"] == bytes(8):
        raise BadReply("an acceptance without a session number")
    if any(n < 16384 for n in reply["notify"]):
        raise BadReply("an acceptance together with an error")
    if not 16 <= len(payloads[NONCE]) <= 256:
        raise BadReply("bad nonce length")
    chosen = _parse_chosen(payloads[SA])
    # The peer must repeat the number of the proposal, but Check Point always says 1. So
    # look only at what it chose.
    if not any(all((chosen[k] in proposal[k]) if proposal.get(k) else chosen[k] is None
                   for k in TRANSFORM_TYPE) for proposal in offer):
        raise BadReply("the peer chose something that was not offered")
    ke, group = payloads[KE], chosen["dh"].id
    if len(ke) != 4 + public_size(group) or struct.unpack("!H", ke[:2])[0] != group:
        raise BadReply("the key exchange does not fit the chosen DH group")
    return chosen


def _parse_chosen(body: bytes) -> dict:
    if len(body) < 8 or body[0] != 0 or struct.unpack("!H", body[2:4])[0] != len(body):
        raise BadReply("the peer must return exactly one proposal")
    if body[5] != 1 or body[6] != 0:
        raise BadReply("the proposal is not for IKE")
    chosen = {"encr": None, "prf": None, "integ": None, "dh": None}
    seen = set()
    pos = 8
    kinds = {v: k for k, v in TRANSFORM_TYPE.items()}
    for _ in range(body[7]):
        if pos + 8 > len(body):
            raise BadReply("truncated transform")
        _, _, size, ttype, _, tid = struct.unpack("!BBHBBH", body[pos:pos + 8])
        if size < 8 or pos + size > len(body):
            raise BadReply("bad transform length")
        attributes = body[pos + 8:pos + size]
        if attributes and (len(attributes) != 4 or attributes[:2] != b"\x80\x0e"):
            raise BadReply("unexpected transform attribute")
        keylen = struct.unpack("!H", attributes[2:])[0] if attributes else 0
        kind = kinds.get(ttype)
        if kind is None or kind in seen:
            raise BadReply("unexpected transform")
        seen.add(kind)
        if not (kind == "integ" and tid == 0):  # integrity NONE equals "not there"
            alg = next((a for a in TABLE[kind] if a.id == tid and a.keylen == keylen), None)
            if alg is None:
                raise BadReply("the peer chose something that was not offered")
            chosen[kind] = alg
        pos += size
    if pos != len(body):
        raise BadReply("extra data in the proposal")
    return chosen


# --- Asking the peer ----------------------------------------------------------

ACCEPTED, REFUSED, SILENT, CLOSED, UNREACHABLE, OLD_VERSION, ODD, BUSY, REDIRECTED, ERROR = (
    "accepted", "refused", "silent", "closed", "unreachable", "old-version", "odd", "busy",
    "redirected", "error")
NO_IKEV2 = "no-ikev2"


@dataclass
class Answer:
    result: str
    chosen: dict | None = None
    detail: str = ""
    wants_group: int = 0  # a DH group that the peer asked for but was not offered
    replied: bool = False  # it did answer something, even if the end is silence
    late: bool = False  # the answer came only after a question was sent again
    size: int = 0  # of the accepted request, which may be only a part of the offer
    extra: int = 0  # the size of the peer's answer without its key


class Peer:
    """Sends offers slowly, so that a flood limit is not mistaken for a refusal."""

    HALF_OPEN_LIMIT, HALF_OPEN_SECONDS = 4, 31
    REST_SECONDS = 15

    def __init__(self, address, port=500, timeout=2.0, tries=3, pace=0.5, source_port=0,
                 notice=lambda seconds: None):
        self.notice = notice
        found = socket.getaddrinfo(address, port, type=socket.SOCK_DGRAM)
        self.info = found[0]
        self.several = len({entry[4][0] for entry in found}) > 1
        self.marker = bytes(4) if port == 4500 else b""
        self.timeout, self.tries, self.pace = timeout, tries, pace
        self.source_port = source_port
        self.ppk = False  # the peer uses a post-quantum key (RFC 8784 or RFC 9867)
        self.last = -math.inf
        self.opened: list[float] = []

    def _exchange(self, sock, packet: bytes, spi: bytes, old: set):
        """Send until a new answer comes. Returns a reply, or SILENT, CLOSED or an error."""
        time.sleep(max(0.0, self.last + self.pace - time.monotonic()))
        failed, copies = Answer(SILENT), 0
        for attempt in range(self.tries):
            self.late = self.late or attempt > 0
            self.last = time.monotonic()
            deadline = self.last + self.timeout * (attempt + 1)
            try:
                sock.send(self.marker + packet)
                while True:
                    left = deadline - time.monotonic()
                    if left <= 0:
                        break
                    sock.settimeout(left)
                    data = sock.recv(65535)
                    if data[:8] != spi:  # some peers leave the marker out of refusals and cookies
                        data = data.removeprefix(self.marker)
                    if data[:8] != spi:
                        continue
                    if data in old:  # most likely a late copy
                        copies += 1
                        continue
                    old.add(data)
                    try:
                        return {**parse_reply(data, spi), "length": len(data)}
                    except BadReply as error:
                        return Answer(ODD, detail=str(error))
            except socket.timeout:
                continue
            except (ConnectionRefusedError, ConnectionResetError):
                failed = Answer(CLOSED)
            except OSError as error:  # a firewall or router said no, or the network is gone
                failed = (Answer(SILENT) if error.errno == errno.EMSGSIZE  # only too long
                          else Answer(UNREACHABLE, detail=str(error)))
            if attempt + 1 < self.tries:
                time.sleep(self.pace)
        if copies >= self.tries:
            return Answer(ODD, detail="the peer keeps repeating the same answer")
        return replace(failed, replied=bool(old))

    def rest(self, times=1):
        """Let a limit on the peer recover, for longer than a question without answer takes."""
        seconds = max(self.REST_SECONDS, self.timeout * 7.5) * times
        self.notice(seconds)
        time.sleep(seconds)

    def ask(self, offer: list, ke_group: int) -> Answer:
        left, silent, wanted, self.late = [(offer, ke_group)], None, 0, False
        while True:  # usually once; more if the offer had to be split
            offer, group = left.pop(0)
            answer = self._ask_one(offer, group, left)
            if left:  # it was split for the group that the peer wants
                wanted = left[0][1]
            if answer.result == SILENT:  # some peers do that instead of refusing a part
                silent = answer = replace(answer, replied=answer.replied or wanted != 0,
                                          wants_group=answer.wants_group or wanted)
            if answer.result not in (REFUSED, SILENT) or not left:
                answer = silent if silent and answer.result == REFUSED else answer
                return replace(answer, late=self.late)

    def _ask_one(self, offer: list, ke_group: int, left: list) -> Answer:
        # Every accepted offer leaves a half-open session on the peer for a while.
        # Gateways ignore an address that has too many, so wait for old ones to expire.
        now = time.monotonic()
        self.opened = [t for t in self.opened if now - t < self.HALF_OPEN_SECONDS]
        if len(self.opened) >= self.HALF_OPEN_LIMIT:
            wait = self.HALF_OPEN_SECONDS - (now - self.opened[-self.HALF_OPEN_LIMIT])
            self.notice(wait)
            time.sleep(wait)
        family, kind, proto, _, target = self.info
        with socket.socket(family, kind, proto) as sock:
            try:
                if self.source_port:
                    sock.bind(("", self.source_port))
            except OSError as error:
                if self.last == -math.inf:
                    raise  # nothing was asked yet, so say what is wrong with the port
                return Answer(UNREACHABLE, detail=str(error))
            try:
                sock.connect(target)  # the kernel now drops replies from other addresses
            except OSError as error:
                return Answer(UNREACHABLE, detail=str(error))
            return self._negotiate(sock, offer, ke_group, left)

    def _negotiate(self, sock, offer: list, ke_group: int, left: list) -> Answer:
        # A cookie belongs to one SPI, nonce and port, so all three stay the same
        # until the peer has decided (RFC 7296, section 2.6.1).
        spi, nonce, cookie = secrets.token_bytes(8), secrets.token_bytes(32), None
        puzzle, whole, tried, waiting = False, offer, {ke_group}, len(left)
        old: set[bytes] = set()
        for _ in range(8):
            packet = build_request(spi, nonce, offer, ke_group, cookie)
            reply = self._exchange(sock, packet, spi, old)
            if isinstance(reply, Answer):
                if reply.result == SILENT and len(tried) > 1:  # its key may be too long
                    reply = replace(reply, wants_group=ke_group)
                return Answer(BUSY) if puzzle else reply
            if reply["version"] == 1:
                return Answer(OLD_VERSION)
            notify = reply["notify"]
            if reply["payloads"]:
                self.opened.append(time.monotonic())
                self.ppk = self.ppk or N_USE_PPK in notify or N_USE_PPK_INT in notify
                try:
                    return Answer(ACCEPTED, read_choice(reply, offer),
                                  size=length(offer, ke_group),
                                  extra=reply["length"] - public_size(ke_group))
                except BadReply as error:
                    return Answer(ODD, detail=str(error))
            if N_REDIRECT in notify:
                return Answer(REDIRECTED)
            if N_COOKIE in notify:
                # Under attack a peer may add a puzzle. It serves clients that do not
                # solve it too, only later or not at all.
                puzzle = puzzle or N_PUZZLE in notify
                cookie = notify[N_COOKIE]
                if not 1 <= len(cookie) <= 64:
                    return Answer(ODD, detail="bad cookie length")
                continue
            if N_INVALID_KE in notify and len(notify[N_INVALID_KE]) == 2:
                wanted = struct.unpack("!H", notify[N_INVALID_KE])[0]
                if not wanted:
                    return Answer(ODD, detail="the peer asked for DH group 0")
                if all(wanted != a.id for proposal in whole for a in proposal["dh"]):
                    return Answer(REFUSED, wants_group=wanted)
                if wanted == ke_group:
                    continue  # a late copy of the answer that made us move
                if wanted in tried:
                    return Answer(ODD, detail="the peer keeps changing its DH group")
                ke_group = wanted
                tried.add(wanted)
                offer, *others = fit(whole, wanted)
                left[waiting:] = [(other, wanted) for other in others]
                continue
            if N_INVALID_VERSION in notify:
                return Answer(NO_IKEV2)
            # MikroTik calls an offer of nothing but ciphers it does not know a syntax error.
            if N_NO_PROPOSAL in notify or N_INVALID_SYNTAX in notify:
                return Answer(REFUSED)
            errors = [n for n in notify if n < 16384]
            names = (f"{n} {ERRORS[n]}" if n in ERRORS else str(n) for n in sorted(notify))
            return Answer(ERROR if errors else ODD, detail="notify " + ", ".join(names))
        if cookie:
            return Answer(BUSY)
        return Answer(ODD, detail="the peer keeps asking for the same DH group")


# --- Finding the wrong setting ------------------------------------------------

MATCH, MISMATCH, UNSURE = "match", "mismatch", "unsure"


@dataclass
class Verdict:
    result: str
    reason: str = ""
    fix: dict | None = None  # the nearest settings that the peer accepted
    detail: str = ""
    refused: bool = False  # the search did not end, but the peer refused my settings
    also: dict | None = None  # secure settings that it accepted too, if the others are not


def strong(alg: Alg) -> bool:
    return not alg.weak


def common(alg: Alg) -> bool:
    return alg.name in COMMON


def make_offer(mine: dict, opened=(), keep=lambda alg: True) -> list:
    """My settings, with the opened kinds widened to every known algorithm that `keep`
    allows."""
    def options(kind):
        if kind not in opened:
            return [mine[kind]] if mine[kind] else []
        return [a for a in TABLE[kind] if keep(a) or a == mine[kind]]

    # Combined-mode ciphers carry their own integrity check, so they need a proposal
    # of their own. Changing between the two sorts also changes the integrity setting.
    crossing = "integ" in opened
    shared = {"prf": options("prf"), "dh": options("dh")}
    offer = []
    combined = [a for a in options("encr") if a.aead]
    classic = [a for a in options("encr") if not a.aead]
    if combined and (mine["encr"].aead or crossing):
        offer.append({"encr": combined, **shared})
    if classic and (not mine["encr"].aead or crossing):
        offer.append({"encr": classic, "integ": options("integ"), **shared})
    return offer


def length(offer: list, group: int) -> int:
    """The size of a request with a key for this DH group and the longest cookie."""
    return len(build_request(bytes(8), bytes(32), offer, group, bytes(64)))


def fits(offer: list, group: int) -> bool:
    """Does it go in one packet?"""
    return length(offer, group) <= MAX_PACKET


def secure(settings: dict) -> bool:
    return all(strong(alg) for alg in settings.values() if alg)


def fit(offer: list, group: int) -> list:
    """The offer, or if it is too long with a key for the DH group that the peer has
    settled on: only the part with that group, split into as many offers as needed."""
    if fits(offer, group):
        return [offer]
    only = [{**p, "dh": [a for a in p["dh"] if a.id == group]}
            for p in offer if any(a.id == group for a in p["dh"])]
    if only != offer:
        return fit(only, group)
    if len(offer) > 1:
        half = len(offer) // 2
        return fit(offer[:half], group) + fit(offer[half:], group)
    kind, algs = max(offer[0].items(), key=lambda item: len(item[1]))
    half = len(algs) // 2
    return (fit([{**offer[0], kind: algs[:half]}], group)
            + fit([{**offer[0], kind: algs[half:]}], group))


def first_group(offer: list) -> int:
    """The DH group to send a key for. Offers list one with a short key first if there is
    a choice, so that a long offer still fits in one packet."""
    return offer[0]["dh"][0].id


def differences(mine: dict, other: dict) -> list:
    return [k for k in TRANSFORM_TYPE if mine[k] != other[k]]


# What gateways use most. No rare or broken algorithms, for peers that throw away a
# whole offer because of one item they do not like.
COMMON = {"aes256gcm16", "aes128gcm16", "aes256", "aes128", "3des", "sha256", "sha384",
          "sha512", "sha1", "14", "19", "20", "2", "5"}


def near_offers(mine: dict, size: int, keep=lambda alg: True) -> list:
    """Everything that differs from mine in up to `size` settings. It is one offer with
    many proposals, or a few offers if one would not fit in a packet."""
    proposals = []
    for opened in itertools.combinations(TRANSFORM_TYPE, size):
        if mine["encr"].aead and "integ" in opened and "encr" not in opened:
            continue  # there is no integrity setting to change
        proposals += make_offer(mine, opened, keep)
    if not fits(proposals, first_group(proposals)):
        # Start with one that allows other DH groups, as their keys are shorter.
        proposals.sort(key=lambda proposal: len(proposal["dh"]) == 1)
    offers = [[]]
    for proposal in proposals:
        longer = offers[-1] + [proposal]
        if offers[-1] and not fits(longer, first_group(longer)):
            offers.append([proposal])
        else:
            offers[-1] = longer
    return offers


class _Stop(Exception):
    pass


def diagnose(mine: dict, ask_peer, progress=lambda question, value="": None,
             rest=lambda times: None) -> Verdict:
    """Find the peer policy that differs from mine in the fewest settings.

    Every question counts: some gateways block an address after a few of them. So the
    question that tells most comes first, and what is known by then is not lost.
    """
    best = []  # what the peer accepted so far, the nearest last
    verdict = _search(mine, ask_peer, progress, rest, best)
    used = mine if verdict.result == MATCH else verdict.fix
    if used and not secure(used):
        verdict.also = next(filter(secure, reversed(best)), None)
    return verdict


def _search(mine: dict, ask_peer, progress, rest, best: list) -> Verdict:
    replied = decided = False  # it sent something, and it said yes or no
    lost = False  # a long offer got no answer
    refused_mine = False  # if not, mine may be fine too: the peer can have many policies
    ignores = False  # it does not refuse, but says nothing to what it does not like
    late = False  # another question had to be sent again too, so it may only be busy
    refuses = False  # it said no to something, so silence means something else
    longest = 0  # the longest request that it accepted
    longest_answer = 0  # the same for its answers
    extra = 0  # the most that they hold but the key and an integrity setting

    def ask(offer, question, value="", excuse=()):
        nonlocal replied, decided, refuses, longest, extra, longest_answer
        progress(question, value)
        answer = ask_peer(offer, first_group(offer))
        replied = replied or answer.replied or answer.result == ODD
        decided = decided or answer.result in (ACCEPTED, REFUSED, ERROR)
        refuses = refuses or answer.result == REFUSED
        if answer.result == ACCEPTED:
            longest = max(longest, answer.size)
            extra = max(extra, answer.extra - INTEG_SIZE * bool(answer.chosen["integ"]))
            longest_answer = max(longest_answer,
                                 answer.extra + public_size(answer.chosen["dh"].id))
        if answer.result in (ACCEPTED, REFUSED, *excuse):
            return answer
        reason = ODD if answer.result == ERROR else answer.result
        if reason in (SILENT, CLOSED, UNREACHABLE) and (decided or replied):
            reason = "went-quiet" if decided else "undecided"
        raise _Stop(Verdict(UNSURE, reason, detail=answer.detail))

    def nearer(size, keep, question):
        nonlocal lost
        for offer in near_offers(mine, size, keep):
            answer = ask(offer, question, size, excuse=(ERROR, SILENT))
            if answer.result == ACCEPTED:
                best.append(answer.chosen)
                return True
            if answer.result == SILENT and not ignores:
                lost = True
                return False
        return False

    try:
        # The peer picks one of its policies from an offer of everything, and says which.
        everything = make_offer(mine, TRANSFORM_TYPE)
        wide = ask(everything, "everything", excuse=(ERROR, SILENT, ODD))
        if wide.chosen == mine:
            return Verdict(MATCH)
        if wide.chosen:
            best.append(wide.chosen)
        answer = ask(make_offer(mine), "mine", excuse=(SILENT,) if best else ())
        if answer.result == ACCEPTED:
            return Verdict(MATCH)
        if answer.result == SILENT:  # does it ignore only mine, or everything now?
            check = ask(make_offer(best[-1]), "check")
            if check.result == REFUSED:
                return Verdict(UNSURE, "changed", best[-1])
            late = check.late
            # Many gateways do that. Both are asked twice more at the end, as it may only
            # be busy. The other settings came after a long silence, mine right after an
            # answer. A limit would hit only mine, so mine gets a rest first then, each
            # time of another length: the real VPN may use up the same limit in a rhythm.
            ignores = True
        refused_mine = not ignores
        if not best:
            failure = _short_offers(mine, ask, best, wide, answer)
            if failure:
                return failure

        # The peer may have a policy that is closer to mine than the one it picked.
        full = True  # until one with every algorithm gets lost: larger ones are longer still
        for size in range(1, len(differences(mine, best[-1]))):
            if full and nearer(size, lambda alg: True, "near"):
                break
            full = full and not lost
            if not ignores and (size == 1 or not full):  # it did not mind any algorithm
                lost = False
                if nearer(size, common, "near-common") or lost:
                    break  # if lost, still ask the short questions below
        changed = differences(mine, best[-1])
        if not lost and any(best[-1][k] and best[-1][k].weak for k in changed):
            nearer(len(changed), lambda alg: strong(alg) and (full or common(alg)), "near-strong")

        # Say it only if it holds when asked again, with nothing else in the offer.
        # Silence is not a no, so if mine were never refused, one yes is enough.
        yes = Verdict(MATCH) if ignores else Verdict(UNSURE, "mine-both")
        if mine in best:
            return yes
        # The size of its answer, if it accepts mine:
        expected = extra + public_size(mine["dh"].id) + INTEG_SIZE * bool(mine["integ"])
        if ignores and not refuses and (length(make_offer(mine), mine["dh"].id) > longest
                                        or expected > max(SAFE_PACKET, longest_answer)):
            return Verdict(UNSURE, "mine-long", best[-1])  # a firewall may drop it
        for times in (1, 2):
            if ignores:
                rest(times)
            again = ask(make_offer(mine), "mine-again", excuse=(SILENT,) if ignores else ())
            if again.result == ACCEPTED:
                return yes
            refused_mine = refused_mine or again.result == REFUSED
            if again.result == SILENT and refuses:
                return Verdict(UNSURE, "mine-ignored", best[-1])
            check = ask(make_offer(best[-1]), "check")
            if check.result == REFUSED:
                return Verdict(UNSURE, "changed", best[-1], refused=refused_mine)
            if again.result == REFUSED:
                return Verdict(MISMATCH, "", best[-1])
            if late or check.late:
                return Verdict(UNSURE, "mine-late", best[-1])
        return Verdict(MISMATCH, "ignores", best[-1])
    except KeyboardInterrupt:
        return Verdict(UNSURE, "stopped", best[-1] if best else None, refused=refused_mine)
    except _Stop as stop:
        if not best:
            return replace(stop.args[0], refused=refused_mine)
        detail = stop.args[0].detail
        if refused_mine:
            return Verdict(MISMATCH, "unchecked", best[-1], detail)
        return Verdict(UNSURE, "mine-ignored" if ignores else "mine-unanswered", best[-1], detail)


def _short_offers(mine: dict, ask, best: list, wide: Answer, answer: Answer) -> Verdict | None:
    """Some peers throw away a long offer, or refuse instead of asking for a key of the
    right DH group. So try short offers, each with a key for its own group."""
    known = {a.id: a for a in DH}
    wanted = [wide.wants_group, answer.wants_group]  # groups that the peer asked for
    groups = [known[g] for g in wanted if g in known] + [mine["dh"]]
    if not any(wanted):  # if it says what it wants, the rest is a waste of questions
        groups += [a for a in DH if common(a)]
    for group in dict.fromkeys(groups):
        answer = ask(make_offer({**mine, "dh": group}, ("encr", "prf", "integ"), common),
                     "common", group.name, excuse=(ERROR,))
        if answer.result == ACCEPTED:
            best.append(answer.chosen)
            return None
    if wanted[1] and wanted[1] not in known:  # it asked for this when offered only mine
        return Verdict(UNSURE, "unknown-group", detail=str(wanted[1]))
    if wide.result == ODD:
        return Verdict(UNSURE, ODD, detail=wide.detail, refused=True)
    return Verdict(UNSURE, "long-lost" if wide.result == SILENT else "refuses-everything")


# --- Telling the user ---------------------------------------------------------

TEXT = {
    "en": {
        "encr": "Encryption", "prf": "PRF (hash for keys)", "integ": "Integrity (hash)",
        "dh": "DH group", "hash": "Hash", "none": "none (built into the encryption)",
        "match": "MATCH: the peer accepts your phase 1 encryption settings.",
        "match2": "If the VPN still fails, check that the peer has your address as a VPN peer, the "
                  "password or certificate, the IDs, and the phase 2 settings. This tool cannot "
                  "see those.",
        "from": "This is what the peer allows for the address you ran this from. It may use "
                "other settings for other addresses, so run it from your own VPN gateway's "
                "public address.",
        "mismatch": "MISMATCH: this is most likely what is wrong:",
        "line": "  {kind}: you have {mine}, the peer accepts {other}",
        "fix": "  Settings that the peer accepted: {settings}",
        "weak": "  Warning: not secure: {names}. Better change the peer than your side. It may "
                "accept secure settings already, so ask its administrator first.",
        "weak-own": "  Warning: on your side this is not secure: {own}. Better change your side "
                    "than the peer.",
        "weak-both": "  Warning: not secure: {names}. On your side this is not secure: {own}. "
                     "Better use secure settings on both sides. The peer may accept some already.",
        "weak-match": "Warning: the peer accepts it, but this is not secure: {own}. "
                      "Better use secure settings on both sides. The peer may accept some already.",
        "weak-also": "  Warning: not secure: {names}. The peer also accepts these, which are "
                     "secure: {also}. If they are meant for you, better use them on your side.",
        "refused": "  The peer had already refused exactly your settings.",
        "unsure": "CANNOT TELL: {text}",
        "refuses-everything": "the peer refused every offer that this tool made. It may not know "
                              "your address (run this from your own VPN gateway's public "
                              "address), it may only allow the old IKEv1, or it may use a "
                              "setting that this tool does not know, or a rare DH group.",
        "long-lost": "the peer refused every short offer, and gave no answer to the long one. "
                     "It may not know your address or use a less common setting, or a firewall may "
                     "drop long packets.",
        "unknown-group": "the peer wants DH group {detail}, which this tool cannot try. That is "
                         "not the group you have, but other settings may differ too.",
        "undecided": "the peer is there, but it never said yes or no. It may not know your "
                     "address, not like your settings, or limit how often you can ask, or a "
                     "firewall may drop long packets. Run this from your own VPN gateway's "
                     "public address.",
        "went-quiet": "the peer answered at first and then stopped. It may limit how often you "
                      "can ask, or drop large packets. Wait two minutes and try again. If it "
                      "stays silent, it may have blocked your address: ask its administrator.",
        "busy": "the peer is protecting itself against too many requests. Try again later.",
        "redirected": "the peer sends its clients on to another gateway. Check that one.",
        "address": "This name has several addresses. Only this one was checked.",
        "ppk": "The peer also uses a post-quantum preshared key (PPK) and may insist on it. "
               "Check that both sides have the same one.",
        "assumed": "You gave no PRF, so {prf} was used, the same as your hash. If your gateway "
                   "uses another one, add it, like {example}.",
        "hash-as-prf": "{encr} has no hash of its own, so your hash was taken as the PRF. If your "
                       "gateway has a PRF setting, give that one instead, like {example}.",
        "several": "  The peer may also have a closer policy that this tool could not find.",
        "unchecked": "  Not checked twice: the peer accepted this once and then stopped giving "
                     "clear answers. It may have blocked your address or drop long packets, and "
                     "it may also have a closer policy.",
        "ignores": "  The peer did not say no. It gave no answer to your settings, three times, "
                   "and each time answered another question right after. A limit on how often you "
                   "can ask may look the same, above all while your VPN keeps trying to connect. "
                   "To be more certain, stop your VPN for two minutes and run this again, or ask "
                   "the administrator of the peer.",
        "stopped": "you stopped it before it was done.",
        "not-refused": "  The peer had not refused exactly your settings, so those may be fine too.",
        "mine-ignored": "the peer did not answer when offered exactly your settings, but it does "
                        "accept {fix}. So it most likely does not like yours, but it may also "
                        "just have been busy, or a firewall may drop long packets. Try again in "
                        "two minutes to be more certain.",
        "mine-long": "the peer did not answer when offered exactly your settings, but it does "
                     "accept {fix}. With your DH group, the question or the answer is a longer "
                     "packet than that, so this may be a no, or a firewall that drops long "
                     "packets. Running this again will not tell. Ask the administrator of the "
                     "peer for all phase 1 settings, above all the DH group.",
        "mine-late": "the peer did not answer when offered exactly your settings, but it does "
                     "accept {fix}. So it most likely does not like yours. But it also answered "
                     "that only after a second try, so it may be slow or packets may get lost. "
                     "Try again with a longer --timeout (it is 2 if you give none).",
        "mine-unanswered": "the peer accepts {fix}, but gave no clear answer when offered exactly "
                           "your settings, so those may be fine too. It may have blocked your "
                           "address: wait and try again, or ask its administrator.",
        "port-denied": "this system does not let you send from port {port}. Ports below 1024 may "
                       "need root (sudo).",
        "port-in-use": "source port {port} is already in use on this machine.",
        "silent": "no answer. The VPN may be off, blocked by a firewall, or only speak the old "
                  "IKEv1. Some peers also stay silent when they do not know your address, do not "
                  "like your settings, or were asked too often. If you ran this a moment ago, "
                  "wait two minutes and try again.",
        "closed": "the port is closed, or a firewall refuses your address. Run this from your own "
                  "VPN gateway's public address.",
        "unreachable": "this address cannot be reached. A firewall or router on the way, or this "
                       "machine, does not let it through.",
        "old-version": "the peer answered with the old IKEv1. This tool only checks IKEv2.",
        "no-ikev2": "the peer says that it does not use IKEv2 with you. It may only allow the old "
                    "IKEv1, or it may not know your address: Check Point answers like this then. "
                    "Check both on the peer, and run this from your own VPN gateway's public "
                    "address.",
        "changed": "the peer accepted {fix} and later refused the same. It may have started to "
                   "refuse your address. Wait two minutes and try again, or ask its administrator.",
        "mine-both": "the peer refused your settings once and accepted them another time. They may "
                     "be fine. Try again in two minutes.",
        "odd": "the peer sent an unexpected answer.",
        "not-found": "the address {address} was not found ({error}). Give a name or an IP "
                     "address, and the port with --port.",
        "asking": "asking: {what}", "said-yes": "accepted", "said-no": "refused",
        "said-nothing": "no answer", "sent-again": "sent more than once",
        "everything": "everything that this tool knows", "mine": "your settings",
        "common": "common settings with DH group {value}",
        "near": "yours, but {value} different",
        "near-common": "yours, but {value} different, common ones only",
        "near-strong": "yours, but {value} different, secure ones only",
        "check": "checking the answer", "mine-again": "your settings again",
        "waiting": "waiting {seconds} seconds, so as not to overload the peer",
        "checked": "Checked {address} port {port}",
    },
    "zh": {
        "encr": "加密", "prf": "PRF（產生金鑰用的雜湊）", "integ": "防竄改（雜湊）",
        "dh": "DH 群組", "hash": "雜湊", "none": "「不用雜湊」（加密本身已包含）",
        "match": "對得上：對方接受你的第一階段加密設定。",
        "match2": "如果 VPN 還是連不上，請檢查對方有沒有登記你的位址、密碼或憑證、雙方 ID、"
                  "第二階段設定。這些本工具看不到。",
        "from": "這是對方給「你現在這個位址」的設定，別的位址可能不同，"
                "所以請從你自己 VPN 的對外位址執行。",
        "mismatch": "對不上：最可能是這裡錯：",
        "line": "  {kind}：你是 {mine}，對方接受 {other}",
        "fix": "  對方已接受的設定：{settings}",
        "weak": "  注意：這不安全：{names}。最好改對方那邊，不要改你這邊。"
                "對方可能已經有接受安全的設定，先問對方的管理員。",
        "weak-own": "  注意：你這邊的這個不安全：{own}。最好改你這邊，不要改對方那邊。",
        "weak-both": "  注意：這不安全：{names}。你這邊的這個也不安全：{own}。"
                     "最好兩邊都用安全的設定，對方可能已經有接受的。",
        "weak-match": "注意：可以連，但這不安全：{own}。"
                      "最好兩邊都用安全的設定，對方可能已經有接受的。",
        "weak-also": "  注意：這不安全：{names}。對方也接受這組安全的設定：{also}。"
                     "如果那組是給你用的，最好把你這邊改成那組。",
        "refused": "  在那之前，對方已經拒絕過你的設定。",
        "unsure": "無法確認：{text}",
        "refuses-everything": "本工具問過的設定，對方全部拒絕。對方可能不認識你的位址"
                              "（請從你自己 VPN 的對外位址執行）、只開放舊版 IKEv1，"
                              "或用了本工具不認識的設定，或少見的 DH 群組。",
        "long-lost": "對方拒絕了每個短的問題，長的那題則沒有回應。對方可能不認識你的位址、"
                     "用了比較少見的設定，或是防火牆丟掉了太長的封包。",
        "unknown-group": "對方要 DH 群組 {detail}，本工具沒辦法試這一種。"
                         "這跟你的 DH 不同，但其他設定也可能不同。",
        "undecided": "對方有回應，但一直沒說接受或拒絕。可能不認得你的位址、不接受你的設定，"
                     "或限制詢問次數，也可能是防火牆丟掉了太長的封包。請從你自己 VPN 的對外位址執行。",
        "went-quiet": "對方一開始有回應，後來就不回了。可能限制詢問次數，或丟掉太大的封包。"
                      "請等兩分鐘再試。如果還是不回，你的位址可能被對方封鎖了，"
                      "請問對方的管理員。",
        "busy": "對方正在防止太多人連線，請晚點再試。",
        "redirected": "對方叫連線的人改連另一台，請改查那一台。",
        "address": "這個名稱有好幾個位址，這次只檢查了這一個。",
        "ppk": "對方也開了後量子預共用金鑰（PPK），而且可能一定要有。請確認兩邊都設了同一把。",
        "assumed": "你沒有寫 PRF，所以用跟雜湊一樣的 {prf}。如果你的設備用別的，"
                   "請加上去，例如 {example}。",
        "hash-as-prf": "{encr} 本身不用雜湊，所以把你寫的雜湊當成 PRF。"
                       "如果你的設備有 PRF 這一欄，請改寫那一欄的值，例如 {example}。",
        "several": "  對方也可能有更接近的設定，只是這個工具沒找到。",
        "unchecked": "  還沒複查：對方接受過一次，之後就沒有清楚回答。你的位址可能被封鎖了，"
                     "或長封包被丟掉。對方也可能有更接近的設定。",
        "ignores": "  對方沒有說「不接受」：你的設定問了三次都不回，"
                   "但每次緊接著問別的，就馬上回答。如果對方限制詢問次數，看起來也可能一樣，"
                   "尤其是你的 VPN 還在不停重連的時候。想更確定的話，請先停掉你的 VPN 兩分鐘再跑一次，"
                   "或問對方的管理員。",
        "stopped": "還沒查完就被你中斷了。",
        "not-refused": "  對方還沒有拒絕過你的設定，所以你的設定也可能是對的。",
        "mine-ignored": "問到你的設定時，對方完全不回；問 {fix} 就會接受。很可能是不接受你的設定，"
                        "但也可能只是剛好在忙，或長封包被防火牆丟掉。請過兩分鐘再試一次確認。",
        "mine-long": "問到你的設定時，對方完全不回；問 {fix} 就會接受。用你的 DH 群組時，問題或回答的封包會比較長，"
                     "所以可能是對方不接受，也可能是防火牆丟掉長封包，再跑一次也分不出來。"
                     "請跟對方的管理員要整組第一階段設定，特別是 DH 群組。",
        "mine-late": "問到你的設定時，對方完全不回；問 {fix} 就會接受。很可能是不接受你的設定。"
                     "但那一題也是重問才有回答，所以對方可能只是比較慢，或路上掉了封包。"
                     "請用 --timeout 把等待時間加長再試（沒寫的話是 2 秒）。",
        "mine-unanswered": "對方接受 {fix}，但問到你的設定時沒有清楚回答，所以你的設定也可能是對的。"
                           "你的位址可能被封鎖了，請等一下再試，或問對方的管理員。",
        "port-denied": "系統不讓你用來源連接埠 {port}。1024 以下的連接埠可能要用 root（sudo）。",
        "port-in-use": "這台電腦的來源連接埠 {port} 已經有程式在用。",
        "silent": "對方沒有回應。可能沒開 VPN、被防火牆擋住，或只支援舊版 IKEv1。"
                  "有些設備不認識你的位址、不接受你的設定，或被問太多次時，也不會回應。"
                  "如果剛剛才跑過，請等兩分鐘再試。",
        "closed": "這個連接埠是關的，或防火牆拒絕你的位址。請從你自己 VPN 的對外位址執行。",
        "unreachable": "連不到這個位址。可能是路上的防火牆或路由器，或這台電腦不放行。",
        "old-version": "對方用舊版 IKEv1 回應。本工具只能查 IKEv2。",
        "no-ikev2": "對方說不跟你用 IKEv2。可能是它只開舊版 IKEv1，也可能是沒有登記你的位址"
                    "（Check Point 會這樣回）。請在對方那邊檢查這兩項，"
                    "並從你自己 VPN 的對外位址執行。",
        "changed": "對方接受過 {fix}，後來同樣的設定又拒絕了。可能是開始拒絕你的位址。"
                   "請等兩分鐘再試，或問對方的管理員。",
        "mine-both": "你的設定，對方一次拒絕、一次接受，所以可能沒問題。請過兩分鐘再試一次。",
        "odd": "對方回了看不懂的內容。",
        "not-found": "找不到這個位址：{address}（{error}）。請只填名稱或 IP 位址，埠號用 --port。",
        "asking": "正在問：{what}",
        "said-yes": "接受", "said-no": "拒絕", "said-nothing": "沒回答", "sent-again": "重送過",
        "everything": "本工具會的全部設定", "mine": "你的設定",
        "common": "常見的設定，DH 群組 {value}",
        "near": "跟你差 {value} 項的設定",
        "near-common": "跟你差 {value} 項的設定，只用常見的",
        "near-strong": "跟你差 {value} 項的設定，只用安全的",
        "check": "複查答案", "mine-again": "再問一次你的設定",
        "waiting": "等 {seconds} 秒，避免造成對方負擔",
        "checked": "已檢查 {address} 連接埠 {port}",
    },
}


def settings_text(settings: dict) -> str:
    parts = [settings["encr"].name]
    if settings["integ"]:
        parts.append(settings["integ"].name)
        if settings["prf"].name != settings["integ"].name:
            parts.append("prf" + settings["prf"].name)
    else:
        parts.append("prf" + settings["prf"].name)
    return "-".join(parts + ["dh" + settings["dh"].name])


def report(mine: dict, verdict: Verdict, lang: str = "en", one_hash=False) -> str:
    """`one_hash`: the user gave one hash for both PRF and integrity."""
    t, fix = TEXT[lang], verdict.fix
    own = ", ".join(f"{t[kind]} {alg.name}" for kind, alg in mine.items() if alg and alg.weak)
    also = settings_text(verdict.also) if verdict.also else ""
    if verdict.result == MATCH:
        warning = [t["weak-also" if also else "weak-match"].format(
            own=own, names=own, also=also).strip()] if own else []
        return "\n".join((t["match"], *warning, t["match2"], t["from"]))
    accepted = settings_text(fix) if fix else ""
    if verdict.result == UNSURE:
        text = t[verdict.reason].format(fix=accepted, detail=verdict.detail)
        if verdict.detail and "{detail}" not in t[verdict.reason]:
            text += f" ({verdict.detail})"
        lines = [t["unsure"].format(text=text)] + [t["refused"]] * verdict.refused
        if not fix:
            return "\n".join(lines)
        if verdict.reason == "stopped" and not verdict.refused:
            lines.append(t["not-refused"])
    else:
        lines = [t["mismatch"]]
    changes = [(t[k], mine[k], fix[k]) for k in differences(mine, fix)]
    if (one_hash and fix["integ"] and fix["prf"].name == fix["integ"].name
            and fix["prf"] != mine["prf"] and fix["integ"] != mine["integ"]):
        changes = [c for c in changes if c[0] not in (t["prf"], t["integ"])]
        changes.append((t["hash"], mine["integ"], fix["integ"]))
    if verdict.result == MISMATCH:
        for kind, old, new in changes:
            lines.append(t["line"].format(kind=kind, mine=old.name if old else t["none"],
                                          other=new.name if new else t["none"]))
    lines.append(t["fix"].format(settings=accepted))
    if verdict.result == MISMATCH and verdict.reason:
        lines.append(t[verdict.reason] + (f" ({verdict.detail})" if verdict.detail else ""))
    if verdict.reason != "unchecked" and len(differences(mine, fix)) > 1:
        lines.append(t["several"])
    weak = [(kind, new) for kind, _, new in changes if new and new.weak]
    weak += [(t[k], alg) for k, alg in fix.items() if alg and alg.weak and alg == mine[k]]
    if weak:
        lines.append(t["weak-also" if also else "weak-both" if own else "weak"].format(
            own=own, also=also, names=", ".join(f"{kind} {new.name}" for kind, new in weak)))
    elif own:
        lines.append(t["weak-own"].format(own=own))
    lines.append(t["from"])
    return "\n".join(lines)


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(64, f"{self.prog}: {message}\n")


def _port(text: str) -> int:
    if not text.isdecimal() or not 1 <= int(text) <= 65535:
        raise argparse.ArgumentTypeError("must be a port number from 1 to 65535")
    return int(text)


def _seconds(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        value = math.nan
    if not 0.1 <= value <= 60:
        raise argparse.ArgumentTypeError("must be from 0.1 to 60 seconds")
    return value


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    locale = next(filter(None, map(os.environ.get, ("LC_ALL", "LC_MESSAGES", "LANG"))), "")
    parser = _Parser(
        prog="ikewhy", description="Find out which IKEv2 setting stops a VPN from connecting.",
        epilog="Exit code: 0 match, 1 mismatch, 2 cannot tell, 64 wrong usage, 70 internal "
               "error, 130 stopped with Ctrl-C. Use it only on gateways that you own or are "
               "allowed to test. Home page: https://github.com/Denny-Lin/ikewhy")
    parser.add_argument("address", help="address of the other VPN gateway")
    parser.add_argument("settings", help="your phase 1 settings, like aes256-sha256-dh14")
    parser.add_argument("--port", type=_port, default=500,
                        help="500 (default) or 4500; the NAT traversal format is used only on 4500")
    parser.add_argument("--source-port", type=_port, default=0, help="send from this port")
    parser.add_argument("--timeout", type=_seconds, default=2.0,
                        help="seconds to wait at the first try (default 2)")
    parser.add_argument("--lang", choices=sorted(TEXT),
                        default="zh" if locale.startswith("zh") else "en")
    parser.add_argument("-v", "--verbose", action="store_true", help="show each question and answer")
    args = parser.parse_args(argv)
    t = TEXT[args.lang]
    try:
        mine = parse_settings(args.settings)
    except SettingsError as error:
        parser.error(str(error))
    if not args.address.strip():
        parser.error("the address is empty")

    def progress(question, value=""):
        if args.verbose:
            print(t["asking"].format(what=t[question].format(value=value)), file=sys.stderr,
                  flush=True)

    def ask(offer, ke_group):
        answer = peer.ask(offer, ke_group)
        if args.verbose:
            said = {ACCEPTED: "said-yes", REFUSED: "said-no", SILENT: "said-nothing"}
            what = [t[said[answer.result]] if answer.result in said else answer.result]
            what += [settings_text(answer.chosen)] if answer.chosen else []
            what += [f"{t['dh']}? {answer.wants_group}"] if answer.wants_group else []
            what += [answer.detail] if answer.detail else []
            what += [t["sent-again"]] if answer.late else []
            print("  " + ", ".join(what), file=sys.stderr, flush=True)
        return answer

    def notice(seconds):
        print(t["waiting"].format(seconds=math.ceil(seconds)), file=sys.stderr, flush=True)

    try:
        peer = Peer(args.address, args.port, args.timeout, source_port=args.source_port,
                    notice=notice)
        verdict = diagnose(mine, ask, progress, peer.rest)
    except (OSError, UnicodeError) as error:
        # A failed name lookup has numbers of its own, which may be the same.
        lookup = isinstance(error, socket.gaierror)
        reason = None if lookup else {errno.EADDRINUSE: "port-in-use", errno.EACCES: "port-denied",
                  errno.EPERM: "port-denied"}.get(getattr(error, "errno", None))
        if reason:
            error = t[reason].format(port=args.source_port)
        elif lookup or isinstance(error, UnicodeError):
            error = t["not-found"].format(address=args.address, error=error)
        print(t["unsure"].format(text=error))
        return 2
    except KeyboardInterrupt:
        return 130
    print(t["checked"].format(address=peer.info[4][0], port=args.port))
    if peer.several:
        print(t["address"])
    no_prf = "prf" not in args.settings.lower()
    one_hash = mine["integ"] is not None and no_prf
    if no_prf and verdict.reason not in (SILENT, CLOSED, UNREACHABLE, OLD_VERSION, NO_IKEV2,
                                           REDIRECTED, BUSY):
        example = {**mine, "prf": next(a for a in PRF if a != mine["prf"])}
        print(t["assumed" if one_hash else "hash-as-prf"].format(
            encr=mine["encr"].name, prf=mine["prf"].name, example=settings_text(example)))
    print(report(mine, verdict, args.lang, one_hash))
    if peer.ppk:
        print(t["ppk"])
    if verdict.reason == "stopped":
        return 130
    return {MATCH: 0, MISMATCH: 1, UNSURE: 2}[verdict.result]


def _run() -> int:
    try:
        return main()
    except Exception as error:  # 1 and 2 are answers, so a crash must not use them
        print(f"ikewhy: internal error: {error!r}", file=sys.stderr)
        return 70


if __name__ == "__main__":
    sys.exit(_run())
