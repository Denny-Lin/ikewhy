# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests with a pretend gateway. Run: python3 -m unittest

The pretend gateway has its own packet code and its own table of numbers, so a wrong
number in the tool is noticed. It does not replace a test against a real VPN server.
"""
import contextlib
import errno
import hashlib
import io
import itertools
import os
import random
import socket
import struct
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

import ikewhy as w

# Numbers from the IANA registry "IKEv2 Parameters", written out by hand on purpose.
ENCR = {"des": (2, 0), "3des": (3, 0), "aes128": (12, 128), "aes192": (12, 192),
        "aes256": (12, 256), "aes128ctr": (13, 128), "aes256ctr": (13, 256),
        "aes128gcm8": (18, 128), "aes256gcm8": (18, 256), "aes128gcm12": (19, 128),
        "aes256gcm12": (19, 256), "aes128gcm16": (20, 128), "aes192gcm16": (20, 192),
        "aes256gcm16": (20, 256), "chacha20poly1305": (28, 0)}
PRF = {"md5": (1, 0), "sha1": (2, 0), "sha256": (5, 0), "sha384": (6, 0), "sha512": (7, 0)}
INTEG = {"md5": (1, 0), "sha1": (2, 0), "sha256": (12, 0), "sha384": (13, 0), "sha512": (14, 0)}
DH_BYTES = {1: 96, 2: 128, 5: 192, 14: 256, 15: 384, 16: 512, 17: 768, 18: 1024,
            19: 64, 20: 96, 21: 132, 24: 256, 31: 32}
KINDS = ("encr", "prf", "integ", "dh")


def policy(text):
    return w.parse_settings(text)


def numbers(settings):
    """Settings as {transform type: (id, key length)}, from the tables above."""
    result = {1: ENCR[settings["encr"].name], 2: PRF[settings["prf"].name],
              4: (int(settings["dh"].name), 0)}
    if settings["integ"]:
        result[3] = INTEG[settings["integ"].name]
    return result


def choose(policies, offer):
    """First policy whose every item is offered inside one single proposal."""
    for want in policies:
        for proposal in offer:
            if all((want[k] in proposal[k]) if proposal.get(k) else want[k] is None
                   for k in KINDS):
                return want
    return None


def accepted(chosen, offer):
    return w.Answer(w.ACCEPTED, chosen, size=w.length(offer, chosen["dh"].id))


def direct(policies):
    """An ask() that skips the network."""
    def ask(offer, group):
        assert any(group == a.id for a in offer[0]["dh"])
        chosen = choose(policies, offer)
        return accepted(chosen, offer) if chosen else w.Answer(w.REFUSED)
    return ask


def loose_direct(policies):
    """Like direct(), for peers that may ignore proposals."""
    def ask(offer, group):
        chosen = choose(policies, [p for p in offer if p["encr"]])
        return accepted(chosen, offer) if chosen else w.Answer(w.REFUSED)
    return ask


def distance(a, b):
    return sum(a[k] != b[k] for k in KINDS)


class KeyExchange(unittest.TestCase):
    def test_modp_groups_are_safe_primes(self):
        def prime(n):
            return all(pow(a, n - 1, n) == 1 for a in (2, 3, 5))
        for group in (1, 2, 5, 14, 15):
            p = w.modp_prime(group)
            self.assertTrue(prime(p) and prime((p - 1) // 2), group)
        for group in (16, 17, 18):
            self.assertEqual(pow(2, w.modp_prime(group) - 1, w.modp_prime(group)), 1, group)

    def test_group_24(self):
        p, g = w._PRIME_24, w._GENERATOR_24
        q = 0x8CF83642A709A097B447997640129DA299B1A47D1EB3750BA308B0FE64F5FBD3  # RFC 5114
        self.assertEqual((p.bit_length(), pow(2, p - 1, p), (p - 1) % q, pow(g, q, p)),
                         (2048, 1, 0, 1))
        self.assertGreater(g, 2)
        value = int.from_bytes(w.public_value(24), "big")
        self.assertEqual(pow(value, q, p), 1)

    def test_curves(self):
        for group, (size, p, b, x, y) in w._ECP.items():
            self.assertEqual((y * y - x**3 + 3 * x - b) % p, 0, group)
            a = w.ec_mul(group, 12345, w.ec_mul(group, 67890, (x, y)))
            self.assertEqual(a, w.ec_mul(group, 12345 * 67890, (x, y)))
            data = w.public_value(group)
            px, py = (int.from_bytes(data[i:i + size], "big") for i in (0, size))
            self.assertEqual((py * py - px**3 + 3 * px - b) % p, 0, group)

    def test_x25519_rfc7748_vector(self):
        k = bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
        u = bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
        self.assertEqual(w.x25519(k, u).hex(),
                         "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")

    def test_sizes(self):
        for group, size in DH_BYTES.items():
            self.assertEqual((len(w.public_value(group)), w.public_size(group)), (size, size))
        self.assertEqual({a.id for a in w.DH}, set(DH_BYTES))


class Numbers(unittest.TestCase):
    def test_tables(self):
        for kind, table in (("encr", ENCR), ("prf", PRF), ("integ", INTEG)):
            self.assertEqual({a.name: (a.id, a.keylen) for a in w.TABLE[kind]}, table)
        self.assertTrue(all(a.name == str(a.id) and not a.keylen for a in w.DH))
        self.assertEqual({a.name for a in w.ENCR if a.aead},
                         {n for n in ENCR if "gcm" in n or "poly" in n})

    def test_whole_request(self):
        key, nonce = w.public_value(31), bytes(range(32))
        offer = w.make_offer(policy("aes256-sha256-x25519"))
        packet = w.build_request(b"INITSPI1", nonce, offer, 31)
        self.assertEqual(packet.hex(), (
            b"INITSPI1".hex() + "00" * 8 + "21202208" "00000000" "000000b0"
            "22000030" "0000002c" "01010004"
            "0300000c" "0100000c" "800e0100" "03000008" "02000005"
            "03000008" "0300000c" "00000008" "0400001f"
            "28000028" "001f0000" + key.hex() + "29000024" + nonce.hex()
            + "29000008" "00004033" + "29000008" "00004036" + "00000008" "0000403d"))


class Settings(unittest.TestCase):
    def test_spellings(self):
        self.assertEqual(policy("aes256-sha256-modp2048"), policy("AES256-SHA256-DH14"))
        self.assertEqual(policy("aes256-sha256-group14"), policy("aes256-sha256-dh14"))
        self.assertIsNone(policy("aes256gcm16-prfsha384-ecp384")["integ"])
        self.assertEqual(policy("aes256gcm-sha384-dh20"), policy("aes256gcm16-prfsha384-ecp384"))
        self.assertEqual(policy("aes256-sha256-prfsha384-dh14")["prf"].name, "sha384")
        for text, plain in (("aes256-sha256-modp2048!", "aes256-sha256-dh14"),
                            ("aes_gcm256-sha2_512-dh19", "aes256gcm16-sha512-dh19"),
                            ("aes_ctr128-sha1;modp1024", "aes128ctr-sha1-dh2"),
                            ("aes256-sha2_256;modp2048", "aes256-sha256-dh14")):
            self.assertEqual(policy(text), policy(plain))

    def test_other_names(self):
        """All of them, by hand: a wrong one would name a wrong setting."""
        self.assertEqual(w.ALIASES, {
            "aes128cbc": "aes128", "aes192cbc": "aes192", "aes256cbc": "aes256",
            "aes128gcm": "aes128gcm16", "aes192gcm": "aes192gcm16", "aes256gcm": "aes256gcm16",
            # strongSwan also gives the length of the check value in bits
            "aes128gcm64": "aes128gcm8", "aes256gcm64": "aes256gcm8",
            "aes128gcm96": "aes128gcm12", "aes256gcm96": "aes256gcm12",
            "aes128gcm128": "aes128gcm16", "aes192gcm128": "aes192gcm16",
            "aes256gcm128": "aes256gcm16", "chacha20": "chacha20poly1305",
            "sha": "sha1", "sha2256": "sha256", "sha2384": "sha384", "sha2512": "sha512",
            "modp768": "1", "modp1024": "2", "modp1536": "5", "modp2048": "14",
            "modp3072": "15", "modp4096": "16", "modp6144": "17", "modp8192": "18",
            "ecp256": "19", "ecp384": "20", "ecp521": "21", "modp2048s256": "24",
            "x25519": "31", "curve25519": "31"})

    def test_weak_ones(self):
        self.assertEqual({(kind, a.name) for kind in w.TABLE for a in w.TABLE[kind] if a.weak}, {
            ("encr", "des"), ("encr", "3des"), ("prf", "md5"), ("prf", "sha1"),
            ("integ", "md5"), ("integ", "sha1"),
            ("dh", "1"), ("dh", "2"), ("dh", "5"), ("dh", "24")})

    def test_wrong(self):
        for text in ("", "aes256", "aes256-dh14", "aes256-sha256-dh99", "aes256-aes128-sha1-dh2",
                     "aes256-prfsha256-dh14", "aes256-sha256-prfdh14", "aes256-sha256-prfaes128",
                     "dhaes256-groupsha256-dhdh14", "aes256gcm16-sha384-prfsha256-dh14",
                     "aes256-sha-1", "aes256-sha256-14", "aes256-sha256-dh14-dh19",
                     "aes256-sha256-dhmodp2048", "aes256-sha256-dh2_0", "aes256-sha256-dh14,dh19", "aes256-gcm-sha384-dh20"):
            with self.assertRaises(w.SettingsError, msg=text):
                w.parse_settings(text)
        with self.assertRaisesRegex(w.SettingsError, "one combination at a time"):
            w.parse_settings("aes256-sha256-dh14,dh19")

    def test_text_round_trip(self):
        for text in ("aes256-sha256-dh14", "aes256gcm16-prfsha384-dh20",
                     "3des-sha1-prfsha256-dh2"):
            self.assertEqual(w.settings_text(policy(text)), text)


class Diagnosis(unittest.TestCase):
    TEXTS = [f"{e}-{h}-dh{d}" for e, h, d in itertools.product(
        ("aes256", "aes128", "3des", "aes256gcm16", "chacha20poly1305"),
        ("sha256", "sha384", "sha1"), ("14", "19", "2"))]
    MORE = TEXTS + [f"{e}-sha256-prfsha384-dh{d}" for e in ("aes256", "aes128")
                    for d in ("14", "19")]

    def test_every_pair_names_exactly_what_differs(self):
        for mine, peer in itertools.product(map(policy, self.TEXTS), repeat=2):
            verdict = w.diagnose(mine, direct([peer]))
            if mine == peer:
                self.assertEqual(verdict.result, w.MATCH)
            else:
                self.assertEqual((verdict.result, verdict.fix), (w.MISMATCH, peer))

    def test_peer_with_several_policies_gives_a_nearest_one(self):
        chance = random.Random(7)
        everything = [policy(t) for t in self.MORE]
        for _ in range(6000):
            mine, *peers = chance.sample(everything, chance.choice((3, 3, 4)))
            verdict = w.diagnose(mine, direct(peers))
            fewest = min(distance(mine, p) for p in peers)
            self.assertEqual(verdict.result, w.MISMATCH)
            self.assertIn(verdict.fix, peers)
            self.assertEqual(distance(mine, verdict.fix), fewest, (mine, peers))

    def test_nearest_examples(self):
        mine = policy("aes256-sha256-dh14")
        for near, far in (("aes128-sha256-dh14", "aes256gcm16-sha256-dh14"),
                          ("aes256-sha256-prfsha384-dh14", "aes256-sha512-dh14"),
                          ("aes128-sha256-dh2", "aes256gcm16-sha256-dh19"),
                          ("aes256-sha256-dh19", "aes128-sha1-dh2")):
            verdict = w.diagnose(mine, direct([policy(far), policy(near)]))
            self.assertEqual(verdict.fix, policy(near))
        both = [policy("aes256-sha256-dh19"), policy("aes128-sha256-dh14")]
        self.assertIn(w.diagnose(mine, direct(both)).fix, both)

    def test_strong_choice_before_weak(self):
        mine = policy("aes256-sha256-dh14")
        weak, strong = policy("aes256-sha256-dh2"), policy("aes256-sha256-dh20")
        self.assertEqual(w.diagnose(mine, direct([weak, strong])).fix, strong)
        for group in ("16", "21", "31"):  # less common ones too
            strong = policy("aes256-sha256-dh" + group)
            self.assertEqual(w.diagnose(mine, direct([weak, strong])).fix, strong)
        self.assertIn("not secure", w.report(mine, w.diagnose(mine, direct([weak]))))

    def test_one_false_answer_never_names_a_wrong_setting(self):
        mine = policy("aes256-sha256-dh14")
        for peers in (["aes256-sha256-dh19"], ["aes128-sha256-dh19"],
                      ["aes128-sha1-dh2", "aes256-sha256-dh19"]):
            peers = [policy(p) for p in peers]
            for result in (w.SILENT, w.CLOSED, w.ACCEPTED, w.REFUSED, w.ODD):
                for bad in range(12):
                    count, honest = itertools.count(), direct(peers)

                    def ask(offer, group):
                        if next(count) == bad:
                            return w.Answer(result, peers[0] if result == w.ACCEPTED else None)
                        return honest(offer, group)
                    verdict = w.diagnose(mine, ask)
                    if verdict.result == w.MISMATCH:
                        self.assertIn(verdict.fix, peers, (result, bad))
                    elif verdict.result == w.MATCH:
                        self.assertEqual((result, bad), (w.ACCEPTED, 1))

    def test_asks_little(self):
        """Some gateways block an address after 20 questions, or even fewer."""
        mine = policy("aes256-sha256-dh14")
        for peers, most in (([], 7), (["aes256-sha256-dh19"], 4), (["aes128-sha256-dh14"], 4),
                            (["aes256-sha256-dh2"], 5), (["aes256-sha384-dh14"], 6),
                            (["aes256-sha1-dh14"], 7), (["aes256gcm16-sha256-dh14"], 6),
                            (["aes128-sha512-dh31"], 9), (["3des-sha1-dh2"], 10)):
            asked = []
            w.diagnose(mine, direct([policy(p) for p in peers]), lambda *q: asked.append(q))
            self.assertLessEqual(len(asked), most, (peers, asked))

    def test_one_false_refusal_still_finds_the_nearest(self):
        mine = policy("aes256-sha256-dh14")
        near, far = policy("aes256-sha256-dh19"), policy("aes128-sha384-dh19")
        for bad in range(1, 4):
            count = itertools.count()

            def ask(offer, group):
                if next(count) == bad:
                    return w.Answer(w.REFUSED)
                return direct([far, near])(offer, group)
            verdict = w.diagnose(mine, ask)
            self.assertTrue(verdict.fix == near or verdict.result == w.UNSURE, bad)

    def test_what_was_learned_is_not_lost(self):
        """Whatever ends the run, and whenever."""
        mine, peer = policy("aes256-sha256-dh14"), policy("aes256-sha256-dh19")
        for limit in range(0, 4):
            for result in (w.SILENT, w.CLOSED, w.UNREACHABLE, w.BUSY, w.ODD, w.ERROR):
                count = itertools.count()

                def ask(offer, group):
                    if next(count) >= limit:
                        return w.Answer(result)
                    return direct([peer])(offer, group)
                verdict = w.diagnose(mine, ask)
                if not limit:
                    self.assertEqual(verdict.reason, w.ODD if result == w.ERROR else result)
                    continue
                # As long as mine was not refused, it may be fine too.
                reason = "mine-unanswered" if limit == 1 else "unchecked"
                self.assertEqual((verdict.result, verdict.fix, verdict.reason),
                                 (w.UNSURE if limit == 1 else w.MISMATCH, peer, reason))
                for lang in w.TEXT:
                    self.assertIn(w.TEXT[lang][reason].format(fix="aes256-sha256-dh19"),
                                  w.report(mine, verdict, lang))

    @staticmethod
    def ignoring(peers, count=None, silent=()):
        """No answer instead of a refusal, and none to the questions in `silent`."""
        def ask(offer, group):
            answer = direct(peers)(offer, group)
            asked = next(count) if count else -1
            return (w.Answer(w.SILENT) if answer.result == w.REFUSED or asked in silent
                    else answer)
        return ask

    def test_peer_that_ignores_what_it_does_not_like(self):
        mine, peer = policy("aes256-sha256-dh14"), policy("aes256-sha256-dh19")
        verdict = w.diagnose(mine, self.ignoring([peer]))
        self.assertEqual((verdict.result, verdict.fix, verdict.reason),
                         (w.MISMATCH, peer, "ignores"))
        for lang in w.TEXT:
            self.assertIn(w.TEXT[lang]["ignores"], w.report(mine, verdict, lang))
            self.assertNotIn(w.TEXT[lang]["several"], w.report(mine, verdict, lang))
        # It went away at the end, so nothing was seen twice.
        for last in (4, 5, 6, 7):
            count = itertools.count(1)
            verdict = w.diagnose(mine, self.ignoring([peer], count, range(last, 99)))
            self.assertEqual((verdict.result, verdict.fix, verdict.reason),
                             (w.UNSURE, peer, "mine-ignored"))
        # A request with my key is longer than any that it accepted, so a firewall may drop it.
        for group, result, reason in (("16", w.MISMATCH, "ignores"), ("17", w.UNSURE, "mine-long"),
                                      ("18", w.UNSURE, "mine-long")):
            self.assertEqual(w.diagnose(policy("aes256-sha256-dh" + group), self.ignoring([peer])),
                             w.Verdict(result, reason, peer))
        # But not if as long a one did come.
        far, near = policy("aes256-sha512-dh14"), policy("aes128-sha256-dh18")
        self.assertEqual(w.diagnose(policy("aes256-sha256-dh18"), self.ignoring([far, near])),
                         w.Verdict(w.MISMATCH, "ignores", near))

    def test_limit_that_hits_only_my_settings(self):
        """One packet in so many seconds: mine come right after an answer, the others after
        a long silence. Without the rest it would look like a peer that ignores mine."""
        mine, other = policy("aes256-sha256-dh14"), policy("aes256-sha256-dh19")
        for every in range(1, 40):
            for peers, wrong in (([other, mine], False), ([other], True)):
                now, free = 0.0, 0.0

                def ask(offer, group):
                    nonlocal now, free
                    answer = direct(peers)(offer, group)
                    for attempt in range(3):
                        now += 0.5
                        if now >= free:
                            free = now + every
                            if answer.result != w.REFUSED:
                                return answer
                        now += 2 * (attempt + 1)
                    return w.Answer(w.SILENT)

                def rest(times):
                    nonlocal now
                    now += w.Peer.REST_SECONDS * times
                verdict = w.diagnose(mine, ask, rest=rest)
                if not wrong:
                    self.assertNotEqual(verdict.result, w.MISMATCH, every)
                elif every < 3:
                    self.assertEqual((verdict.result, verdict.fix), (w.MISMATCH, other), every)

    def test_limit_that_the_real_vpn_uses_up_too(self):
        """Five packets a minute, and the VPN at the same address keeps trying. This can not
        be told from a peer that ignores mine if the rhythms fit, so the report says that
        the VPN should be stopped. But it must stay rare."""
        wrong = 0
        mine, other = policy("aes256-sha256-dh14"), policy("aes256-sha256-dh19")
        for every, phase in itertools.product((4, 10, 20, 40), range(40)):
            now, tokens, seen = 0.0, 1.0, 0.0
            following = phase * every / 40

            def packet():
                """True if the limit lets a packet through now, after those of the VPN."""
                nonlocal tokens, seen, following
                while following <= now:
                    tokens, seen = min(1.0, tokens + (following - seen) / 12), following
                    tokens -= tokens >= 1
                    following += every
                tokens, seen = min(1.0, tokens + (now - seen) / 12), now
                free = tokens >= 1
                tokens -= free
                return free

            def ask(offer, group):
                nonlocal now
                answer = direct([other, mine])(offer, group)
                now += 0.5
                for attempt in range(3):
                    if packet():
                        return w.replace(answer, late=attempt > 0)
                    now += 2 * (attempt + 1) + 0.5
                return w.Answer(w.SILENT)

            def rest(times):
                nonlocal now
                now += w.Peer.REST_SECONDS * times
            verdict = w.diagnose(mine, ask, rest=rest)
            if verdict.result == w.MISMATCH:
                self.assertEqual(verdict.reason, "ignores")
                wrong += 1
        self.assertLessEqual(wrong, 2)  # of 160

    def test_silence_of_a_peer_that_does_refuse(self):
        mine, near = policy("aes256-sha256-dh14"), policy("aes128-sha1-dh19")
        count = itertools.count(1)

        def ask(offer, group):
            return (w.Answer(w.SILENT) if next(count) == 2 or offer == w.make_offer(mine)
                    else direct([near])(offer, group))
        self.assertEqual(w.diagnose(mine, ask), w.Verdict(w.UNSURE, "mine-ignored", near))

    def test_ignored_once_and_refused_later(self):
        mine, other = policy("aes256-sha256-dh14"), policy("aes256-sha256-dh19")
        yes = w.Answer(w.ACCEPTED, other, size=999)
        left = iter([yes, w.Answer(w.SILENT), yes, w.Answer(w.REFUSED), yes])
        self.assertEqual(w.diagnose(mine, lambda offer, group: next(left)),
                         w.Verdict(w.MISMATCH, "", other))

    def test_refused_once_and_silent_later(self):
        mine, other = policy("aes256-sha256-dh14"), policy("aes256-sha256-dh19")
        yes = w.Answer(w.ACCEPTED, other)
        left = iter([yes, w.Answer(w.REFUSED), w.Answer(w.SILENT), yes])
        self.assertEqual(w.diagnose(mine, lambda offer, group: next(left)),
                         w.Verdict(w.MISMATCH, "unchecked", other))

    def test_ignoring_peer_that_was_only_busy(self):
        mine, peer = policy("aes256-sha256-dh14"), policy("aes256-sha256-dh19")
        verdict = w.diagnose(mine, self.ignoring([peer, mine], itertools.count(1), {2}))
        self.assertEqual(verdict, w.Verdict(w.MATCH))
        # The same if mine come back in a longer offer.
        far, asked = policy("aes128-sha1-dh19"), itertools.count(1)
        verdict = w.diagnose(mine, self.ignoring([far, mine], asked, {2}))
        self.assertEqual((verdict.result, next(asked)), (w.MATCH, 5))

    def test_ignoring_peer_that_answers_others_late_too(self):
        """Then it is the line or a limit that loses packets, not a peer that ignores mine."""
        mine, peer = policy("aes256-sha256-dh14"), policy("aes256-sha256-dh19")
        for late, result in ((3, w.UNSURE), (5, w.UNSURE), (7, w.UNSURE),
                             (1, w.MISMATCH)):
            count = itertools.count(1)

            def ask(offer, group):
                return w.replace(self.ignoring([peer])(offer, group), late=next(count) == late)
            verdict = w.diagnose(mine, ask)
            self.assertEqual((verdict.result, verdict.fix), (result, peer))
            self.assertEqual(verdict.reason, "ignores" if late == 1 else "mine-late")

    def test_secure_settings_that_the_peer_accepts_too(self):
        good = policy("aes256gcm16-prfsha384-dh20")
        for mine, other in (("aes256-sha256-dh14", "aes256-sha256-dh2"),
                            ("aes256-sha1-dh2", "aes256-sha1-dh2"),
                            ("aes256-sha1-dh2", "aes128-sha1-dh2")):
            verdict = w.diagnose(policy(mine), direct([good, policy(other)]))
            self.assertEqual((verdict.result == w.MATCH, verdict.also), (mine == other, good))
            for lang, texts in w.TEXT.items():
                text = w.report(policy(mine), verdict, lang)
                self.assertIn(w.settings_text(good), text)
                for advice in ("weak", "weak-both", "weak-match"):
                    self.assertNotIn(texts[advice].split("}")[-1], text)
        for mine, other in (("aes256-sha256-dh14", "aes256-sha256-dh19"),
                            ("aes256-sha256-dh14", "aes256-sha256-dh2")):
            self.assertIsNone(w.diagnose(policy(mine), direct([policy(other)])).also)

    def test_after_a_long_offer_was_lost(self):
        """Nothing longer is asked then, only offers without the rare algorithms, if any."""
        mine, far = policy("aes256-sha256-dh14"), policy("3des-sha1-dh2")
        for limit in (0, 1):
            asked, offers = [], []

            def ask(offer, group):
                if asked[-1][0] == "near-strong":
                    offers.append(offer)
                if asked[-1][0] == "near" or asked[-1][0] == "near-common" and not limit:
                    return w.Answer(w.SILENT)
                return direct([far])(offer, group)
            self.assertEqual(w.diagnose(mine, ask, lambda *q: asked.append(q)).fix, far)
            self.assertEqual(bool(offers), bool(limit))
            self.assertEqual(sum(q[0] == "near" for q in asked), 1)
            for proposal in itertools.chain(*offers):
                for kind, algs in proposal.items():
                    self.assertTrue(all(w.common(a) or a == mine[kind] for a in algs))

    def test_secure_choice_after_a_long_offer_was_lost(self):
        """The first offer got through, but none with every algorithm after it."""
        mine, asked = policy("aes256-sha256-dh14"), []
        weak, strong = policy("aes128-sha256-dh2"), policy("aes128-sha256-dh19")

        def ask(offer, group):
            if asked[-1] == "near":
                return w.Answer(w.SILENT)
            return direct([weak, strong])(offer, group)
        self.assertEqual(w.diagnose(mine, ask, lambda what, *_: asked.append(what)).fix, strong)
        self.assertIn("near-strong", asked)
        self.assertEqual(asked.count("near"), 1)  # no second long one

    def test_ignoring_peer_with_many_policies(self):
        chance = random.Random(3)
        for _ in range(300):
            mine, *peers = [policy(chance.choice(("aes256-sha256", "aes128-sha1", "3des-sha1",
                                                  "aes256-sha512", "aes128gcm16-sha256",
                                                  "aes256gcm16-sha384"))
                                   + "-dh" + chance.choice(("2", "5", "14", "19", "20")))
                            for _ in range(chance.choice((2, 3, 4)))]
            verdict = w.diagnose(mine, self.ignoring(peers))
            if mine in peers:
                self.assertEqual(verdict.result, w.MATCH)
            else:
                self.assertEqual((verdict.result, verdict.reason), (w.MISMATCH, "ignores"))
                self.assertIn(verdict.fix, peers)
                self.assertEqual(distance(mine, verdict.fix),
                                 min(distance(mine, p) for p in peers))

    def test_answers_that_do_not_fit_together(self):
        mine, far = policy("aes256-sha256-dh14"), policy("aes128-sha256-dh19")
        near = policy("aes256-sha256-dh19")
        yes, no = (lambda settings: w.Answer(w.ACCEPTED, settings)), w.Answer(w.REFUSED)
        for name, answers in {
                "my settings only inside a longer offer": [yes(far), no, yes(mine), no, yes(mine)],
                "the answer does not hold": [yes(near), no, no, no],
                "my settings work the second time": [yes(near), no, yes(mine)],
                "silent about mine, then no": [yes(near), w.Answer(w.SILENT), no]}.items():
            left = iter(answers)
            verdict = w.diagnose(mine, lambda offer, group: next(left))
            reason = "mine-both" if name.startswith("my ") else "changed"
            self.assertEqual((verdict.result, verdict.reason), (w.UNSURE, reason), name)
            self.assertEqual((verdict.fix, verdict.refused),
                             (None, False) if name.startswith("my ") else
                             (near, name.startswith("the ")), name)

    def test_never_waits_for_half_open_sessions(self):
        """At most four accepted offers in one run."""
        chance = random.Random(11)
        everything = [policy(t) for t in self.MORE]
        for _ in range(3000):
            mine, *peers = chance.sample(everything, chance.choice((2, 3, 4)))
            accepted, honest = [], direct(peers)

            def ask(offer, group):
                answer = honest(offer, group)
                accepted.extend([1] * (answer.result == w.ACCEPTED))
                return answer
            w.diagnose(mine, ask)
            self.assertLessEqual(len(accepted), w.Peer.HALF_OPEN_LIMIT)

    def test_strong_answer_is_not_lost(self):
        mine = policy("aes256-sha256-dh14")
        weak, strong = policy("aes256-sha256-dh2"), policy("aes256-sha256-dh20")
        count = itertools.count()

        def ask(offer, group):
            return (direct([weak, strong])(offer, group) if next(count) < 3
                    else w.Answer(w.SILENT))
        self.assertEqual(w.diagnose(mine, ask).fix, strong)

    def test_my_own_settings_picked_at_once(self):
        mine, asked = policy("aes256-sha256-dh14"), []
        verdict = w.diagnose(mine, direct([mine]), lambda *q: asked.append(q))
        self.assertEqual((verdict.result, len(asked)), (w.MATCH, 1))

    def test_my_settings_got_lost_once(self):
        """The peer does refuse, so silence was an accident and mine are worth another try."""
        far = policy("aes128-sha256-dh19")
        for lost, group, expected in (
                (1, "14", w.Verdict(w.MISMATCH, "", far)),
                (1, "18", w.Verdict(w.MISMATCH, "", far)),
                (2, "14", w.Verdict(w.UNSURE, "mine-ignored", far))):
            mine = policy("aes256-sha256-dh" + group)
            asked = []

            def ask(offer, group):
                times = sum(question[0].startswith("mine") for question in asked)
                if asked[-1][0].startswith("mine") and times <= lost:
                    return w.Answer(w.SILENT)
                return direct([far])(offer, group)
            self.assertEqual(w.diagnose(mine, ask, lambda *q: asked.append(q)), expected)

    def test_only_a_short_part_of_the_offer_arrived(self):
        """So nothing shows that a request as long as mine gets through."""
        peer = policy("aes128-sha256-dh16")

        def ask(offer, group):
            answer = self.ignoring([peer])(offer, group)
            return w.replace(answer, size=min(answer.size, 900))
        self.assertEqual(w.diagnose(policy("aes256-sha256-dh17"), ask),
                         w.Verdict(w.UNSURE, "mine-long", peer))

    def test_long_answer_may_be_lost(self):
        """A peer may list many certificate authorities, so its answer is what is too long."""
        mine, peer = policy("aes256-sha256-dh16"), policy("aes256-sha256-dh19")
        for extra, reason in ((200, "ignores"), (1160, "mine-long")):
            def ask(offer, group):
                return w.replace(self.ignoring([peer])(offer, group), extra=extra)
            self.assertEqual(w.diagnose(mine, ask).reason, reason)

    def test_long_answer_that_got_through_is_no_excuse(self):
        mine, peer = policy("aes256-sha256-dh15"), policy("aes256-sha256-dh16")

        def ask(offer, group):
            return w.replace(self.ignoring([peer])(offer, group), extra=1160)
        self.assertEqual(w.diagnose(mine, ask).reason, "ignores")

    def test_answer_with_an_integrity_setting_is_longer(self):
        """AES-GCM has none, so the answer to it is shorter than the one to mine."""
        mine = policy("aes256-sha256-dh16")
        size = w.SAFE_PACKET - w.public_size(16)
        for peer, extra, reason in (("aes256gcm16-sha256-dh19", size - 8, "ignores"),
                                    ("aes256gcm16-sha256-dh19", size - 7, "mine-long"),
                                    ("aes256-sha256-dh19", size, "ignores"),
                                    ("aes256-sha256-dh19", size + 1, "mine-long")):
            def ask(offer, group):
                return w.replace(self.ignoring([policy(peer)])(offer, group), extra=extra)
            self.assertEqual(w.diagnose(mine, ask).reason, reason, (peer, extra))

    def test_refused_only_at_the_second_try(self):
        mine, peer = policy("aes256-sha256-dh14"), policy("aes256-sha256-dh19")
        yes = w.Answer(w.ACCEPTED, chosen=peer, size=1000)
        start = [yes, w.Answer(w.SILENT), yes, w.Answer(w.REFUSED)]
        for last, result, reason in ((KeyboardInterrupt(), w.UNSURE, "stopped"),
                                     (w.Answer(w.SILENT), w.MISMATCH, "unchecked")):
            answers = iter([*start, last])

            def ask(offer, group):
                answer = next(answers)
                if isinstance(answer, KeyboardInterrupt):
                    raise answer
                return answer
            verdict = w.diagnose(mine, ask)
            self.assertEqual((verdict.result, verdict.reason), (result, reason))
            for lang, texts in w.TEXT.items():
                self.assertNotIn(texts["not-refused"], w.report(mine, verdict, lang))

    def test_stopped_before_mine_were_answered(self):
        mine, peer = policy("aes256-sha256-dh14"), policy("aes256-sha256-dh19")
        for lang, texts in w.TEXT.items():
            for refused in (False, True):
                text = w.report(mine, w.Verdict(w.UNSURE, "stopped", peer, refused=refused), lang)
                self.assertEqual(texts["not-refused"] in text, not refused)
                self.assertEqual(texts["refused"] in text, refused)

    def test_strange_first_answer(self):
        """Mine are still worth a question then."""
        mine = policy("aes256-sha256-dh14")
        for first in (w.ODD, w.ERROR):
            for peers, reason in (([mine], ""), ([], w.ODD)):
                answers = itertools.chain([w.Answer(first, detail="28")], itertools.repeat(None))

                def ask(offer, group):
                    return next(answers) or direct(peers)(offer, group)
                verdict = w.diagnose(mine, ask)
                self.assertEqual(verdict.result, w.MATCH if peers else w.UNSURE)
                if first == w.ODD:
                    self.assertEqual((verdict.reason, verdict.detail), (reason, "28" * (not peers)))
                    self.assertEqual(verdict.refused, not peers)

    def test_strange_first_answer_and_then_silence(self):
        """It did answer, so do not say that nobody is there."""
        for then in (w.SILENT, w.CLOSED):
            answers = itertools.chain([w.Answer(w.ODD)], itertools.repeat(w.Answer(then)))
            verdict = w.diagnose(policy("aes256-sha256-dh14"), lambda offer, group: next(answers))
            self.assertEqual(verdict, w.Verdict(w.UNSURE, "undecided"))

    def test_stops_after_the_short_offer_was_lost_too(self):
        mine, far, asked = policy("aes256-sha256-dh14"), policy("aes128-sha512-dh19"), []

        def ask(offer, group):
            return (w.Answer(w.SILENT) if asked[-1][0].startswith("near")
                    else direct([far])(offer, group))
        self.assertEqual(w.diagnose(mine, ask, lambda *q: asked.append(q)),
                         w.Verdict(w.MISMATCH, "", far))
        self.assertEqual([q[0] for q in asked if q[0].startswith("near")], ["near", "near-common"])

    def test_closer_policy_is_said_once(self):
        mine, far = policy("aes256-sha256-dh14"), policy("aes128-sha1-dh19")
        for lang, texts in w.TEXT.items():
            for reason in ("", "unchecked"):
                text = w.report(mine, w.Verdict(w.MISMATCH, reason, far), lang)
                self.assertEqual(texts["several"] in text, not reason)

    def test_lost_long_offer(self):
        for wants, reason in ((0, "long-lost"), (22, "unknown-group")):
            def ask(offer, group):
                return (w.Answer(w.SILENT) if len(offer[0]["dh"]) > 1
                        else w.Answer(w.REFUSED, wants_group=wants))
            self.assertEqual(w.diagnose(policy("aes256-sha256-dh14"), ask).reason, reason)

    def test_peer_that_throws_away_offers_with_a_rare_algorithm(self):
        mine = policy("aes256-sha256-dh14")
        near, far = policy("aes128-sha256-dh14"), policy("aes256gcm16-sha384-dh19")
        for rare in ("aes256ctr", "des", "aes192"):
            def ask(offer, group):
                kept = [p for p in offer if all(a.name != rare for a in p["encr"])]
                return loose_direct([far, near])(kept, group)
            self.assertEqual(w.diagnose(mine, ask).fix, near, rare)

    def test_report_text(self):
        mine = policy("aes256-sha256-dh14")
        crossing = w.Verdict(w.MISMATCH, fix=policy("aes128gcm16-sha256-dh14"))
        weak = w.Verdict(w.MISMATCH, fix=policy("aes256-sha256-dh2"))
        self.assertEqual(w.report(mine, crossing, "en").splitlines()[:5], [
            "MISMATCH: this is most likely what is wrong:",
            "  Encryption: you have aes256, the peer accepts aes128gcm16",
            "  Integrity (hash): you have sha256, the peer accepts none "
            "(built into the encryption)",
            "  Settings that the peer accepted: aes128gcm16-prfsha256-dh14",
            "  The peer may also have a closer policy "
            "that this tool could not find."])
        self.assertNotIn("Warning", w.report(mine, crossing, "en"))
        self.assertEqual(w.report(mine, weak, "en").splitlines()[1:4], [
            "  DH group: you have 14, the peer accepts 2",
            "  Settings that the peer accepted: aes256-sha256-dh2",
            "  Warning: not secure: DH group 2. Better change the peer than your side. It may "
            "accept secure settings already, so ask its administrator first."])
        both = w.report(policy("aes256-sha256-dh2"), w.Verdict(
            w.MISMATCH, fix=policy("aes256-sha256-dh5")))
        self.assertIn("not secure: DH group 5. On your side this is not secure: DH group 2.", both)
        self.assertEqual(w.report(mine, crossing, "zh").splitlines()[1:4], [
            "  加密：你是 aes256，對方接受 aes128gcm16",
            "  防竄改（雜湊）：你是 sha256，對方接受 「不用雜湊」（加密本身已包含）",
            "  對方已接受的設定：aes128gcm16-prfsha256-dh14"])
        self.assertEqual(w.report(mine, weak, "zh").splitlines()[1:4], [
            "  DH 群組：你是 14，對方接受 2", "  對方已接受的設定：aes256-sha256-dh2",
            "  注意：這不安全：DH 群組 2。最好改對方那邊，不要改你這邊。"
            "對方可能已經有接受安全的設定，先問對方的管理員。"])
        self.assertIn("  注意：你這邊的這個不安全：DH 群組 2。最好改你這邊，不要改對方那邊。", w.report(
            policy("aes256-sha256-dh2"), w.Verdict(w.MISMATCH, fix=mine), "zh"))
        self.assertIn("  注意：這不安全：DH 群組 2。對方也接受這組安全的設定：aes256-sha256-dh19。", w.report(
            mine, w.Verdict(w.MISMATCH, fix=policy("aes256-sha256-dh2"),
                            also=policy("aes256-sha256-dh19")), "zh"))

    def test_unsure_says_each_thing_once(self):
        mine, fix = policy("aes256-sha256-dh14"), policy("aes256-sha256-dh19")
        for lang, t in w.TEXT.items():
            text = w.report(mine, w.Verdict(w.UNSURE, "unknown-group", detail="77"), lang)
            self.assertEqual(text.count("77"), 1)
            for reason in ("stopped", "mine-late", "mine-ignored"):
                text = w.report(mine, w.Verdict(w.UNSURE, reason, fix), lang)
                self.assertEqual(t["not-refused"] in text, reason == "stopped")

    def test_report_when_one_hash_was_given(self):
        mine = policy("aes256-sha256-dh14")
        for peer, lines in (
                ("aes256gcm16-prfsha384-dh14", ["  Encryption: you have aes256, the peer accepts "
                                                "aes256gcm16",
                                                "  PRF (hash for keys): you have sha256, the peer "
                                                "accepts sha384",
                                                "  Integrity (hash): you have sha256, the peer "
                                                "accepts none (built into the encryption)"]),
                ("aes256-sha1-prfsha384-dh14", ["  PRF (hash for keys): you have sha256, the peer "
                                                "accepts sha384",
                                                "  Integrity (hash): you have sha256, the peer "
                                                "accepts sha1"]),
                ("aes256-sha256-dh19", ["  DH group: you have 14, the peer accepts 19"]),
                ("aes128-sha256-dh14", ["  Encryption: you have aes256, the peer accepts "
                                        "aes128"]),
                ("aes256-sha256-prfsha384-dh14", ["  PRF (hash for keys): you have sha256, the "
                                                  "peer accepts sha384"]),
                ("aes256-sha1-prfsha256-dh14", ["  Integrity (hash): you have sha256, the peer "
                                                "accepts sha1"]),
                ("aes256-sha384-dh14", ["  Hash: you have sha256, the peer accepts sha384"])):
            text = w.report(mine, w.Verdict(w.MISMATCH, "", policy(peer)), one_hash=True)
            self.assertEqual([x for x in text.splitlines() if "you have" in x], lines)

    def test_unsure_with_settings_also_warns(self):
        mine, old = policy("aes256-sha256-dh14"), policy("3des-sha1-dh2")
        for lang, t in w.TEXT.items():
            for reason in ("mine-ignored", "mine-unanswered", "stopped"):
                text = w.report(mine, w.Verdict(w.UNSURE, reason, old), lang, one_hash=True)
                self.assertTrue(text.startswith(t["unsure"].format(text="")))
                self.assertNotIn(t["mismatch"], text)
                self.assertIn(t["fix"].format(settings="3des-sha1-dh2"), text)
                self.assertIn(t["several"], text)
                self.assertIn(t["weak"].split("{")[0], text)
                self.assertIn(t["from"], text)
                near = w.Verdict(w.UNSURE, reason, policy("aes256-sha256-dh19"))
                self.assertNotIn(t["several"], w.report(mine, near, lang))
                self.assertNotIn(t["weak"].split("{")[0], w.report(mine, near, lang))
        # Making the peer like mine would move it from group 5 to 2, and to SHA-1 below.
        self.assertIn("not secure: Encryption 3des, DH group 5. On your side this is not secure: "
                      "DH group 2. Better use secure", w.report(policy("aes256-sha256-dh2"),
                      w.Verdict(w.MISMATCH, "", policy("3des-sha256-dh5"))))
        self.assertIn("On your side this is not secure: PRF (hash for keys) sha1, Integrity "
                      "(hash) sha1, DH group 2.", w.report(policy("aes256-sha1-dh2"),
                      w.Verdict(w.MISMATCH, "", policy("3des-sha1-dh14"))))

    def test_weak_settings_that_both_sides_have(self):
        text = w.report(policy("3des-sha256-dh2"),
                        w.Verdict(w.MISMATCH, "", policy("3des-sha256-dh14")))
        self.assertIn("not secure: Encryption 3des. On your side this is not secure: "
                      "Encryption 3des, DH group 2.", text)

    def test_only_mine_are_not_secure(self):
        """Do not ask the peer to add group 2."""
        new = w.Verdict(w.MISMATCH, "", policy("aes256-sha256-dh14"))
        for lang, t in w.TEXT.items():
            line = t["weak-own"].format(own=f"{t['encr']} 3des, {t['dh']} 2")
            self.assertIn(line, w.report(policy("3des-sha256-dh2"), new, lang))
            self.assertNotIn(t["weak-own"].split("{")[0],
                             w.report(policy("aes256-sha256-dh19"), new, lang))
            self.assertNotIn(t["weak-own"].split("{")[0], w.report(
                policy("aes256-sha256-dh2"),
                w.Verdict(w.MISMATCH, "", policy("aes256-sha256-dh5")), lang))

    def test_match_that_is_not_secure(self):
        old, new = policy("3des-sha256-dh2"), policy("aes256-sha256-dh14")
        for lang, t in w.TEXT.items():
            line = t["weak-match"].format(own=f"{t['encr']} 3des, {t['dh']} 2")
            self.assertIn(line, w.report(old, w.Verdict(w.MATCH), lang))
            self.assertNotIn(t["weak-match"].split("{")[0],
                             w.report(new, w.Verdict(w.MATCH), lang))

    def test_refused_before_the_end(self):
        """It refuses everything and mine, and then blocks me."""
        mine = policy("aes256-sha256-dh14")
        for end in (w.Answer(w.SILENT), KeyboardInterrupt()):
            for limit, known in ((1, False), (2, True), (3, True)):
                left = iter([w.Answer(w.REFUSED)] * limit + [end])

                def ask(offer, group):
                    answer = next(left)
                    if isinstance(answer, BaseException):
                        raise answer
                    return answer
                verdict = w.diagnose(mine, ask)
                self.assertEqual((verdict.result, verdict.refused), (w.UNSURE, known))
                for lang, t in w.TEXT.items():
                    self.assertEqual(t["refused"] in w.report(mine, verdict, lang), known)

    def test_stopped_by_the_user(self):
        mine, peer = policy("aes256-sha256-dh14"), policy("aes256-sha256-dh19")
        for limit in (0, 1, 2, 3):
            count = itertools.count()

            def ask(offer, group):
                if next(count) == limit:
                    raise KeyboardInterrupt
                return direct([peer])(offer, group)
            verdict = w.diagnose(mine, ask)
            self.assertEqual((verdict.result, verdict.reason, verdict.fix),
                             (w.UNSURE, "stopped", peer if limit else None))

    def test_common_ones_after_a_lost_or_failed_offer(self):
        """Long offers get lost, and short ones may get an error."""
        mine, far = policy("aes256-sha256-dh14"), policy("aes128-sha1-dh14")
        near, honest = policy("aes256-sha256-dh19"), direct([far, policy("aes256-sha256-dh19")])

        def ask(offer, group):
            size = sum(len(p[k]) for p in offer for k in KINDS if p.get(k))
            if size > 40:
                return w.Answer(w.SILENT)
            return honest(offer, group)
        self.assertEqual(w.diagnose(mine, ask).fix, near)

        def picky(offer, group):
            if len(offer) > 1 and group == 14:
                return w.Answer(w.ERROR)
            return direct([near])(offer, group) if group == 19 and len(
                offer[0]["dh"]) == 1 else w.Answer(w.REFUSED)
        self.assertEqual(w.diagnose(mine, picky).fix, near)

    def test_one_hash_is_one_line(self):
        mine = policy("aes256-sha256-dh14")
        verdict = w.Verdict(w.MISMATCH, fix=policy("aes256-sha1-dh14"))
        self.assertEqual(w.report(mine, verdict, "en", one_hash=True).splitlines()[1:5], [
            "  Hash: you have sha256, the peer accepts sha1",
            "  Settings that the peer accepted: aes256-sha1-dh14",
            w.TEXT["en"]["several"],  # PRF and integrity: two settings
            "  Warning: not secure: Hash sha1. Better change the peer than your side. It may "
            "accept secure settings already, so ask its administrator first."])
        self.assertIn("PRF (hash for keys): you have sha256", w.report(mine, verdict, "en"))
        prf_only = w.Verdict(w.MISMATCH, fix=policy("aes256-sha256-prfsha384-dh14"))
        self.assertIn("PRF (hash for keys): you have sha256, the peer accepts sha384",
                      w.report(mine, prf_only, "en", one_hash=True))

    def test_every_text_can_be_shown(self):
        mine = policy("aes256-sha256-dh14")
        self.assertEqual(w.TEXT["en"].keys(), w.TEXT["zh"].keys())
        for lang in w.TEXT:
            for reason in ("silent", "closed", "old-version", "no-ikev2", "odd", "changed",
                           "refuses-everything", "unknown-group", "undecided", "went-quiet",
                           "busy",
                           "redirected", "long-lost", "unreachable"):
                text = w.report(mine, w.Verdict(w.UNSURE, reason, detail="28"), lang)
                self.assertIn("28", text)
                self.assertNotIn("{", text)
            verdict = w.diagnose(mine, direct([policy("aes256-sha256-dh19")]))
            for text in (w.report(mine, verdict, lang), w.report(mine, w.Verdict(w.MATCH), lang)):
                self.assertIn(w.TEXT[lang]["from"], text)


def part(following, body):
    return struct.pack("!BBH", following, 0, 4 + len(body)) + body


class Gateway:
    """A pretend gateway on a real UDP socket. It answers like RFC 7296 says, unless
    `change` alters the acceptance: a function of a dict with the parts of the reply."""

    def __init__(self, policies, cookie=False, drop=0, stop=None, largest=65535, raw=None,
                 marker=b"", wants=0, change=None, family=socket.AF_INET, strict_group=False,
                 copies=1, ppk=None, mute=False, bare=False):
        self.policies, self.cookie, self.drop, self.stop = policies, cookie, drop, stop
        self.largest, self.raw, self.marker = largest, raw, marker
        self.wants, self.change, self.ppk = wants, change, ppk
        self.strict_group, self.copies, self.mute = strict_group, copies, mute
        self.bare = bare  # leaves the marker out of answers that only notify
        self.sources, self.spis = [], []
        self.seen, self.errors = 0, []
        self.sock = socket.socket(family, socket.SOCK_DGRAM)
        self.sock.bind(("::1" if family == socket.AF_INET6 else "127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def close(self):
        with contextlib.suppress(OSError):
            self.sock.sendto(b"stop", self.sock.getsockname())
        self.thread.join(2)
        self.sock.close()

    def run(self):
        while True:
            try:
                data, source = self.sock.recvfrom(65535)
            except ConnectionResetError:  # Windows says so if an earlier answer found nobody
                continue
            if data == b"stop":
                return
            self.seen += 1
            self.source = source
            self.sources.append(source[1])
            self.spis.append(data[len(self.marker):][:8])
            if (self.seen <= self.drop or len(data) > self.largest
                    or self.stop is not None and self.seen > self.stop):
                continue
            try:
                assert data.startswith(self.marker)
                answer = self.answer(data[len(self.marker):])
            except Exception as error:
                self.errors.append(repr(error))
                continue
            marker = b"" if self.bare and answer and answer[16] == 41 else self.marker
            for _ in range(self.copies if answer else 0):
                self.sock.sendto(marker + answer, source)

    @staticmethod
    def message(spi, first, body, own=bytes(8), version=0x20):
        return spi + own + struct.pack("!BBBBII", first, version, 34, 0x20, 0,
                                       28 + len(body)) + body

    def notify(self, spi, ntype, data=b""):
        return self.message(spi, 41, part(0, struct.pack("!BBH", 0, 0, ntype) + data))

    def answer(self, data):
        spi, kind = data[:8], data[16]
        assert data[8:16] == bytes(8) and data[17:20] == b"\x20\x22\x08"
        assert struct.unpack("!II", data[20:28]) == (0, len(data))
        if self.raw:
            return self.raw(spi)
        parts, notes, pos = {}, [], 28
        while kind:
            size = struct.unpack("!H", data[pos + 2:pos + 4])[0]
            parts[kind] = data[pos + 4:pos + size]
            if kind == 41:
                notes.append(parts[41])
            kind, pos = data[pos], pos + size
        assert pos == len(data) and 16 <= len(parts[40]) <= 256
        if self.cookie:
            right = hashlib.sha256(spi + parts[40] + repr(self.source).encode()).digest()
            if not any(n[:4] == b"\0\0\x40\x06" for n in notes):
                return self.notify(spi, 16390, right)
            if notes[0] != b"\0\0\x40\x06" + right or data[16] != 41:
                return None  # a wrong cookie gets no answer
        if self.ppk == 16435 and b"\0\0\x40\x33" not in notes:
            return self.notify(spi, 14)  # RFC 8784, section 3
        if self.ppk == 16445 and not {b"\0\0\x40\x36", b"\0\0\x40\x3d"} <= set(notes):
            return self.notify(spi, 14)  # RFC 9867
        group = struct.unpack("!H", parts[34][:2])[0]
        assert len(parts[34]) == 4 + DH_BYTES[group]
        if self.wants:
            return self.notify(spi, 17, struct.pack("!H", self.wants))
        assert any((4, (group, 0)) in offered for _, offered in self.read_offer(parts[33]))
        for want in map(numbers, self.policies):
            for number, offered in self.read_offer(parts[33]):
                if ({t for t, _ in offered} == set(want)
                        and all(item in offered for item in want.items())):
                    if group != want[4][0] and self.strict_group:
                        continue
                    if group != want[4][0]:
                        return self.notify(spi, 17, struct.pack("!H", want[4][0]))
                    return self.accept(spi, number, want)
        return None if self.mute else self.notify(spi, 14)

    def accept(self, spi, number, want):
        r = {"spi": b"RESPONSE", "protocol": 1, "number": number, "want": dict(want),
             "group": want[4][0], "key": bytes(DH_BYTES[want[4][0]]), "nonce": bytes(32),
             "notify": getattr(self, "ppk", None), "tail": b"", "skip": ()}
        if self.change:
            self.change(r)
        items = sorted(r["want"].items())
        body = b""
        for i, (ttype, (tid, keylen)) in enumerate(items):
            attr = b"\x80\x0e" + struct.pack("!H", keylen) if keylen else b""
            body += struct.pack("!BBHBBH", 3 if i + 1 < len(items) else 0, 0, 8 + len(attr),
                                ttype, 0, tid) + attr
        sa = struct.pack("!BBHBBBB", 0, 0, 8 + len(body), r["number"], r["protocol"], 0,
                         len(items)) + body
        chain = [(33, sa), (34, struct.pack("!HH", r["group"], 0) + r["key"]), (40, r["nonce"])]
        if r["notify"]:
            chain.append((41, struct.pack("!BBH", 0, 0, r["notify"])))
        chain = [c for c in chain if c[0] not in r["skip"]]
        out = b"".join(part(chain[i + 1][0] if i + 1 < len(chain) else 0, c)
                       for i, (_, c) in enumerate(chain))
        return self.message(spi, chain[0][0], out + r["tail"], own=r["spi"])

    @staticmethod
    def read_offer(body):
        offer, pos = [], 0
        while pos < len(body):
            more, _, size, number, protocol, spi_size, count = struct.unpack(
                "!BBHBBBB", body[pos:pos + 8])
            assert (protocol, spi_size, number) == (1, 0, len(offer) + 1)
            assert more == (0 if pos + size == len(body) else 2)
            items, at = [], pos + 8
            for i in range(count):
                last, _, length, ttype, _, tid = struct.unpack("!BBHBBH", body[at:at + 8])
                assert last == (0 if i == count - 1 else 3) and length in (8, 12)
                keylen = 0
                if length == 12:
                    assert body[at + 8:at + 10] == b"\x80\x0e"
                    keylen = struct.unpack("!H", body[at + 10:at + 12])[0]
                items.append((ttype, (tid, keylen)))
                at += length
            assert at == pos + size and len(set(items)) == len(items)
            kinds = {ttype for ttype, _ in items}
            combined = {tid in (18, 19, 20, 28) for ttype, (tid, _) in items if ttype == 1}
            assert len(combined) == 1  # RFC 7296, section 3.3: never both sorts together
            assert kinds == ({1, 2, 4} if combined == {True} else {1, 2, 3, 4})
            offer.append((number, items))
            pos += size
        return offer


class Network(unittest.TestCase):
    MINE = "aes256-sha256-dh14"

    def check(self, mine_text, gateway, timeout=0.08):
        self.addCleanup(gateway.close)
        host = "::1" if gateway.sock.family == socket.AF_INET6 else "127.0.0.1"
        peer = w.Peer(host, gateway.port, timeout=timeout, pace=0)
        peer.marker, peer.HALF_OPEN_SECONDS = gateway.marker, 0
        verdict = w.diagnose(policy(mine_text), peer.ask)  # no rest: it has no limit
        self.assertEqual(gateway.errors, [])
        return verdict

    def test_peer_that_never_refuses(self):
        """FortiGate does that. With DH 18 the offer is split, and the peer likes one part."""
        for peer in ("des-sha256-dh18", "aes256gcm16-prfsha384-dh18", "aes128-sha1-dh14",
                     "aes256-sha256-dh16"):
            verdict = self.check(self.MINE, Gateway([policy(peer)], mute=True))
            self.assertEqual((verdict.result, verdict.fix, verdict.reason),
                             (w.MISMATCH, policy(peer), "ignores"))
        self.assertEqual(self.check(self.MINE, Gateway([], mute=True)).reason, "silent")

    def test_peer_that_calls_unknown_ciphers_a_syntax_error(self):
        """MikroTik does that if every proposal has only combined-mode ciphers."""
        class Router(Gateway):
            def answer(self, data):
                reply = super().answer(data)
                size = struct.unpack("!H", data[30:32])[0]
                kinds = {tid for _, items in self.read_offer(data[32:28 + size])
                         for ttype, (tid, _) in items if ttype == 1}
                return self.notify(data[:8], 7) if kinds <= {18, 19, 20, 28} else reply
        for mine, peer in (("aes256gcm16-sha256-dh14", "aes256-sha256-dh14"),
                           ("aes256-sha256-dh14", "aes256-sha256-dh18"),
                           ("aes256gcm16-sha384-dh20", "3des-sha1-dh2")):
            verdict = self.check(mine, Router([policy(peer)]))
            self.assertEqual((verdict.result, verdict.fix, verdict.reason),
                             (w.MISMATCH, policy(peer), ""))

    def test_group_that_was_asked_for_before_the_key_got_lost(self):
        gateway = Gateway([policy("aes256-sha256-dh16")], largest=1000)
        self.assertEqual(self.check(self.MINE, gateway).fix, policy("aes256-sha256-dh16"))

    def test_shorter_offers_after_a_long_one_was_lost(self):
        near = policy("aes128-sha256-dh19")
        gateway = Gateway([policy("3des-sha1-dh2"), near], largest=1000)
        self.assertEqual(self.check(self.MINE, gateway).fix, near)

    def test_packet_that_is_too_long_for_the_way(self):
        """Linux reports that once. Short questions may still get through."""
        class Narrow(socket.socket):
            def send(self, data, *flags):
                if len(data) > 600:
                    raise OSError(errno.EMSGSIZE, "Message too long")
                return super().send(data, *flags)
            sendall = send
        gateway = Gateway([policy("aes256-sha256-dh19")])
        with mock.patch.object(w.socket, "socket", Narrow):
            self.assertEqual(self.check(self.MINE, gateway).fix, policy("aes256-sha256-dh19"))

    def test_silence_about_one_part_of_a_split_offer(self):
        """A later refusal of the other part does not say that the first was refused."""
        parts = [w.Answer(w.SILENT), w.Answer(w.REFUSED)]

        def one(peer, offer, group, left):
            if len(parts) == 2:
                left.append((offer, group))
            return parts.pop(0)
        with mock.patch.object(w.Peer, "_ask_one", one):
            answer = w.Peer("127.0.0.1").ask(w.make_offer(policy(self.MINE)), 14)
        self.assertEqual(answer, w.Answer(w.SILENT, wants_group=14, replied=True))

    def test_wrong_items(self):
        for peer_text in ("aes256-sha256-dh19", "aes256-sha1-dh14", "aes128gcm16-sha256-dh14",
                          "aes128-sha384-dh31", "3des-md5-dh2", "aes256-sha256-dh18",
                          "chacha20poly1305-sha512-dh21"):
            for options in ({}, {"cookie": True}, {"marker": bytes(4)}, {"copies": 2},
                            {"cookie": True, "copies": 3}, {"largest": 1452},
                            {"strict_group": True}):
                verdict = self.check(self.MINE, Gateway([policy(peer_text)], **options))
                if options.get("strict_group") and verdict.result == w.UNSURE:
                    # A peer that breaks the RFC and uses something rare: no answer is fine.
                    self.assertFalse(all(w.common(a) for a in policy(peer_text).values() if a))
                    continue
                self.assertEqual(verdict.fix, policy(peer_text), (peer_text, options))

    def test_every_algorithm_is_understood(self):
        for encr in ENCR:
            for hash_ in ("sha256", "md5"):
                text = f"{encr}-{hash_}-dh19"
                self.assertEqual(self.check(text, Gateway([policy(text)])).result, w.MATCH, text)

    def test_peer_that_refuses_a_key_of_another_group(self):
        """RFC 7296 wants INVALID_KE_PAYLOAD here, but not every peer may do that."""
        near, far = policy("aes256-sha256-dh2"), policy("aes128-sha384-dh19")
        self.assertEqual(self.check(self.MINE, Gateway([near], strict_group=True)).fix, near)
        verdict = self.check(self.MINE, Gateway([near, far], strict_group=True))
        self.assertEqual(verdict.fix, far)  # not the nearest, and the report says so
        self.assertIn("a closer policy", w.report(policy(self.MINE), verdict))
        several = policy("aes128-sha384-dh14")  # the same DH group, so it can be found
        gateway = Gateway([several], strict_group=True)
        self.assertEqual(self.check(self.MINE, gateway).fix, several)

    def test_peer_that_looks_at_the_key_first(self):
        """It asks for its own group even if that was not offered."""
        for wanted, peer, longest, result in (
                (22, "aes128-sha256-dh14", 9999, "aes128-sha256-dh14"),
                (21, "aes128-sha256-dh21", 600, "aes128-sha256-dh21"),
                (22, "aes256-sha256-dh24", 9999, None)):
            class KeyFirst(Gateway):
                def answer(self, data):
                    kind, pos = data[16], 28
                    while kind != 34:
                        kind, pos = data[pos], pos + struct.unpack("!H", data[pos + 2:pos + 4])[0]
                    group = struct.unpack("!H", data[pos + 4:pos + 6])[0]
                    if group not in (wanted, int(peer[-2:])):
                        return self.notify(data[:8], 17, struct.pack("!H", wanted))
                    return super().answer(data)
            gateway = KeyFirst([policy(peer)] if result else [], largest=longest)
            verdict = self.check("aes256-sha256-dh14" if wanted != 22 or result
                                 else "aes256-sha256-dh2", gateway)
            if result:
                self.assertEqual(verdict.fix, policy(result), (wanted, verdict))
            else:
                self.assertEqual(verdict.reason, "unknown-group")
                self.assertEqual(gateway.seen, 3)

    def test_several_policies_over_the_network(self):
        chance = random.Random(5)
        texts = [f"{e}-{h}-dh{d}" for e, h, d in itertools.product(
            ("aes256", "aes128", "aes256gcm16", "3des"), ("sha256", "sha384", "sha1"),
            ("2", "14", "18", "19", "20"))]
        for _ in range(150):
            mine, *peers = map(policy, chance.sample(texts, chance.choice((2, 3, 4))))
            gateway = Gateway(peers, cookie=chance.random() < 0.3, largest=1452)
            verdict = self.check(w.settings_text(mine), gateway)
            self.assertEqual(verdict.reason, "")
            self.assertIn(verdict.fix, peers)
            self.assertEqual(distance(mine, verdict.fix), min(distance(mine, p) for p in peers))
            gateway.close()

    def test_my_own_rare_algorithm_stays_in_short_offers(self):
        """The peer refuses long offers and keys of another group."""
        near = policy("aes192-sha256-dh19")
        gateway = Gateway([near], strict_group=True)
        honest = gateway.answer
        gateway.answer = lambda data: (honest(data) if len(data) < 400
                                       else gateway.notify(data[:8], 14))
        self.assertEqual(self.check("aes192-sha256-dh14", gateway).fix, near)

    def test_one_refusal_from_the_network_and_then_an_answer(self):
        gateway = Gateway([policy(self.MINE)])
        count = itertools.count()

        class Shaky(socket.socket):
            def recv(self, size):
                if next(count) == 0:
                    raise ConnectionRefusedError(errno.ECONNREFUSED, "no")
                return super().recv(size)
        with mock.patch.object(w.socket, "socket", Shaky):
            self.assertEqual(self.check(self.MINE, gateway).result, w.MATCH)

    def test_acceptance_together_with_an_error(self):
        for error in (7, 14, 43, 16383):
            gateway = Gateway([policy(self.MINE)], change=lambda r, e=error: r.update(notify=e))
            self.assertEqual(self.check(self.MINE, gateway).reason, "odd", error)

    def test_critical_bit_on_a_known_payload(self):
        reply = Gateway.message(b"12345678", 43, bytes([0, 0x80, 0, 4]))  # a vendor ID
        self.assertEqual(w.parse_reply(reply, b"12345678")["payloads"], {})

    def test_firewall_says_no_way(self):
        for error in (errno.EHOSTUNREACH, errno.EACCES, errno.ENETDOWN):
            gateway = Gateway([policy("aes256-sha256-dh19")])
            self.addCleanup(gateway.close)
            peer = w.Peer("127.0.0.1", gateway.port, timeout=0.05, pace=0)
            self.assertEqual(peer.ask(w.make_offer(policy(self.MINE), KINDS), 19).result,
                             w.ACCEPTED)
            with mock.patch.object(socket.socket, "connect", side_effect=OSError(error, "no")):
                self.assertEqual(w.diagnose(policy(self.MINE), peer.ask).reason, "unreachable")

            class Rejected(socket.socket):
                def recv(self, size):
                    raise OSError(error, "no")
            with mock.patch.object(w.socket, "socket", Rejected):
                self.assertEqual(w.diagnose(policy(self.MINE), peer.ask).reason, "unreachable")

    def test_peer_that_asks_for_a_group_twice(self):
        """It looks at the key first, and only then at the proposals."""
        policies = [policy("aes128-sha1-dh14"), policy("aes256-sha256-dh19")]

        class KeyFirst(Gateway):
            def answer(self, data):
                pos, kind = 28, data[16]
                while kind != 34:
                    kind, pos = data[pos], pos + struct.unpack("!H", data[pos + 2:pos + 4])[0]
                if struct.unpack("!H", data[pos + 4:pos + 6])[0] not in (14, 19):
                    return self.notify(data[:8], 17, struct.pack("!H", 14))
                return super().answer(data)
        for cookie in (False, True):
            verdict = self.check("aes256-sha256-dh5", KeyFirst(policies, cookie=cookie))
            self.assertEqual((verdict.fix, verdict.reason), (policies[1], ""))

    def test_second_group_is_still_offered_after_the_offer_was_cut(self):
        """The large key for group 18 leaves room for only a part of the offer."""
        gateway = Gateway([policy("aes256-sha256-dh19")])
        self.addCleanup(gateway.close)
        honest, wanted = gateway.answer, [18, 19]
        gateway.answer = lambda data: (
            gateway.notify(data[:8], 17, struct.pack("!H", wanted.pop(0))) if wanted
            else honest(data))
        offer = w.make_offer(policy(self.MINE), KINDS)
        answer = w.Peer("127.0.0.1", gateway.port, pace=0).ask(offer, 14)
        self.assertEqual((answer.chosen, gateway.errors), (policy("aes256-sha256-dh19"), []))

    def test_peer_that_moves_between_groups_for_ever(self):
        groups = itertools.cycle((14, 20))
        gateway = Gateway([])
        gateway.answer = lambda data: gateway.message(  # no two answers are the same
            data[:8], 41, part(0, struct.pack("!BBHH", 0, 0, 17, next(groups))), os.urandom(8))
        self.assertEqual(self.check(self.MINE, gateway).reason, "odd")
        self.assertLess(gateway.seen, 9)  # two questions

    def test_peer_that_wants_a_new_cookie_every_time(self):
        gateway = Gateway([])
        gateway.answer = lambda data: gateway.notify(data[:8], 16390, os.urandom(16))
        self.assertEqual(self.check(self.MINE, gateway).reason, "busy")

    def test_every_offer_fits_in_a_packet(self):
        self.assertEqual(w.MAX_PACKET, 1500 - 40 - 8 - 4)  # Ethernet, IPv6, UDP, marker
        for mine in map(policy, (f"{e}-sha256-dh{d}" for e in ("aes192", "aes256gcm16")
                                 for d in DH_BYTES)):
            offers = [w.make_offer(mine), w.make_offer(mine, KINDS)]
            for size in (1, 2, 3, 4):
                offers += w.near_offers(mine, size)
            for offer in offers:
                for group in {a.id for p in offer for a in p["dh"]}:
                    parts = w.fit(offer, group)
                    for p in parts:
                        self.assertTrue(w.fits(p, group))

    def test_peer_that_keeps_asking_for_the_same_group(self):
        gateway = Gateway([])
        gateway.answer = lambda data: Gateway.message(
            data[:8], 41, part(0, b"\0\0\0\x11\0\x0e"), own=os.urandom(8))
        self.assertEqual(self.check(self.MINE, gateway).reason, "odd")

    def test_peer_that_dislikes_long_offers(self):
        for text, ntype in itertools.product(("aes256-sha256-dh19", "aes128-sha256-dh19"), (7, 14)):
            class Short(Gateway):
                def answer(self, data):
                    return (self.notify(data[:8], ntype) if len(data) > 550
                            else super().answer(data))
            gateway = Short([policy(text)])
            verdict = self.check(self.MINE, gateway)
            self.assertEqual((verdict.fix, verdict.reason), (policy(text), ""))

    def test_peer_that_asks_for_a_cookie_and_then_ignores_refusals(self):
        gateway = Gateway([], cookie=True)
        honest = gateway.answer
        gateway.answer = lambda data: (honest(data) if data[16] != 41 else None)
        self.assertEqual(self.check(self.MINE, gateway).reason, "undecided")

    def test_unknown_group_only_if_it_is_not_mine(self):
        """It looks at the key first and wants 22, but group 14 is fine too."""
        class KeyFirst(Gateway):
            def answer(self, data):
                key = struct.pack("!H", 14) + bytes(2) + w.public_value(14)
                if key not in data:
                    return self.notify(data[:8], 17, struct.pack("!H", 22))
                return super().answer(data)
        verdict = self.check(self.MINE, KeyFirst([policy("aes192-sha256-dh14")]))
        self.assertEqual(verdict.reason, "refuses-everything")

    def test_source_port_lost_half_way(self):
        gateway = Gateway([policy("aes256-sha256-dh19")])
        self.addCleanup(gateway.close)
        peer = w.Peer("127.0.0.1", gateway.port, pace=0)
        count, ask = itertools.count(), peer.ask

        def other_program_takes_it(offer, group):
            if next(count) == 2:
                used = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                self.addCleanup(used.close)
                used.bind(("", 0))
                peer.source_port = used.getsockname()[1]
            return ask(offer, group)
        verdict = w.diagnose(policy(self.MINE), other_program_takes_it)
        self.assertEqual((verdict.fix, verdict.reason), (policy("aes256-sha256-dh19"), "unchecked"))
        for lang in w.TEXT:  # it is not the peer, so say what it was
            self.assertRegex(w.report(policy(self.MINE), verdict, lang),
                             rf"\[(Errno|WinError) {errno.EADDRINUSE}\] \w")

    def test_peer_behind_a_filter_for_long_packets(self):
        peer = policy("aes256-sha256-dh19")
        self.assertEqual(self.check(self.MINE, Gateway([peer], largest=600)).fix, peer)
        several = policy("aes128-sha1-dh2")  # the next long offers get lost too
        verdict = self.check(self.MINE, Gateway([several], largest=600))
        self.assertEqual((verdict.fix, verdict.reason), (several, ""))
        # Only the later offers are too long: it still checks what it has.
        far = policy("aes256gcm16-sha384-dh20")
        for near, found in (("aes128-sha1-dh14", True), ("aes192-sha1-dh14", False)):
            gateway = Gateway([far, policy(near)], largest=1000)  # the second is not common
            verdict = self.check(self.MINE, gateway)
            self.assertEqual((verdict.fix, verdict.reason), (policy(near) if found else far, ""))
            self.assertLessEqual(gateway.seen, 16)  # after one lost offer only shorter ones
            self.assertIn(w.TEXT["en"]["several"], w.report(policy(self.MINE), verdict))
        gateway = Gateway([policy(self.MINE)], largest=600)
        self.assertEqual(self.check(self.MINE, gateway).result, w.MATCH)

    def test_late_copy_of_a_group_request(self):
        """The copy has other bytes, because the peer sends a random session number."""
        gateway = Gateway([policy("aes256-sha256-dh20")])
        honest = gateway.answer

        def answer(data):
            reply = honest(data)
            if reply[16] == 41 and reply[34:36] == b"\0\x11":
                for number in (b"first..1", b"second.2"):
                    gateway.sock.sendto(data[:8] + number + reply[16:], gateway.source)
                return None
            return reply
        gateway.answer = answer
        self.assertEqual(self.check(self.MINE, gateway).fix, policy("aes256-sha256-dh20"))
        peer = w.Peer("127.0.0.1", gateway.port, timeout=0.3, pace=0)
        self.assertEqual(peer.ask(w.make_offer(policy(self.MINE), ("dh",)), 14).result, w.ACCEPTED)

    def test_one_late_copy_and_then_nothing(self):
        gateway = Gateway([])
        self.addCleanup(gateway.close)
        same = []

        def answer(data):  # the same cookie request twice, and then it is gone
            same.append(gateway.notify(data[:8], 16390, bytes(8)))
            return same[0] if len(same) < 3 else None
        gateway.answer = answer
        peer = w.Peer("127.0.0.1", gateway.port, timeout=0.05, pace=0)
        self.assertEqual(peer.ask(w.make_offer(policy(self.MINE)), 14).result, w.SILENT)

    def test_size_of_an_offer_that_was_split(self):
        mine, peer = policy("aes256gcm16-sha256-dh14"), policy("aes256gcm16-sha256-dh18")
        whole = w.make_offer(mine, KINDS)
        parts = w.fit(whole, 18)
        self.assertGreater(len(parts), 1)
        gateway = Gateway([peer])
        self.addCleanup(gateway.close)
        answer = w.Peer("127.0.0.1", gateway.port, pace=0).ask(whole, 19)
        self.assertEqual(answer.chosen, peer)
        self.assertIn(answer.size, [w.length(part, 18) for part in parts])
        self.assertLess(answer.size, w.length(whole, 18))
        self.assertTrue(0 < answer.extra < 300, answer.extra)

    def test_large_groups_stay_in_one_packet(self):
        for mine, peer in (("aes256-sha256-dh18", "aes128-sha256-dh18"),
                           ("aes256-sha256-dh14", "3des-md5-dh18"),
                           ("aes256gcm16-sha256-dh18", "aes128-sha1-dh17"),
                           ("aes256-sha256-dh18", "aes192-sha256-dh18"),
                           ("aes192-sha1-prfsha512-dh14", "des-md5-dh18")):
            for strict in (False, True):
                gateway = Gateway([policy(peer)], largest=1452, marker=bytes(4), cookie=not strict,
                                  strict_group=strict)
                verdict = self.check(mine, gateway)
                if strict and verdict.result == w.UNSURE:  # beyond what plain changes find
                    self.assertEqual(verdict.reason, "refuses-everything")
                else:
                    self.assertEqual(verdict.fix, policy(peer), (mine, peer))

    def test_one_question_keeps_its_spi_and_port(self):
        gateway = Gateway([policy("aes256-sha256-dh19")], cookie=True)
        self.addCleanup(gateway.close)
        peer = w.Peer("127.0.0.1", gateway.port, pace=0)
        offer = w.make_offer(policy(self.MINE), ("dh",))
        self.assertEqual(peer.ask(offer, 14).result, w.ACCEPTED)
        self.assertEqual((gateway.seen, len(set(gateway.spis)), len(set(gateway.sources))),
                         (3, 1, 1))

    def test_ports(self):
        self.assertEqual(w.Peer("127.0.0.1").info[4][1], 500)
        self.assertEqual(w.Peer("127.0.0.1").marker, b"")
        self.assertEqual(w.Peer("127.0.0.1", 4500).marker, bytes(4))
        gateway = Gateway([policy(self.MINE)])
        self.addCleanup(gateway.close)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as free:
            free.bind(("", 0))
            port = free.getsockname()[1]
        peer = w.Peer("127.0.0.1", gateway.port, source_port=port)
        self.assertEqual(peer.ask(w.make_offer(policy(self.MINE)), 14).result, w.ACCEPTED)
        self.assertEqual(gateway.sources, [port])

    def test_is_polite_by_default(self):
        self.assertEqual((w.Peer.HALF_OPEN_LIMIT, w.Peer.HALF_OPEN_SECONDS), (4, 31))
        self.assertEqual(w.Peer("127.0.0.1").pace, 0.5)
        gateway = Gateway([])
        self.addCleanup(gateway.close)
        peer = w.Peer("127.0.0.1", gateway.port, pace=0.1)
        start = w.time.monotonic()
        for _ in range(4):
            peer.ask(w.make_offer(policy(self.MINE)), 14)
        self.assertGreaterEqual(w.time.monotonic() - start, 0.29)

    def test_header_checks(self):
        good = Gateway.accept(type("G", (), {"change": None, "message": staticmethod(
            Gateway.message)})(), b"12345678", 1, numbers(policy(self.MINE)))
        self.assertEqual(w.parse_reply(good, b"12345678")["version"], 2)
        for position, value in ((0, 0), (18, 35), (19, 0), (19, 0x28), (23, 1), (27, 0)):
            bad = bytearray(good)
            bad[position] = value
            with self.assertRaises(w.BadReply, msg=position):
                w.parse_reply(bytes(bad), b"12345678")
        twice = good[:24] + struct.pack("!I", len(good) + 36) + good[28:]
        nonce_at = len(good) - 36
        twice = twice[:nonce_at] + b"\x28" + twice[nonce_at + 1:] + part(0, bytes(32))
        with self.assertRaises(w.BadReply):
            w.parse_reply(twice, b"12345678")
        for broken in (b"\0\0\x40", b"\0\x04\x40\x04"):  # too short, and no room for its SPI
            with self.assertRaises(w.BadReply):
                w.parse_reply(Gateway.message(b"12345678", 41, part(0, broken)), b"12345678")
        with_spi = Gateway.message(b"12345678", 41, part(0, b"\0\x04\x40\x04" + b"SPI.data"))
        self.assertEqual(w.parse_reply(with_spi, b"12345678")["notify"], {16388: b"data"})
        minor = good[:17] + b"\x21" + good[18:]  # RFC 7296, section 2.5: ignore the minor version
        self.assertIn("payloads", w.parse_reply(minor, b"12345678"))
        for critical in (0, 0x80):
            extra = good[:24] + struct.pack("!I", len(good) + 4) + good[28:]
            extra = extra[:nonce_at] + b"\xc8" + extra[nonce_at + 1:] + bytes([0, critical, 0, 4])
            if critical:
                with self.assertRaises(w.BadReply):
                    w.parse_reply(extra, b"12345678")
            else:
                w.parse_reply(extra, b"12345678")

    def test_damaged_proposals_are_rejected(self):
        good = Gateway.accept(type("G", (), {"change": None, "message": staticmethod(
            Gateway.message)})(), b"12345678", 1, numbers(policy(self.MINE)))
        reply = w.parse_reply(good, b"12345678")
        offer = w.make_offer(policy(self.MINE))
        w.read_choice(reply, offer)
        sa = reply["payloads"][33]
        twice = sa[8:20]
        changes = {
            "attribute": sa.replace(b"\x80\x0e", b"\x80\x0f"),
            "same kind twice": bytes([0, 0]) + struct.pack("!H", len(sa) + 12) + sa[4:7] + b"\5"
            + twice + sa[8:],
            "transform too long": sa[:10] + b"\1\0" + sa[12:],
            "tail": sa[:2] + struct.pack("!H", len(sa) + 4) + sa[4:] + bytes(4),
            "spi size": sa[:6] + b"\4" + sa[7:],
        }
        for name, body in changes.items():
            bad = {**reply, "payloads": {**reply["payloads"], 33: body}}
            with self.assertRaises(w.BadReply, msg=name):
                w.read_choice(bad, offer)

    def test_time_without_an_answer(self):
        """The README promises about 24 seconds for two questions: 2 + 4 + 6 for each."""
        gateway = Gateway([], stop=0)
        self.addCleanup(gateway.close)
        peer = w.Peer("127.0.0.1", gateway.port, timeout=0.2, pace=0)
        start = time.monotonic()
        mine = policy(self.MINE)
        self.assertEqual(peer.ask(w.make_offer(mine), 14).result, w.SILENT)
        self.assertTrue(1.1 < time.monotonic() - start < 1.6)

    def test_marker_and_nonce_limits(self):
        gateway = Gateway([policy(self.MINE)])  # answers with a wrong marker
        self.addCleanup(gateway.close)
        gateway.answer = lambda data: b"\1\1\1\1" + Gateway.notify(gateway, data[4:12], 14)
        peer = w.Peer("127.0.0.1", gateway.port, timeout=0.05, pace=0)
        self.assertEqual(peer.timeout, 0.05)
        self.assertEqual(w.Peer("127.0.0.1").timeout, 2.0)
        peer.marker = bytes(4)
        self.assertEqual(peer.ask(w.make_offer(policy(self.MINE)), 14).result, w.SILENT)
        for size, fine in ((15, False), (16, True), (256, True), (257, False)):
            big = Gateway([policy(self.MINE)], change=lambda r, size=size: r.update(
                nonce=bytes(size)))
            self.assertEqual(self.check(self.MINE, big).result == w.MATCH, fine, size)

    def test_refusals_and_cookies_without_marker(self):
        """Port 4500: RFC 7296, section 3.1 wants the marker, but some peers forget it."""
        for cookie in (False, True):
            for peer in (self.MINE, "aes256-sha256-dh19", "aes128-sha256-dh14",
                         "aes256-sha384-dh20"):
                with self.subTest(peer=peer, cookie=cookie):
                    gateway = Gateway([policy(peer)], marker=bytes(4), cookie=cookie, bare=True)
                    verdict = self.check(self.MINE, gateway)
                    self.assertEqual(verdict.result, w.MATCH if peer == self.MINE else w.MISMATCH)
                    if peer != self.MINE:
                        self.assertEqual(verdict.fix, policy(peer))
        zeros = mock.patch.object(w.secrets, "token_bytes", lambda n: bytes(4) + b"x" * (n - 4))
        for bare in (False, True):  # an SPI that starts like the marker
            with self.subTest(bare=bare), zeros:
                gateway = Gateway([policy("aes128-sha256-dh14")], marker=bytes(4), bare=bare)
                self.addCleanup(gateway.close)
                peer = w.Peer("127.0.0.1", gateway.port, timeout=0.08, pace=0)
                peer.marker = gateway.marker
                self.assertEqual(peer.ask(w.make_offer(policy(self.MINE)), 14).result, w.REFUSED)

    def test_answer_after_a_lost_packet_is_late(self):
        gateway = Gateway([policy(self.MINE)], drop=1)
        self.addCleanup(gateway.close)
        peer = w.Peer("127.0.0.1", gateway.port, timeout=0.08, pace=0)
        offer = w.make_offer(policy(self.MINE))
        self.assertEqual([peer.ask(offer, 14).late for _ in range(2)], [True, False])
        gateway = Gateway([policy(self.MINE)], drop=1, cookie=True)  # the second packet is not
        self.addCleanup(gateway.close)
        peer = w.Peer("127.0.0.1", gateway.port, timeout=0.08, pace=0)
        self.assertTrue(peer.ask(offer, 14).late)

    def test_parts_of_a_split_offer_are_not_lost_or_repeated(self):
        """The peer moves to another group in the second part."""
        peer = w.Peer("127.0.0.1", 9)
        offer = w.make_offer(policy(self.MINE), w.TRANSFORM_TYPE)
        for before in (0, 2):
            left = [(offer, 14)] * before
            answers = iter([17, 18, None])

            def exchange(sock, packet, spi, old):
                wanted = next(answers)
                notify = {17: struct.pack("!H", wanted)} if wanted else {14: b""}
                return {"version": 2, "notify": notify, "payloads": {}}
            with mock.patch.object(peer, "_exchange", exchange):
                self.assertEqual(peer._negotiate(None, offer, 14, left).result, w.REFUSED)
            self.assertEqual([group for _, group in left[:before]], [14] * before)
            self.assertTrue(left[before:])
            self.assertEqual({group for _, group in left[before:]}, {18})

    def test_rest(self):
        for timeout, times, seconds in ((0.3, 1, 15), (2.0, 2, 30), (10.0, 1, 75)):
            told = []
            with mock.patch.object(w.time, "sleep") as sleep:
                w.Peer("127.0.0.1", timeout=timeout, notice=told.append).rest(times)
            sleep.assert_called_once_with(seconds)
            self.assertEqual(told, [seconds])

    def test_waits_longer_each_time(self):
        gateway = Gateway([], stop=0)
        self.addCleanup(gateway.close)
        peer = w.Peer("127.0.0.1", gateway.port, timeout=0.05, pace=0)
        start = w.time.monotonic()
        peer.ask(w.make_offer(policy(self.MINE)), 14)
        self.assertGreaterEqual(w.time.monotonic() - start, 0.29)

    def test_integrity_none_with_a_combined_cipher(self):
        text = "aes256gcm16-sha256-dh14"
        gateway = Gateway([policy(text)], change=lambda r: r["want"].update({3: (0, 0)}))
        self.assertEqual(self.check(text, gateway).result, w.MATCH)

    def test_ipv6(self):
        try:
            gateway = Gateway([policy("aes256-sha256-dh19")], family=socket.AF_INET6)
        except OSError:
            self.skipTest("no IPv6 here")
        self.assertEqual(self.check(self.MINE, gateway).fix, policy("aes256-sha256-dh19"))

    def test_match_and_lost_packet(self):
        good = policy(self.MINE)
        self.assertEqual(self.check(self.MINE, Gateway([good])).result, w.MATCH)
        self.assertEqual(self.check(self.MINE, Gateway([good], drop=2)).result, w.MATCH)

    def test_incomplete_or_false_acceptance_is_not_a_match(self):
        changes = {
            "no key": {"skip": (34,)}, "no nonce": {"skip": (40,)}, "no spi": {"spi": bytes(8)},
            "only sa": {"skip": (34, 40)}, "no sa": {"skip": (33,)},
            "protocol": {"protocol": 3},
            "key group": {"group": 19, "key": bytes(64)}, "key size": {"key": bytes(255)},
            "key group of the same size": {"group": 24},
            "nonce size": {"nonce": bytes(15)}, "with error": {"notify": 14},
            "tail": {"tail": b"junk"},
            "not offered": {"want": {**numbers(policy(self.MINE)), 1: (23, 256)}},
            "missing": {"want": {1: (12, 256), 2: (5, 0), 4: (14, 0)}},
            "unknown type": {"want": {**numbers(policy(self.MINE)), 9: (1, 0)}},
        }
        for name, change in changes.items():
            gateway = Gateway([policy(self.MINE)], change=lambda r: r.update(change))
            verdict = self.check(self.MINE, gateway)
            self.assertEqual((verdict.result, verdict.reason), (w.UNSURE, "odd"), name)
        # A combined cipher together with an integrity algorithm that was not offered.
        mine = "aes256gcm16-sha256-dh14"
        gateway = Gateway([policy(mine)], change=lambda r: r["want"].update({3: (12, 0)}))
        self.assertEqual(self.check(mine, gateway).reason, "odd")
        harmless = Gateway([policy(self.MINE)], change=lambda r: r.update(notify=16388))
        self.assertEqual(self.check(self.MINE, harmless).result, w.MATCH)

    def test_wrong_proposal_number_is_harmless(self):
        """Check Point R82 always says 1, whatever the number of the proposal was."""
        peers = [policy("aes256-sha256-dh14")]  # the second proposal, after the combined ciphers
        for number in (1, 77):
            gateway = Gateway(peers, change=lambda r, n=number: r.update(number=n))
            verdict = self.check("aes256-sha256-dh19", gateway)
            self.assertEqual(verdict.result, w.MISMATCH)
            self.assertEqual(w.settings_text(verdict.fix), "aes256-sha256-dh14")

    def test_cannot_tell(self):
        def message(*args, **kwargs):
            return lambda spi: Gateway.message(spi, *args, **kwargs)

        def cookie(size):
            return message(41, part(0, b"\0\0\x40\x06" + bytes(size)))

        def group(number):
            return message(41, part(0, b"\0\0\0\x11" + struct.pack("!H", number)))

        def puzzle(spi):
            again = struct.pack("!BBH", 0, 0, 16390) + bytes(32)
            hard = struct.pack("!BBHHB", 0, 0, 16434, 5, 20)
            return Gateway.message(spi, 41, part(41, again) + part(0, hard))

        cases = [("busy", Gateway([], raw=puzzle)), ("busy", Gateway([], raw=puzzle, stop=1)),
                 ("redirected", Gateway([], raw=message(41, part(0, b"\0\0\x40\x17\1\4abcd")))),
                 ("silent", Gateway([], stop=0)), ("refuses-everything", Gateway([])),
                 ("odd", Gateway([], raw=message(33, b"\xff" * 12))),
                 ("refuses-everything", Gateway([], raw=message(41, part(0, b"\0\0\0\x07")))),
                 ("odd", Gateway([], raw=message(41, part(0, b"\0\0\0\x2b")))),
                 ("old-version", Gateway([], raw=message(0, b"", version=0x10))),
                 ("no-ikev2", Gateway([], raw=message(41, part(0, b"\0\0\0\x05")))),
                 ("odd", Gateway([], raw=message(0, b"", version=0x30))),
                 ("odd", Gateway([], raw=message(0, b"", version=0x00))),
                 ("odd", Gateway([], raw=message(0, b""))),
                 ("odd", Gateway([], raw=cookie(32))), ("odd", Gateway([], raw=cookie(9000))),
                 ("odd", Gateway([], raw=cookie(0))),
                 ("silent", Gateway([], raw=lambda spi: b"x" * 40)),
                 ("unknown-group", Gateway([], wants=28)), ("odd", Gateway([], raw=group(0))),
                 ("undecided", Gateway([policy(self.MINE)], cookie=True, stop=1)),
                 ("undecided", Gateway([policy("aes256-sha1-dh14")], stop=1)),
                 ("went-quiet", Gateway([], stop=1))]
        for number, (reason, gateway) in enumerate(cases):
            verdict = self.check(self.MINE, gateway)
            self.assertEqual((verdict.result, verdict.reason), (w.UNSURE, reason), number)

    def test_random_damage_never_crashes(self):
        chance = random.Random(3)
        packets = []
        for text in (self.MINE, "aes256gcm16-sha256-dh31"):
            packets.append(Gateway.accept(type("G", (), {"change": None, "message": staticmethod(
                Gateway.message)})(), b"12345678", 1, numbers(policy(text))))
        offer = w.make_offer(policy(self.MINE), KINDS)
        for _ in range(20000):
            data = bytearray(chance.choice(packets))
            for _ in range(chance.randint(1, 4)):
                data[chance.randrange(8, len(data))] = chance.randrange(256)
            if chance.random() < 0.3:
                del data[chance.randrange(8, len(data)):]
                data[24:28] = struct.pack("!I", len(data))[:len(data[24:28])]
            try:
                reply = w.parse_reply(bytes(data), b"12345678")
                if reply["version"] == 2:
                    w.read_choice(reply, offer)
            except w.BadReply:
                pass

    def test_closed_port(self):
        gateway = Gateway([])
        gateway.close()
        peer = w.Peer("127.0.0.1", gateway.port, timeout=0.1, pace=0)
        self.assertEqual(w.diagnose(policy(self.MINE), peer.ask).reason, "closed")

    def test_waits_before_leaving_too_many_half_open_sessions(self):
        gateway = Gateway([policy(self.MINE)])
        self.addCleanup(gateway.close)
        waits = []
        peer = w.Peer("127.0.0.1", gateway.port, pace=0, notice=waits.append)
        peer.HALF_OPEN_SECONDS = 0.5
        start = w.time.monotonic()
        for _ in range(peer.HALF_OPEN_LIMIT + 1):
            answer = peer.ask(w.make_offer(policy(self.MINE)), 14)
            self.assertEqual(answer.result, w.ACCEPTED)
        self.assertGreaterEqual(w.time.monotonic() - start, 0.45)
        self.assertEqual(len(waits), 1)
        peer.opened = [w.time.monotonic() - 0.4] * peer.HALF_OPEN_LIMIT
        peer.ask(w.make_offer(policy(self.MINE)), 14)
        self.assertLess(waits[1], 0.11)  # only what is left


class CommandLine(unittest.TestCase):
    def run_main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = w.main([*args, "--lang", "en"])
            except SystemExit as stop:
                code = stop.code
        return code, out.getvalue(), err.getvalue()

    def test_peer_that_insists_on_a_post_quantum_key(self):
        for ppk in (16435, 16445, None):
            for peer, code in (("aes256-sha256-dh14", 0), ("aes256-sha256-dh19", 1)):
                gateway = Gateway([policy(peer)], ppk=ppk, cookie=True)
                self.addCleanup(gateway.close)
                got, out, _ = self.run_main("127.0.0.1", "aes256-sha256-dh14", "--port",
                                            str(gateway.port))
                self.assertEqual((got, w.TEXT["en"]["ppk"] in out), (code, bool(ppk)))

    def test_exit_codes(self):
        mine = "aes256-sha256-dh14"
        for peers, code, word in (([mine], 0, "MATCH"), (["aes256-sha256-dh19"], 1, "MISMATCH"),
                                  ([], 2, "CANNOT TELL")):
            gateway = Gateway([policy(p) for p in peers])
            self.addCleanup(gateway.close)
            got, out, _ = self.run_main("127.0.0.1", mine, "--port", str(gateway.port))
            self.assertEqual(got, code)
            self.assertIn(word, out)
            self.assertIn(f"Checked 127.0.0.1 port {gateway.port}", out)
            self.assertIn("You gave no PRF, so sha256 was used", out)
            self.assertIn("aes256-sha256-prfsha384-dh14", out)
        _, out, _ = self.run_main("127.0.0.1", "AES256-SHA256-PRFSHA256-DH19", "--port",
                                  str(gateway.port))
        self.assertNotIn("You gave no PRF", out)

    def test_wrong_usage(self):
        good = ["127.0.0.1", "aes256-sha256-dh14"]
        for args in ([], good[:1], [good[0], "aes256"], ["", good[1]], *(
                good + extra for extra in (["--port", "abc"], ["--port", "0"], ["--port", "70000"],
                                           ["--source-port", "70000"], ["--timeout", "nan"],
                                           ["--timeout", "inf"], ["--timeout", "0"],
                                           ["--timeout=-5"], ["--nonsense"]))):
            code, out, _ = self.run_main(*args)
            self.assertEqual((code, out), (64, ""), args)

    def test_prf_note_only_when_it_was_assumed(self):
        for text in ("aes256-sha256-prfsha256-dh14", "aes256gcm16-prfsha256-dh14"):
            gateway = Gateway([policy(text)])
            self.addCleanup(gateway.close)
            code, out, _ = self.run_main("127.0.0.1", text, "--port", str(gateway.port))
            self.assertEqual(code, 0)
            self.assertNotIn("no PRF", out)
            self.assertNotIn("taken as the PRF", out)

    def test_hash_with_a_combined_cipher(self):
        """Gateways may show a hash there although it does nothing, and the PRF counts."""
        gateway = Gateway([policy("aes256gcm16-prfsha384-dh20")])
        self.addCleanup(gateway.close)
        code, _, err = self.run_main("127.0.0.1", "aes256gcm16-sha256-prfsha384-dh20")
        self.assertEqual(code, 64)
        self.assertIn("leave out the hash and keep the PRF: aes256gcm16-prfsha384-dh20", err)
        code, out, _ = self.run_main("127.0.0.1", "aes256gcm16-sha256-dh20", "--port",
                                     str(gateway.port))
        self.assertEqual(code, 1)
        self.assertIn("your hash was taken as the PRF", out)

    def test_ctrl_c_shows_what_is_known(self):
        gateway = Gateway([policy("3des-sha1-dh2")])
        self.addCleanup(gateway.close)
        count, ask = itertools.count(), w.Peer._ask_one

        def stop(peer, *args):
            if next(count) == 2:
                raise KeyboardInterrupt
            return ask(peer, *args)
        with mock.patch.object(w.Peer, "_ask_one", stop):
            code, out, _ = self.run_main("127.0.0.1", "aes256-sha256-dh14", "--port",
                                         str(gateway.port))
        self.assertEqual(code, 130)
        self.assertIn("you stopped it", out)
        self.assertIn("accepted: 3des-sha1-dh2", out)
        self.assertIn("not secure", out)

    def test_source_port_not_allowed(self):
        with mock.patch.object(socket.socket, "bind", side_effect=PermissionError(13, "no")):
            code, out, _ = self.run_main("127.0.0.1", "aes256-sha256-dh14", "--source-port", "500")
        self.assertEqual(code, 2)
        self.assertIn("does not let you send from port 500", out)

    def test_failed_lookup_is_not_about_the_port(self):
        with mock.patch.object(socket, "getaddrinfo", side_effect=socket.gaierror(1, "no name")):
            code, out, _ = self.run_main("vpn.example", "aes256-sha256-dh14")
        self.assertEqual(code, 2)
        self.assertIn("no name", out)

    def test_source_port_in_use(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as used:
            used.bind(("", 0))
            port = str(used.getsockname()[1])
            code, out, _ = self.run_main("127.0.0.1", "aes256-sha256-dh14", "--source-port", port)
        self.assertEqual(code, 2)
        self.assertIn(f"source port {port} is already in use", out)

    def test_name_with_several_addresses(self):
        gateway = Gateway([policy("aes256-sha256-dh14")])
        self.addCleanup(gateway.close)
        entry = (socket.AF_INET, socket.SOCK_DGRAM, 17, "", ("127.0.0.1", gateway.port))
        other = (*entry[:4], ("127.0.0.2", gateway.port))
        for found, note in (([entry, other], True), ([entry, entry], False)):
            with mock.patch.object(socket, "getaddrinfo", return_value=found):
                _, out, _ = self.run_main("vpn.test", "aes256-sha256-dh14")
            self.assertEqual("several addresses" in out, note)

    def test_stopped_and_crashed(self):
        for error, code in ((KeyboardInterrupt, 130), (ZeroDivisionError, 70)):
            with mock.patch.object(w, "diagnose", side_effect=error), \
                    mock.patch.object(sys, "argv", ["ikewhy", "127.0.0.1", "aes256-sha1-dh14"]), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(w._run(), code)

    def test_says_that_it_waits(self):
        def diagnose(mine, ask, progress, rest):
            rest.__self__.notice(30.2)
            return w.Verdict(w.MATCH)
        with mock.patch.object(w, "diagnose", diagnose):
            code, _, err = self.run_main("127.0.0.1", "aes256-sha256-dh14")
        self.assertEqual((code, err), (0, "waiting 31 seconds, so as not to overload the peer\n"))

    def test_language_of_the_system(self):
        for value, word in (("zh_TW.UTF-8", "對得上"), ("en_US.UTF-8", "MATCH"), ("", "MATCH")):
            out = io.StringIO()
            with mock.patch.dict(os.environ, {"LC_ALL": value, "LC_MESSAGES": "", "LANG": ""}), \
                    mock.patch.object(w, "diagnose", return_value=w.Verdict(w.MATCH)), \
                    contextlib.redirect_stdout(out):
                w.main(["127.0.0.1", "aes256-sha256-dh14"])
            self.assertIn(word, out.getvalue())

    def test_verbose_questions_are_translated(self):
        gateway = Gateway([policy("aes128-sha1-dh2")])
        self.addCleanup(gateway.close)
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            w.main(["127.0.0.1", "aes256-sha256-dh14", "--port", str(gateway.port), "-v",
                    "--lang", "zh"])
        self.assertIn("正在問：跟你差 1 項的設定\n  拒絕\n", err.getvalue())
        self.assertIn("\n  接受, aes128-sha1-dh2\n", err.getvalue())
        self.assertNotRegex(err.getvalue().replace("aes128-sha1-dh2", ""), "[a-z{]{3}")

    def test_verbose_shows_what_the_peer_said(self):
        for answer, text in (
                (w.Answer(w.SILENT, wants_group=77, late=True),
                 "  no answer, DH group? 77, sent more than once\n"),
                (w.Answer(w.ERROR, detail="notify 24 AUTHENTICATION_FAILED"),
                 "  error, notify 24 AUTHENTICATION_FAILED\n")):
            for more in ([], ["-v"]):
                err = io.StringIO()
                with mock.patch.object(w.Peer, "ask", return_value=answer), \
                        contextlib.redirect_stderr(err), \
                        contextlib.redirect_stdout(io.StringIO()):
                    w.main(["127.0.0.1", "aes256-sha256-dh14", "--lang", "en", *more])
                self.assertEqual(text in err.getvalue(), bool(more))

    def test_bad_address(self):
        code, out, _ = self.run_main("127..1", "aes256-sha256-dh14")
        self.assertEqual(code, 2)
        self.assertIn("CANNOT TELL", out)
        self.assertIn("127..1 was not found", out)

    def test_chinese_on_an_ascii_terminal(self):
        gateway = Gateway([policy("aes256-sha256-dh14")])
        self.addCleanup(gateway.close)
        done = subprocess.run(
            [sys.executable, "-B", w.__file__, "127.0.0.1", "aes256-sha256-dh14", "--lang", "zh",
             "--port", str(gateway.port)], capture_output=True,
            env={**os.environ, "PYTHONIOENCODING": "ascii"})
        self.assertEqual((done.returncode, done.stderr), (0, b""))


if __name__ == "__main__":
    unittest.main()
