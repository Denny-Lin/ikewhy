# ikewhy

[![Tested on Python 3.9 through 3.15](https://img.shields.io/badge/Python%20tested-3.9%E2%80%933.15-3776AB)](https://github.com/Denny-Lin/ikewhy/actions/workflows/release.yml)

**Find out which setting stops an IPsec VPN (IKEv2) from connecting, without a login on the
other side.**

When two VPN gateways do not agree on encryption, the other side usually only says
`NO_PROPOSAL_CHOSEN`. It does not say which setting is wrong. `ikewhy` asks the other
gateway a few well-chosen questions, and tells you what differs and what it accepts.

```
$ ikewhy 192.0.2.1 aes256-sha256-dh14
Checked 192.0.2.1 port 500
You gave no PRF, so sha256 was used, the same as your hash. If your gateway uses another one, add it, like aes256-sha256-prfsha384-dh14.
MISMATCH: this is most likely what is wrong:
  DH group: you have 14, the peer accepts 19
  Settings that the peer accepted: aes256-sha256-dh19
This is what the peer allows for the address you ran this from. It may use other settings for other addresses, so run it from your own VPN gateway's public address.
```

- Names the setting that is wrong: encryption, PRF, integrity or DH group.
- Shows a full set of settings that the other gateway accepted.
- When it finds settings that work, it warns if yours or the peer's are not secure, and says
  which side to change.
- Asks little, usually 4 to 7 questions, to lower the risk that your address gets blocked.
- Asks again before it calls something a mismatch, or tells you that it could not. If it
  cannot tell, it says so.
- One Python file, nothing else to install. Results in English or Traditional Chinese.

## Install

You need Python 3.9 or later, and nothing else.

```
pip install ikewhy
ikewhy --help
```

If `pip` is not found, type `python3 -m pip` instead, or `py -m pip` on Windows. If `ikewhy` is
not found after that, type `python3 -m ikewhy`, or `py -m ikewhy` on Windows.

Newer Debian and Ubuntu, and Homebrew's Python, do not let `pip` install programs. There,
install `pipx` with `apt` or `brew`, run `pipx ensurepath`, open a new terminal, and type
`pipx install ikewhy`.

You can also save [the one file](https://raw.githubusercontent.com/Denny-Lin/ikewhy/main/ikewhy.py)
from your browser, or with `curl` (`curl.exe` in Windows PowerShell), and run it without
installing anything. Then type `python3 ikewhy.py`, or `py ikewhy.py` on Windows, wherever this
page says `ikewhy`:

```
curl -fLO https://raw.githubusercontent.com/Denny-Lin/ikewhy/main/ikewhy.py
python3 ikewhy.py --help
```

## Use

```
ikewhy ADDRESS SETTINGS
```

`ADDRESS` is the other gateway: a name, an IPv4 or an IPv6 address.
`SETTINGS` are your own phase 1 settings: encryption, hash and DH group, for example
`aes256-sha256-dh14`, `aes256gcm16-sha384-ecp384` or `aes256-sha256-prfsha384-dh20`.
If your gateway has a PRF setting of its own, give it too. Without it `ikewhy` uses the
same PRF as your hash, as most gateways do. AES-GCM and ChaCha20 have no hash of their own:
if your gateway shows both a hash and a PRF there, leave out the hash and give the PRF, like
`aes256gcm16-prfsha384-dh20`.

Give one combination at a time. If your gateway offers several, run `ikewhy` once for
each, two minutes apart: a mismatch of one does not mean that the others fail.

| Option | Meaning |
|---|---|
| `--port 4500` | use the NAT traversal port. Other ports work too, but without the NAT traversal format |
| `--source-port 500` | send from port 500 (may need root) |
| `--timeout 5` | wait longer for each answer (default 2 seconds at the first try, more when it asks again) |
| `--lang zh` | answer in Chinese, `--lang en` in English (default: Chinese if the first of `LC_ALL`, `LC_MESSAGES` and `LANG` that is set starts with `zh`, otherwise English) |
| `-v` | show each question and what the peer answered |

Exit code: 0 match, 1 mismatch, 2 cannot tell, 64 wrong usage, 70 internal error,
130 stopped with Ctrl-C.

**Run it from the public address of your own VPN gateway.** Many gateways ignore or
refuse addresses that they do not know. Others have one policy for your gateway and
another for everybody else; from the wrong address you then get the answer for
everybody else, and `ikewhy` cannot notice that.

Most gateways cannot run Python themselves. Then use a computer behind your gateway whose
internet traffic leaves with the gateway's public address. To check that, compare the address
that a "what is my IP" page shows on that computer with the address of your gateway.

Use it only on gateways that you own or are allowed to test.

## How it works

1. It offers everything it knows. The peer picks one of its policies and says which. If
   that is exactly yours, phase 1 encryption is fine.
2. It offers exactly your settings. If the peer accepts, phase 1 encryption is fine.
3. If the policy from step 1 differs from yours in more than one setting, the peer may
   have a closer one. So `ikewhy` offers everything that differs from yours in one setting,
   then in two, and so on.
4. It checks the answer: yours must still fail, and the corrected settings must work
   when offered alone.

One wrong setting usually takes 4 to 7 questions and a few seconds. Several, or a peer that does
not follow the standard, can take up to about 15. PRF and integrity count as two settings, even
if you gave one hash for both. If the peer refuses everything, `ikewhy` offers the most common
settings once more in short offers. If those are refused too, it says that it cannot tell. If
there is no answer, it gives up after about 24 seconds.

Some gateways never refuse: they do not answer settings that they do not accept. FortiGate 7.4
did that in our tests. Then every wrong question costs about 12 seconds, and one wrong setting
takes about a minute and a half. `ikewhy` offers your settings three times, and rests at least
15 seconds before the second time and 30 before the third. It calls it a mismatch only if they
never got an answer, and each time another question right after them was answered at the first
try. If the peer accepts them on a later try, that is a match. Otherwise `ikewhy` says that it
cannot tell. It can also say that if your DH group makes the packets longer than those that got
through, as a firewall may drop long packets.

Such silence is strong evidence, but no proof. A limit on how often you can ask can look the
same, above all while your real VPN keeps trying to connect from the same address. So stop your
VPN first if you can.

## Tested with

| Gateway | Version | Notes |
|---|---|---|
| strongSwan | 6.1.0 and 6.2.0 | |
| Libreswan | 5.3.3 and 5.4.2 | |
| OpenBSD iked | 8.0 | |
| Cisco Secure Firewall (FTD) | 7.0.1, with ASA 9.16(2)5 inside | |
| Cisco IOS XE | 26.02.01 | virtual router |
| Fortinet FortiGate | 7.4.14 | trial VM, which allows only DES |
| MikroTik RouterOS | 7.25.3 | |
| Palo Alto Networks PAN-OS | 11.1.4 | VM-Series in a lab |
| Sophos Firewall | 22.0.3 | its IPsec service, set up by hand |
| Check Point Quantum (Gaia) | R82 | says that it does not use IKEv2 if it does not know your address |
| Windows Server | 2022 and 2025 | its IKEv2 service, set up with main mode rules of Windows Firewall, not as a VPN server |

The set-ups were made to be like real ones: old and new policies side by side, a PRF that is
not the hash, cookies, access lists for known addresses, post-quantum preshared keys, and
firewalls that block after a few questions. Not every gateway had all of that.

Not yet tested: a standalone ASA and the VPN server role of Windows Server (RRAS).
If you try one, or if `ikewhy` is wrong about yours, please open an issue with the output of
`-v`. Take out addresses first.

## Your address may get blocked

Some gateways are set up to block an address after a number of failed or unfinished connections,
sometimes until an administrator removes the block. Your real VPN uses the same address, so it
would be blocked too. `ikewhy` therefore asks little and waits between questions. But one
question can take up to about nine packets, and a whole run up to about 45 if the peer asks for
cookies. It can be more with DH group 18, or if packets get lost. `ikewhy` cannot know the limit
of the peer. If you can, tell the administrator of the peer first.

Wait two minutes between two runs. A run can leave up to about six unfinished connections on
the peer, and some gateways, like strongSwan, ignore an address that has too many of them.

If the peer goes quiet halfway, `ikewhy` tells you what it learned until then. If your own
settings had been refused by then, and the peer had accepted others, that is a mismatch that
is not checked twice. If there was no answer about them, they may be fine too, so it says
that it cannot tell, and which settings the peer does accept, if it had accepted any by then.

## What it checks, and what it does not

It checks the phase 1 encryption settings, which gateways agree on before the login. Passwords,
certificates, IDs and phase 2 settings come later, so they are not part of it. If `ikewhy` says
that phase 1 matches, check those next. Check also that the other side has your address as a VPN
peer: some gateways, like the Cisco firewall above, accept phase 1 settings from every address.
It does say if the peer uses a post-quantum preshared key (PPK), but not whether yours is right.

It does not support, or cannot tell you about:

- IKEv1, and IKE over TCP, which some gateways can use instead of UDP.
- Less common algorithms, such as AES-CCM, Camellia, AES-XCBC, AES-CMAC, `aes192ctr`,
  `aes192gcm8`, `aes192gcm12`, DH groups 22, 23, 25 to 30 and 32, and post-quantum key exchange.
- Which policy is meant for you, if the peer has several that your address may use, for
  example one for your site and one for roaming users. It names the nearest.
- A decoy that accepts everything. It looks like a match.
- Peers that never answer, or say that they do not use IKEv2, because they do not know your
  address or do not like your settings.
- Some closer policies of peers that do not follow the standard, or that look at the DH
  group of the key before they look at the rest. If more than one setting
  differs, `ikewhy` says that there may be a closer policy.

## Test

```
git clone https://github.com/Denny-Lin/ikewhy.git
cd ikewhy
python3 -m unittest
```

On Windows, type `py -m unittest`. The tests take about a minute, and talk only to your own
computer.

## Contributing

Bug reports, results from other gateways and pull requests are welcome. See
[CONTRIBUTING.md](https://github.com/Denny-Lin/ikewhy/blob/main/CONTRIBUTING.md). Contributors agree to a short [license agreement](https://github.com/Denny-Lin/ikewhy/blob/main/CLA.md).

## License

Copyright (C) 2026 Hungyu Lin and contributors. GPL-3.0-or-later. See [LICENSE](https://github.com/Denny-Lin/ikewhy/blob/main/LICENSE).
