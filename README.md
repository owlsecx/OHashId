<h1 align="center">🦉 OHashId</h1>

<p align="center"><b>Hash Identifier &amp; Offline Dictionary Cracker</b><br/>
identify · crack · salt · rules · benchmark · batch · wordlist · hashcat-map · john-map · export</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OCrack-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OCrack"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 2.0.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OHashId/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY.** Only identify or crack hashes you own or are
> explicitly permitted to assess — for password-policy review and recovery.
> Never use OHashId against data you do not have explicit permission to test.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

OHashId **identifies** a hash by ranked candidate detection — length, charset
and structural format — across **MD5**, **SHA-1**, **SHA-224/256/384/512**, the
**SHA-3** family, **NTLM** (MD4), **MySQL** (old/new), **bcrypt**,
**sha256crypt / sha512crypt / md5crypt**, **LM**, **CRC-32**, **Django PBKDF2**
and **argon2**, each with a confidence score, a hashcat `-m` mode and a John
format name. It then **cracks** stdlib-supported fast hashes and the crypt(3)
families (implemented in pure Python) with **salt** support (salt+pass,
pass+salt, crypt-style auto-extracted), a **rule / mangling** engine, a built-in
~500-word starter wordlist, a per-algorithm **benchmark**, a **batch** cracker,
**wordlist** tools, and export of cracked pairs to TXT / CSV / JSON.

## 💭 Why I built this

Half of offline cracking is just *knowing what you're looking at* — is this an
NTLM, a raw SHA-256, or a `$6$` sha512crypt? I wanted one stdlib-only tool that
ranks the candidates with real confidence, hands me the exact hashcat mode and
John format to pivot to, and — for the fast and crypt(3) families — actually
cracks them itself with salt handling and a rule engine, so a quick
password-policy check never needs a toolchain install.

## ✨ Features

- **Identify** — ranked candidates with confidence, hashcat `-m` mode + John format
- **Crack** — md5 · sha1 · sha224/256/384/512 · ntlm (when MD4 present) · MySQL old/new · md5crypt/sha256crypt/sha512crypt (pure Python)
- **Salt** — salt+pass, pass+salt, and crypt-style salt auto-extracted from the hash
- **Rules engine** — case, leet, digit/year suffixes, prefixes, reversal — bounded by a cap
- **Built-in wordlist** (~500 common passwords) for offline runs
- **Benchmark** — hashes-per-second estimate per algorithm
- **Batch** — a file of hashes (`hash` or `user:hash`) with a cracked/uncracked summary
- **Wordlist tools** — generate from a pattern, combine, dedupe, statistics
- Export cracked pairs → **TXT · CSV · JSON** with save chooser + clipboard copy
- **Auto mode** — identify + crack + rate every hash in a file in one pass (`--auto`)
- **Strength assessment** — score a password with a crack-time estimate (`--strength`)
- **Mask brute-force** — Hashcat-style mask attack for `--brute` (`--mask ?u?l?l?d?d`)
- **Extra hash types** identified — JWT (HS256), scrypt, MSSQL 2000/2005/2012 and Oracle 11g
- Interactive menu TUI and a full non-interactive CLI, `--selftest` known-answer tests

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.8+
- **Optional / third-party Python packages:** none (standard library only)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OHashId.git
cd OHashId
pip install .          # installs the `OHashId` command
# or: python3 -m ohashid
```

## 🚀 Usage

```bash
OHashId                                               # interactive menu
OHashId --identify 5f4dcc3b5aa765d61d8327deb882cf99   # identify a hash
OHashId --crack 5f4dcc3b5aa765d61d8327deb882cf99      # identify + crack
OHashId --crack HASH --type sha256 --wordlist rockyou.txt --rules all
OHashId --crack HASH --salt deadbeef --salt-mode suffix --type sha1
OHashId --batch hashes.txt --json -o cracked.json     # batch crack
OHashId --auto hashes.txt                             # identify + crack + rate each
OHashId --strength 'Tr0ub4dour&3'                     # password strength + crack time
OHashId --brute HASH --mask '?u?l?l?l?d?d'            # mask brute-force
OHashId --benchmark                                   # hashes/sec per algorithm
```

## 🗂️ Project layout

A Python package (`ohashid/`): `colour_design_system`, `deps`,
`identity_constants`, `ui_primitives`, `config`, `crypt_families`, `fast_hash`,
`algo_registry`, `hash_identifier`, `rules_engine`, `wordlist_builtin`,
`crack_verifiers`, `crack_engine`, `benchmark`, `batch`, `wordlist_tools`,
`export`, `save_clipboard`, `hash_structure`, `bruteforce`, `render_helpers`,
`interactive_modules`, `algo_reference_data`, `reference_module`, `verify_module`,
`selftest_module`, `help_screen`, `menu`, `cli_mode` and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OHashId/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
