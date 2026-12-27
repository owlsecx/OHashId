# OHashId — Hash Identifier & Cracker
# Identifies a hash by ranked candidate detection (length, charset, structural
# format) across MD5, SHA-1/2/3 families, NTLM (MD4), MySQL, bcrypt, the crypt(3)
# families (md5crypt / sha256crypt / sha512crypt, pure-Python), LM, CRC-32,
# Django PBKDF2 and argon2 — each with a confidence score, hashcat -m mode and
# John format. A dictionary cracker with salt support, a rule/mangling engine,
# a built-in starter wordlist, benchmark, batch mode, wordlist tools and
# TXT / CSV / JSON export round it out. Standard library only.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
