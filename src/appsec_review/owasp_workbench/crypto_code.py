"""Which C/C++ functions use cryptography to protect something, judged from their own text.

A hash of a file, a random delay and the word "signature" are everywhere and need no question. A definition counts
when it encrypts or decrypts, hashes or signs with a key, handles a stored password, makes a secret from a random
source, compares a secret, or decides whose certificate is trusted. Every such place has phases, and a control asks
about one phase only, so one function is asked one question per point.

Calls are recognised by the names of widely used libraries and system interfaces. A wrapper of the project is the
place to ask about; the many functions that only call the wrapper are not.
"""
from __future__ import annotations

from functools import lru_cache
import re
from typing import Mapping, Sequence

from .session_code import words

OWN_CIPHER, COMPARES, WEAK_MODE, ENCRYPTS, DECRYPTS = "own_cipher", "compares", "weak_mode", "encrypts", "decrypts"
HASHES, STORES_PASSWORD, DERIVES_KEY = "hashes", "stores_password", "derives_key"
RANDOM, SIGNS, TRUSTS = "random", "signs", "trusts"
PHASES = frozenset({OWN_CIPHER, COMPARES, WEAK_MODE, ENCRYPTS, DECRYPTS, HASHES, STORES_PASSWORD, DERIVES_KEY, RANDOM,
                    SIGNS, TRUSTS})
CONTROL_PHASE = {"V11.2.1": OWN_CIPHER, "V11.2.4": COMPARES, "V11.3.1": WEAK_MODE, "V11.3.2": ENCRYPTS,
                 "V11.3.3": DECRYPTS, "V11.4.1": HASHES, "V11.4.2": STORES_PASSWORD, "V11.4.4": DERIVES_KEY,
                 "V11.5.1": RANDOM, "V11.6.1": SIGNS, "V12.3.2": TRUSTS}
PHASE_LABELS = {
    OWN_CIPHER: "containing a cipher or an obfuscation of its own",
    COMPARES: "comparing a secret, a message authentication code or a signature",
    WEAK_MODE: "using the block mode ECB or the encryption padding of PKCS#1 v1.5",
    ENCRYPTS: "encrypting data, or choosing the cipher and its mode", DECRYPTS: "decrypting data",
    HASHES: "hashing with a key, or hashing a secret",
    STORES_PASSWORD: "hashing a password", DERIVES_KEY: "deriving a key from a password",
    RANDOM: "making a token, a key or another secret from a random source",
    SIGNS: "making a key pair, or making or checking a digital signature",
    TRUSTS: "changing how the certificate of the other side is checked",
}

_IDENT = r"[A-Za-z_][A-Za-z0-9_]*"
_IDENTIFIER = re.compile(_IDENT)
_ANY = re.compile(r"(?i)crypt|cipher|aes|hmac|md[245]|sha_?\d|rand|rng|mt19937|sign|verif|cert|pbkdf|argon|cmp|equal"
                  r"|obfus|scrambl|xor|_ecb|digest|pwhash|bytestokey|evp_|calg_")

# What the call does, by the name the library gives it.
_LIBRARY = re.compile(
    r"(?:(?:EVP|AES|DES|BF|RC[24]|RSA|DSA|ECDSA|EC_KEY|ED25519|HMAC|CMAC|PKCS[57]|CMS|X509|crypto|mbedtls|psa|wc"
    r"|wolfSSL|gcry|gnutls|nettle|SecKey|CC)_?|[BN]?Crypt(?=[A-Z]))\w+$|RC4$|HMAC$|CCCrypt$")
_NO_CIPHER_WORDS = frozenset({"keypair", "keygen", "beforenm", "bytes", "keybytes", "sign", "verify", "ctx", "free",
                              "new", "size", "length", "generate"})
_BOTH_WAYS = re.compile(r"(?:EVP_Cipher(?:Init|Update|Final)?(?:_ex)?|RC4|CCCrypt|mbedtls_\w+_crypt_\w+|AES_\w+_encrypt"
                        r"|crypto_stream\w*_xor\w*)$")
_CIPHER_OBJECT = re.compile(r"\b(?:(ECB)|[A-Z]{3})(?:_Mode)?\s*<[^;<>]*>\s*::\s*(En|De)cryption\b")
_ECB = re.compile(r"\b(?:\w+_ecb(?:_\w+)?|\w+_ECB|ECB_Mode)\b")
_OLD_PADDING = re.compile(r"\b(?:RSA_PKCS1_PADDING|BCRYPT_PAD_PKCS1|NCRYPT_PAD_PKCS1_FLAG|MBEDTLS_RSA_PKCS_V15"
                          r"|PKCS1v15|kSecPaddingPKCS1)\b")
# The cipher and its mode are often fixed in one function and used in another that says nothing about them.
_CIPHER_CHOICE = re.compile(
    r"\b(?:BCRYPT_CHAIN_MODE_(?!NA\b)[A-Z]+|BCRYPT_(?:X?AES|3?DES|DESX|RC[24])\w*_(?:ALGORITHM|ALG_HANDLE)"
    r"|EVP_(?:(?:aes|des|bf|cast5|rc[245]|idea|seed|sm4|aria|camellia|chacha20)_\w+|rc4|chacha20|get_cipherby\w+|CIPHER_fetch)"
    r"|MBEDTLS_CIPHER_(?!ID_)[A-Z0-9]+_\w+|CALG_(?:AES|3?DES|RC[245])\w*)\b")
_SIGN_CALL = re.compile(
    r"(?:EVP_(?:Digest)?(?:Sign|Verify)\w*|EVP_PKEY_(?:sign|verify|keygen|generate)\w*|EVP_\w*_keygen|(?:RSA|DSA|ECDSA)_\w*"
    r"(?:sign|verify|generate_key)\w*|EC_KEY_generate_key|ED25519_(?:sign|verify|keypair)|crypto_(?:sign|box|kx)\w*keypair"
    r"|crypto_sign\w*|[BN]?Crypt(?:SignHash|VerifySignature|GenerateKeyPair|GenKey)\w*|X509_sign\w*"
    r"|mbedtls_(?:pk|rsa|ecdsa)_\w*(?:sign|verify|gen_?key)\w*|wc_\w*(?:Sign|Verify|MakeKey|make_key)\w*)$")
_KEYED_CALL = re.compile(r"(?:HMAC(?:_\w+)?|CMAC_\w+|EVP_MAC_\w+|crypto_auth\w*|mbedtls_md_hmac\w*|wc_Hmac\w*|CCHmac\w*)$")
_HASH_CALL = re.compile(r"(?i)\w*(?:md[245]|sha_?(?:1|2|3|224|256|384|512)|ripemd|blake2|blake3|crypto_generichash"
                        r"|crypthashdata|digestupdate|digest_ex)\w*$")
_PASSWORD_CALL = re.compile(r"(?:crypt|crypt_r|bcrypt|bcrypt_\w+|\w*argon2\w*|\w*scrypt\w*|crypto_pwhash\w*|\w*(?:PBKDF2|pbkdf2)\w*"
                            r"|EVP_BytesToKey|CryptDeriveKey)$")
_RANDOM_SOURCE = re.compile(
    r"\b(?:(?P<plain>s?rand(?:_[rs])?|s?random|[djlm]rand48|arc4random\w*|getrandom|getentropy|RAND_\w*bytes|randombytes\w*"
    r"|\w*CryptGenRandom|RtlGenRandom|\w+_drbg_\w+)|(?P<named>\w*(?:Random|Rand|Rng|RNG|_random|_rand|_rng)\w*))\s*\("
    r"|\b\w*(?:[Rr]andom|Rand|Rng|RNG|rng)\w*\s*(?:::|\.|->)\s*(?P<method>" + _IDENT + r")\s*\("
    r"|\b(?:mt19937(?:_64)?|minstd_rand0?|default_random_engine|ranlux\w+|knuth_b|random_device|uniform_int_distribution)\b")
_DRAWS = frozenset({"fill", "generate", "next", "bytes", "random", "rand", "unsigned", "integer", "int", "draw"})
_RANDOM = frozenset({"random", "rand", "rng"})
_RANDOM_FILE = re.compile(r"\"/dev/u?random\"")
_COMPARE = re.compile(r"\b(?:memcmp|strn?cmp|strn?casecmp|_?str[in]*cmp|wcsn?cmp|lstrcmp[AW]?|RtlEqualMemory|std\s*::\s*equal)"
                      r"\s*\(([^;{}]*)")
_XORS = re.compile(r"\^=|[\w)\]]\s+\^\s+[\w(*]|[)\]]\s*\^")
_LOOP = re.compile(r"\b(?:for|while)\b")

_NOT_TRUSTED = re.compile(
    r"\bSSL_VERIFY_NONE\b|\bverify_none\b|\bMBEDTLS_SSL_VERIFY_(?:NONE|OPTIONAL)\b|\bSECURITY_FLAG_IGNORE_\w+"
    r"|\bINTERNET_FLAG_IGNORE_CERT_\w+|\bSCH_CRED_MANUAL_CRED_VALIDATION\b"
    r"|\b\w*VERIFY(?:PEER|HOST)\s*,\s*(?:0L?|false|FALSE)\b"
    r"|\b(?i:\w*verif(?:y|ication)_?(?:ssl|tls|peer|host|cert)\w*|\w*(?:ssl|tls|peer|cert(?:ificate)?)_?verif(?:y|ication)\w*)"
    r"\s*(?:[({]|=(?!=)|,)\s*(?:false|FALSE|0)\b"
    r"|\b(?i:\w*(?:skip|ignore|disable|allow_?(?:invalid|insecure|self_?signed))_?\w*(?:ssl|tls|cert)\w*)\s*(?:[({]|=(?!=))"
    r"\s*(?:true|TRUE|1)\b")
_VERIFY_CALLBACK = re.compile(r"\b(?:SSL(?:_CTX)?_set_(?:custom_)?verify|SSL_CTX_set_cert_verify_callback|set_verify_callback"
                              r"|mbedtls_ssl_conf_verify)\s*\(([^;{}]*)\)")
_DECIDES_TRUST = re.compile(r"\bX509_STORE_CTX\s*\*")

_OTHER_CODE = frozenset({"test", "tests", "mock", "stub", "benchmark", "telemetry"})
_CIPHER_NAMES = frozenset({"encrypt", "decrypt", "encipher", "decipher", "cipher", "cypher", "crypt", "scramble",
                           "unscramble", "descramble", "obfuscate", "deobfuscate", "xor", "encryption", "decryption",
                           "obfuscation"})
_CIPHER_ALGORITHM = re.compile(r"(?i)(?:^|_|::)(?:x{0,2}tea|aes|rc4|arc4|blowfish|chacha\w*|salsa\w*|des|serpent|twofish)"
                               r"(?:_|$|(?=[A-Z]))")
_FILE_HASH = frozenset({"file", "files", "checksum", "crc", "etag", "upload", "asset", "assets", "cache", "content",
                        "chunk", "patch"})
_SECRET_WORDS = frozenset({"nonce", "salt", "secret", "cookie", "otp", "csrf", "password", "passwd", "passphrase",
                           "passcode", "iv", "jwt"})
_KEY_KINDS = frozenset({"private", "secret", "session", "crypto", "cryptographic", "encryption", "encrypt", "decryption",
                        "aes", "master", "shared", "auth", "signing", "sign", "hmac", "mac", "cipher", "symmetric",
                        "public", "ephemeral"})
_TOKEN_TEXT = frozenset({"tokenize", "tokenizer", "lexer", "parser", "parse", "text", "string", "script", "cancellation",
                         "season"})
_ABOUT_IT = frozenset({"size", "length", "len", "count", "name", "header", "index", "type", "state", "status", "map", "list",
                       "flag", "time", "timeout", "expiry"})
_NO_SESSION = frozenset({"telemetry", "analytics", "metrics", "stats", "profiler", "crash", "audio", "capture"})
_COMPARED = frozenset({"token", "ticket"})
_CREDENTIAL_KINDS = frozenset({"access", "auth", "bearer", "csrf", "login", "refresh", "session"})
_KEYWORDS = frozenset({"if", "for", "while", "switch", "return", "sizeof", "catch"})
_CALL = re.compile(r"\b(" + _IDENT + r")\s*(?:<[^<>(){};]*>\s*)?\(")
_ASSIGNED = re.compile(r"\b(" + _IDENT + r")\s*(?:\[[^\]]*\]\s*)?(?:[|^+]?=(?!=)|[({;]|$)")
_DIGITS = re.compile(r"\d+")


def secret_name(identifier: str) -> bool:
    """This name is that of a value nobody else may know or guess."""
    value = words(identifier)
    if not value or _TOKEN_TEXT.intersection(value) or value[-1] in _ABOUT_IT:
        return False
    if _SECRET_WORDS.intersection(value):
        return True
    pairs = set(zip(value, value[1:]))
    if any(second in {"key", "keys"} and first in _KEY_KINDS for first, second in pairs):
        return True
    if _NO_SESSION.intersection(value):
        return False
    return ("token" in value or "ticket" in value
            or any(first == "session" and second in {"id", "ids", "secret"} for first, second in pairs))


def _compared_secret(identifier: str) -> bool:
    """A token counts only with a word that says it is a credential: parsers compare tokens too."""
    value = words(identifier)
    return (secret_name(identifier) or "hmac" in value) and (
        not _COMPARED.intersection(value) or bool(_CREDENTIAL_KINDS.intersection(value)))


def _is_draw(match: re.Match[str]) -> bool:
    """The call makes a random value. ``GetRandomBytes`` does; ``GetClientRandom`` and ``SetRandom`` hand one over."""
    if match["method"]:
        return bool(_DRAWS.intersection(words(match["method"])))
    if not match["named"]:
        return True
    value = words(match["named"])
    if not _RANDOM.intersection(value) or {"known", "pseudo"}.intersection(value) or value[0] in {
            "set", "is", "has", "copy", "store"}:
        return False
    return value[0] != "get" or value[1:2] in ((), *((item,) for item in (*_RANDOM, "secure", "crypto")))


def _library_phases(called: str) -> set[str]:
    if _LIBRARY.match(called) is None:
        return set()
    found = {SIGNS} if _SIGN_CALL.match(called) else set()
    said = set(words(called))
    if found or _KEYED_CALL.match(called) or _NO_CIPHER_WORDS & said:
        return found
    if _BOTH_WAYS.match(called):
        return {ENCRYPTS, DECRYPTS}
    # Words such as "open" and "box" mean a cipher only in libsodium, where ``crypto_box_easy`` encrypts.
    boxes = called.startswith("crypto_")
    if said & {"decrypt", "decipher"} or boxes and said & {"open", "unseal"}:
        return {DECRYPTS}
    if said & {"encrypt", "encipher", "seal"} or boxes and said & {"easy", "secretbox", "box"}:
        return {ENCRYPTS}
    return set()


def _names(text: str) -> list[str]:
    return _IDENTIFIER.findall(text)


def _statements(body: str, start: int) -> list[tuple[int, str]]:
    result = []
    for match in re.finditer(r"[^;{}]+", body[start:]):
        text = match.group()
        result.append((start + match.start() + len(text) - len(text.lstrip()), text.strip()))
    return result


def _random_secrets(raw: str, body: str, opening: int, own: Sequence[str]) -> list[int]:
    """Where a secret gets its value from a random source, straight or through a variable."""
    sources = [match.start() for match in _RANDOM_SOURCE.finditer(body, opening + 1) if _is_draw(match)]
    sources += [match.start() for match in _RANDOM_FILE.finditer(raw, opening + 1) if body[match.start()] == "\""]
    if not sources:
        return []
    if secret_name("_".join(own)) or {"secure", "crypto", "cryptographic"}.intersection(own) and _RANDOM.intersection(own):
        return [min(sources)]
    found, taken = [], set()
    for start, text in _statements(body, opening + 1):
        names = _names(text)
        if not (any(start <= item < start + len(text) for item in sources) or taken.intersection(names)):
            continue
        if any(secret_name(item) for item in names if not re.search(r"\b" + item + r"\s*\(", text)):
            found.append(start)
        taken.update(item for item in _ASSIGNED.findall(text)[:2] if item not in _KEYWORDS)
    return found


@lru_cache(maxsize=1024)
def crypto_sites(raw: str, body: str, name: str) -> Mapping[int, frozenset[str]]:
    """Offsets in one function definition where it protects something with cryptography, each with its phases.

    ``body`` is ``raw`` with comments and literal contents blanked, ``name`` the name as this text writes it.
    """
    if _ANY.search(raw) is None:
        return {}
    opening = body.find("{")
    if opening < 0:
        return {}
    *scopes, own_name = name.replace("~", "").split("::")
    own = words(own_name)
    around = tuple(word for item in scopes for word in words(item))
    if _OTHER_CODE.intersection((*around, *own)):
        return {}
    sites: dict[int, set[str]] = {}

    def mark(offset: int, *phases: str) -> None:
        sites.setdefault(offset, set()).update(phases)

    of_file = bool(_FILE_HASH.intersection(own))
    keyed = library = False
    for match in _CALL.finditer(body, opening + 1):
        called, offset = match.group(1), match.start(1)
        if called in _KEYWORDS or called == own_name:
            continue
        if phases := _library_phases(called):
            library = True
            mark(offset, *phases)
        if _KEYED_CALL.match(called):
            keyed = True
            mark(offset, HASHES)
            continue
        password, hashed = _PASSWORD_CALL.match(called), _HASH_CALL.match(called)
        if not password and not hashed:
            continue
        end = body.find(";", offset)
        given = _names(body[match.end():end if end > 0 else len(body)])
        of_password = [item for item in given if {"password", "passwd", "passphrase", "pwd"}.intersection(words(item))]
        if password:
            keys = [item for item in given if item not in of_password and {"key", "iv"}.intersection(words(item))]
            mark(offset, DERIVES_KEY if keys or called in {"EVP_BytesToKey", "CryptDeriveKey"} else STORES_PASSWORD)
        elif of_password:
            mark(offset, STORES_PASSWORD)
        elif not of_file and (any(secret_name(item) for item in given)
                              or {"sign", "signature", "hmac", "mac", "token"}.intersection(own)):
            mark(offset, HASHES)
    for match in _CIPHER_OBJECT.finditer(body, opening + 1):
        library = True
        mark(match.start(), ENCRYPTS if match.group(2) == "En" else DECRYPTS, *([WEAK_MODE] if match.group(1) else ()))
    ciphers = any({ENCRYPTS, DECRYPTS} & phases for phases in sites.values())
    for pattern, wanted in ((_ECB, True), (_OLD_PADDING, ciphers)):
        for match in pattern.finditer(body, opening + 1):
            if wanted and match.group() != own_name:
                mark(match.start(), WEAK_MODE)
    for match in _CIPHER_CHOICE.finditer(body, opening + 1):
        library = True
        mark(match.start(), ENCRYPTS)
    if not library and (_CIPHER_NAMES.intersection(own) or _CIPHER_ALGORITHM.search(own_name)):
        change = _XORS.search(body, opening + 1)
        if change and _LOOP.search(body, opening + 1):
            mark(change.start(), OWN_CIPHER)
    for offset in _random_secrets(raw, body, opening, own):
        mark(offset, RANDOM)
    for match in _COMPARE.finditer(body, opening + 1):
        if "\"" not in match.group(1) and (keyed or any(map(_compared_secret, _names(match.group(1))))):
            mark(match.start(), COMPARES)
    for match in _NOT_TRUSTED.finditer(body, opening + 1):
        mark(match.start(), TRUSTS)
    for match in _VERIFY_CALLBACK.finditer(body, opening + 1):
        if not re.search(r"(?:nullptr|NULL)\s*$", match.group(1)):
            mark(match.start(), TRUSTS)
    if _DECIDES_TRUST.search(body, 0, opening):
        mark(0, TRUSTS)
    return {offset: frozenset(phases) for offset, phases in sorted(sites.items())}