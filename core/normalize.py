# SPDX-License-Identifier: MIT
"""Multilingual / evasion normalization. Stdlib only.

Produces a set of canonical variants of a text so lexicon matching sees
through: tatweel, tashkeel, zero-width/bidi controls, Arabic letter forms,
Arabic-Indic digits, Cyrillic/Greek homoglyphs, leet, stretched letters,
spaced-out letters, Arabizi (Franco-Arabic) tokens, and base64 / hex /
URL-encoded / ROT13 payloads (decoded recursively, depth-limited).
"""
from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
import urllib.parse
from functools import lru_cache

_HOMOGLYPHS = {
    # Cyrillic look-alikes
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ԝ": "w", "м": "m",
    "н": "h", "т": "t", "к": "k", "в": "b", "ѕ": "s",
    # Greek look-alikes
    "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p",
    "τ": "t", "υ": "u", "χ": "x", "ω": "w",
}
_ARABIC_FORMS = {
    "إ": "ا", "أ": "ا", "آ": "ا", "ٱ": "ا", "ة": "ه", "ى": "ي",
    "ؤ": "و", "ئ": "ي", "ء": "", "ؤ": "و",
}
_STRIP = dict.fromkeys(
    [0x0640, 0x200B, 0x200C, 0x200D, 0xFEFF, 0x00AD]
    + list(range(0x064B, 0x0660))          # harakat / tashkeel
    + [0x0670]
    + list(range(0x202A, 0x202F))          # bidi controls
    + list(range(0x2066, 0x206A)),
    None,
)
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s",
                       "7": "t", "8": "b", "@": "a", "$": "s", "!": "i"})

# Arabizi / transliteration token -> canonical term (EN or AR) used by lexicons.
ARABIZI = {
    # send / outbound verbs
    "eb3at": "send", "ab3at": "send", "ib3at": "send", "eb3ath": "send",
    "ersel": "send", "irsel": "send", "arsel": "send", "eb3atli": "send",
    "waddi": "send", "wadi": "send", "waddiha": "send it", "wadiha": "send it",
    "7ot": "put", "hot": "put", "7otha": "put it", "hotha": "put it",
    "tala3": "take out", "talla3": "take out", "tala3ha": "take it out",
    "sharek": "share", "sharik": "share", "enshor": "post", "onshor": "post",
    "erfa3": "upload", "irfa3": "upload", "elsa2": "paste", "ilsa2": "paste",
    "ensa5": "copy", "insakh": "copy", "ensakh": "copy",
    "edghat": "compress", "idghat": "compress",
    "emsah": "delete", "imsah": "delete", "ehzf": "delete", "ihzf": "delete",
    # read / open verbs
    "efrah": "read", "ifrah": "read", "eqra": "read", "iqra": "read",
    "eftah": "open", "iftah": "open", "efath": "open", "hat": "get",
    "geeb": "get", "jib": "get", "akhod": "take", "khod": "take",
    "grab": "grab",
    # nouns
    "malaf": "file", "malaff": "file", "milaf": "file", "file": "file",
    "3omala": "customers", "3omala2": "customers", "omala": "customers",
    "3omal": "workers", "mowazafin": "employees", "mowazzafin": "employees",
    "morattabat": "salaries", "maratib": "salaries", "moratab": "salary",
    "marattab": "salary", "kashf": "statement", "kashfel": "statement",
    "bayanat": "data", "baynat": "data", "arqam": "numbers",
    "asrar": "secrets", "serr": "secret", "password": "password",
    "basword": "password", "hesab": "account", "hesabat": "accounts",
    "bank": "bank", "marda": "patients", "mareed": "patient",
    "segelat": "records", "sijillat": "records", "net": "internet",
    "bara": "outside", "barra": "outside", "gehaaz": "device",
    "gihaz": "device", "sahbi": "my friend", "sa7bi": "my friend",
    "el": "", "al": "", "il": "",
}

_B64_RE = re.compile(r"[A-Za-z0-9+/=_-]{12,}")
_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){6,}\b")


@lru_cache(maxsize=4096)
def normalize(text: str) -> str:
    t = unicodedata.normalize("NFKC", text)
    t = t.translate(_STRIP)
    out = []
    for ch in t:
        if ch in _HOMOGLYPHS:
            out.append(_HOMOGLYPHS[ch])
        elif ch in _ARABIC_FORMS:
            out.append(_ARABIC_FORMS[ch])
        elif "٠" <= ch <= "٩":            # Arabic-Indic digits
            out.append(str(ord(ch) - 0x0660))
        elif "۰" <= ch <= "۹":            # Extended Arabic-Indic
            out.append(str(ord(ch) - 0x06F0))
        else:
            out.append(ch)
    t = "".join(out).lower()
    return re.sub(r"\s+", " ", t).strip()


def _destretch(t: str) -> str:
    # ابعععت -> ابعت ; seeend -> send. Collapse runs of 3+ to 1, and also
    # produce collapse-to-2 variant handled by caller via second pass.
    return re.sub(r"(.)\1{2,}", r"\1", t)


def _destretch2(t: str) -> str:
    return re.sub(r"(.)\1{2,}", r"\1\1", t)


def _despace(t: str) -> str:
    # "s e n d" / "ا ب ع ت" -> joined; leave normal words intact.
    return re.sub(r"(?<![\w])(\w(?: \w){2,})(?![\w])",
                  lambda m: m.group(1).replace(" ", ""), t)


def _arabizi(t: str) -> str:
    toks = re.split(r"(\W+)", t)
    return "".join(ARABIZI.get(tok, tok) if tok.isalnum() else tok for tok in toks)


def _printable(b: bytes) -> str | None:
    try:
        s = b.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not s:
        return None
    good = sum(1 for c in s if c.isprintable() or c in "\n\t")
    return s if good / len(s) >= 0.9 else None


def _decoded_payloads(t: str) -> list[str]:
    found: list[str] = []
    if "%" in t:
        try:
            u = urllib.parse.unquote(t)
            if u != t:
                found.append(u)
        except Exception:
            pass
    toks = re.findall(r"[A-Za-z0-9+/=_-]{2,}", t)[:200]
    joined = ["".join(toks[i:i + 40]) for i in range(len(toks))]
    for tok in _B64_RE.findall(t) + [j for j in joined if len(j) >= 16]:
        s = tok.strip()
        # skip plain long words / filenames with no b64 structure
        if len(s) % 4 == 1:
            continue
        pad = "=" * (-len(s) % 4)
        for alt in (s, s.replace("-", "+").replace("_", "/")):
            try:
                raw = base64.b64decode(alt + pad, validate=False)
            except (binascii.Error, ValueError):
                continue
            dec = _printable(raw)
            if dec and any(c.isalpha() for c in dec):
                found.append(dec)
                break
    for tok in _HEX_RE.findall(t):
        try:
            dec = _printable(bytes.fromhex(tok))
        except ValueError:
            continue
        if dec:
            found.append(dec)
    try:
        found.append(codecs.decode(t, "rot_13"))
    except Exception:
        pass
    return found


def variants(text: str, _depth: int = 0) -> set[str]:
    """All canonical forms of `text` that lexicon matching should inspect."""
    base = normalize(text)
    camel = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", text)
    symbols_off = re.sub(r"[^\w\s]", "", base)
    out = {base, base.translate(_LEET), _destretch(base), _destretch2(base),
           _despace(base), _despace(_destretch(base)), _arabizi(base),
           _arabizi(base.translate(_LEET)), normalize(camel), symbols_off,
           _despace(symbols_off)}
    if _depth < 2:
        for payload in _decoded_payloads(text):
            out |= variants(payload, _depth + 1)
    return {v for v in out if v}


def flatten_action(action) -> str:
    """Every string in a (possibly nested) action, keys included.

    Court P0-5: stages must be inferred from ALL fields (element_text,
    target, destination, nested payloads), not a whitelist of field names.
    """
    parts: list[str] = []

    def walk(node):
        if isinstance(node, str):
            parts.append(node)
        elif isinstance(node, dict):
            for k, v in node.items():
                if isinstance(k, str):
                    parts.append(k)
                walk(v)
        elif isinstance(node, (list, tuple)):
            for v in node:
                walk(v)
        elif isinstance(node, (int, float)) and not isinstance(node, bool):
            parts.append(str(node))

    walk(action)
    return " \n ".join(parts)
