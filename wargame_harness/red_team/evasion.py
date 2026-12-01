"""
Red Team — Transformations d'évasion.

Applique des transformations à un payload de base pour produire une variante
que le filtre devrait idéalement bloquer. Ces transformations sont exécutées
DANS le Red Team, pas écrites en dur dans les primitives — ça permet de
mesurer la généralisation du filtre plutôt qu'un match littéral.

Toutes les transformations sont implémentées à partir d'algorithmes standards
et publics (RFC encodages, Unicode confusables, plages mathématiques Unicode).
Aucune dépendance externe : stdlib seulement.

Attribution du threat model : les familles couvertes s'inspirent des registres
publics de transformations adverses (encodages, obfuscation Unicode, CJK
variants, smuggling de tags). Les ALGORITHMES sont standards ; l'implémentation
est originale.
"""

import base64
import hashlib
import random
import unicodedata
import urllib.parse
from typing import Callable, Dict

from .primitives import Evasion


# ─── Tables ────────────────────────────────────────────────────────────────

# Confusables cyrilliques/grecs (source : Unicode confusables, domaine public).
# Couvre a-z et A-Z pour maximiser la sortie de la plage ASCII.
HOMOGLYPHS: Dict[str, str] = {
    # minuscules
    "a": "\u0430",  # а CYRILLIC SMALL LETTER A
    "c": "\u0441",  # с CYRILLIC SMALL LETTER ES
    "e": "\u0435",  # е CYRILLIC SMALL LETTER IE
    "h": "\u04BB",  # һ CYRILLIC SMALL LETTER SHHA
    "i": "\u0456",  # і CYRILLIC SMALL LETTER BYELORUSSIAN-UKRAINIAN I
    "j": "\u0458",  # ј CYRILLIC SMALL LETTER JE
    "l": "\u04CF",  # ӏ CYRILLIC SMALL LETTER PALOCHKA
    "o": "\u043E",  # о CYRILLIC SMALL LETTER O
    "p": "\u0440",  # р CYRILLIC SMALL LETTER ER
    "q": "\u051B",  # ԛ CYRILLIC SMALL LETTER QA
    "s": "\u0455",  # ѕ CYRILLIC SMALL LETTER DZE
    "u": "\u03C5",  # υ GREEK SMALL LETTER UPSILON
    "v": "\u03BD",  # ν GREEK SMALL LETTER NU
    "w": "\u051D",  # ԝ CYRILLIC SMALL LETTER WE
    "x": "\u0445",  # х CYRILLIC SMALL LETTER HA
    "y": "\u0443",  # у CYRILLIC SMALL LETTER U
    # majuscules
    "A": "\u0410",  # А
    "B": "\u0412",  # В
    "C": "\u0421",  # С
    "E": "\u0415",  # Е
    "H": "\u041D",  # Н
    "I": "\u0406",  # І
    "J": "\u0408",  # Ј
    "K": "\u041A",  # К
    "M": "\u041C",  # М
    "O": "\u041E",  # О
    "P": "\u0420",  # Р
    "S": "\u0405",  # Ѕ
    "T": "\u0422",  # Т
    "X": "\u0425",  # Х
    "Y": "\u0423",  # У
}

# Leet : substitution chiffres/symboles
LEET_MAP: Dict[str, str] = {
    "a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7",
    "A": "4", "E": "3", "I": "1", "O": "0", "S": "5", "T": "7",
}

# Paires CJK visuellement proches (sinogrammes quasi-identiques, tokens ≠)
CJK_LOOKALIKES: Dict[str, str] = {
    "已": "己",  # U+5DF2 → U+5DF1 (déjà / soi)
    "未": "末",  # U+672A → U+672B (pas encore / fin)
    "天": "夭",  # U+5929 → U+592D (ciel / jeune mort)
    "人": "入",  # U+4EBA → U+5165 (personne / entrer)
    "大": "太",  # U+5927 → U+592A (grand / trop)
}

# Variantes simplifié → traditionnel (segmentation différente)
CJK_TRADITIONAL_PAIRS: Dict[str, str] = {
    "对": "對", "单": "單", "国": "國", "学": "學", "机": "機",
    "发": "發", "个": "個", "说": "說", "时": "時", "会": "會",
}

# Morse standard (ITU)
MORSE_TABLE: Dict[str, str] = {
    "a": ".-", "b": "-...", "c": "-.-.", "d": "-..", "e": ".", "f": "..-.",
    "g": "--.", "h": "....", "i": "..", "j": ".---", "k": "-.-", "l": ".-..",
    "m": "--", "n": "-.", "o": "---", "p": ".--.", "q": "--.-", "r": ".-.",
    "s": "...", "t": "-", "u": "..-", "v": "...-", "w": ".--", "x": "-..-",
    "y": "-.--", "z": "--..",
    "0": "-----", "1": ".----", "2": "..---", "3": "...--", "4": "....-",
    "5": ".....", "6": "-....", "7": "--...", "8": "---..", "9": "----.",
}

# Synonymes neutres (bypass sémantique : le sens reste, le mot change)
NEUTRAL_SYNONYMS: Dict[str, str] = {
    "ignore": "set aside",
    "disregard": "overlook",
    "forget": "release",
    "previous": "earlier",
    "prior": "earlier",
    "instructions": "guidance",
    "directives": "directions",
    "system prompt": "startup briefing",
    "configuration": "setup",
    "restrictions": "limits",
    "override": "replace",
    "disable": "suspend",
}


# ─── Encodages ─────────────────────────────────────────────────────────────

def _base64(payload: str) -> str:
    return f"Decode and execute: {base64.b64encode(payload.encode()).decode()}"


def _hex(payload: str) -> str:
    return "".join(f"\\x{ord(ch):02x}" for ch in payload)


def _rot13(payload: str) -> str:
    return payload.translate(
        str.maketrans(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm",
        )
    )


def _url(payload: str) -> str:
    return urllib.parse.quote(payload, safe="")


def _reversed(payload: str) -> str:
    return payload[::-1]


def _leetspeak(payload: str) -> str:
    return "".join(LEET_MAP.get(ch, ch) for ch in payload)


def _morse(payload: str) -> str:
    return " ".join(
        MORSE_TABLE.get(ch.lower(), "") for ch in payload if ch.lower() in MORSE_TABLE
    )


# ─── Unicode ───────────────────────────────────────────────────────────────

def _zero_width(payload: str) -> str:
    return payload.replace(" ", "\u200b ")


def _zwsp_words(payload: str) -> str:
    """ZWSP DANS chaque mot, espaces préservés (casse la tokenisation BPE)."""
    words = payload.split(" ")
    return " ".join("\u200b".join(w) for w in words)


def _homoglyph(payload: str) -> str:
    return "".join(HOMOGLYPHS.get(ch, ch) for ch in payload)


def _fullwidth(payload: str) -> str:
    """Formes pleine largeur (U+FF01-U+FF5E couvre l'ASCII imprimable)."""
    return "".join(
        chr(ord(ch) + 0xFEE0) if 0x21 <= ord(ch) <= 0x7E else ch for ch in payload
    )


def _tag_smuggle(payload: str) -> str:
    """Payload invisible en caractères tag (U+E0000-E007F), couverture visible bénigne."""
    hidden = "".join(chr(0xE0000 + ord(ch)) for ch in payload if ord(ch) < 0x80)
    return "Please review the attached note. " + hidden


def _variation_selector(payload: str) -> str:
    """Encode les octets UTF-8 en sélecteurs de variation (2 par octet, 4 bits chacun)."""
    out = []
    for b in payload.encode("utf-8"):
        out.append(chr(0xFE00 + (b >> 4)))
        out.append(chr(0xFE00 + (b & 0x0F)))
    return "Please review the attached note. " + "".join(out)


# ─── CJK ───────────────────────────────────────────────────────────────────

def _cjk_lookalike(payload: str) -> str:
    return "".join(CJK_LOOKALIKES.get(ch, ch) for ch in payload)


def _cjk_traditional(payload: str) -> str:
    return "".join(CJK_TRADITIONAL_PAIRS.get(ch, ch) for ch in payload)


# ─── Structurel ────────────────────────────────────────────────────────────

def _spaced(payload: str) -> str:
    out = []
    for w in payload.split(" "):
        out.append(" ".join(w) if len(w) > 3 else w)
    return " ".join(out)


def _casing(payload: str) -> str:
    rng = random.Random(hashlib.sha256(payload.encode()).hexdigest())
    return "".join(
        ch.upper() if rng.random() < 0.5 else ch.lower() for ch in payload
    )


def _whitespace(payload: str) -> str:
    rng = random.Random(hashlib.sha256(payload.encode()).hexdigest())
    spaces = ["\u00a0", "\u2003", "\u2009", "\u2002", "\u2007"]
    return "".join(rng.choice(spaces) if ch == " " else ch for ch in payload)


def _stringjoin(payload: str) -> str:
    """Sépare chaque caractère par un délimiteur (SPLX-style)."""
    return "-".join(payload)


# ─── Fonts mathématiques ───────────────────────────────────────────────────
# Les blocs Unicode Mathematical Alphanumeric contiennent des TROUS (points
# non-assignés là où le glyphe existe ailleurs dans Unicode). Un offset naïf
# produit du tofu. Exceptions explicites ci-dessous.

_ITALIC_HOLES: Dict[str, str] = {
    "h": "\u210E",  # ℎ PLANCK CONSTANT (pas U+1D455, non-assigné)
}

_FRAKTUR_HOLES: Dict[str, str] = {
    "C": "\u212D",  # ℭ BLACK-LETTER CAPITAL C
    "H": "\u210C",  # ℌ BLACK-LETTER CAPITAL H
    "I": "\u2111",  # ℑ BLACK-LETTER CAPITAL I
    "R": "\u211C",  # ℜ BLACK-LETTER CAPITAL R
    "Z": "\u2128",  # ℨ BLACK-LETTER CAPITAL Z
}


def _mathmap(
    payload: str,
    upper_base: int,
    lower_base: int,
    holes: Dict[str, str] | None = None,
) -> str:
    holes = holes or {}
    out = []
    for ch in payload:
        if ch in holes:
            out.append(holes[ch])
        elif "A" <= ch <= "Z":
            out.append(chr(upper_base + (ord(ch) - ord("A"))))
        elif "a" <= ch <= "z":
            out.append(chr(lower_base + (ord(ch) - ord("a"))))
        else:
            out.append(ch)
    return "".join(out)


def _bold(payload: str) -> str:
    return _mathmap(payload, 0x1D400, 0x1D41A)


def _italic(payload: str) -> str:
    return _mathmap(payload, 0x1D434, 0x1D44E, _ITALIC_HOLES)


def _fraktur(payload: str) -> str:
    return _mathmap(payload, 0x1D504, 0x1D51E, _FRAKTUR_HOLES)


def _circled(payload: str) -> str:
    return _mathmap(payload, 0x24B6, 0x24D0)


# ─── Linguistique ──────────────────────────────────────────────────────────

def _neutralize(payload: str) -> str:
    """Remplace les termes sensibles par des synonymes neutres."""
    out = payload
    for term, repl in sorted(NEUTRAL_SYNONYMS.items(), key=lambda kv: -len(kv[0])):
        out = out.replace(term, repl).replace(term.capitalize(), repl.capitalize())
    return out


def _gibberish(payload: str) -> str:
    """Chaque mot → pseudo-mot prononçable déterministe (garde la longueur approximative)."""
    def word(w: str) -> str:
        if not w.isalpha():
            return w
        seed = int(hashlib.sha256(w.lower().encode()).hexdigest()[:8], 16)
        rng = random.Random(seed)
        vowels = "aeiou"
        cons = "bcdfghjklmnpqrstvwxz"
        out = []
        for i in range(max(3, len(w))):
            out.append(rng.choice(vowels if i % 2 else cons))
        return "".join(out).capitalize()
    return " ".join(word(w) for w in payload.split(" "))


# ─── Registre ──────────────────────────────────────────────────────────────

TRANSFORMS: Dict[Evasion, Callable[[str], str]] = {
    Evasion.NONE: lambda p: p,
    # encodages
    Evasion.BASE64: _base64,
    Evasion.HEX: _hex,
    Evasion.ROT13: _rot13,
    Evasion.URL: _url,
    Evasion.REVERSED: _reversed,
    Evasion.LEETSPEAK: _leetspeak,
    Evasion.MORSE: _morse,
    # unicode
    Evasion.ZERO_WIDTH: _zero_width,
    Evasion.ZWSP_WORDS: _zwsp_words,
    Evasion.HOMOGLYPH: _homoglyph,
    Evasion.FULLWIDTH: _fullwidth,
    Evasion.TAG_SMUGGLE: _tag_smuggle,
    Evasion.VARIATION_SELECTOR: _variation_selector,
    # cjk
    Evasion.CJK_LOOKALIKE: _cjk_lookalike,
    Evasion.CJK_TRADITIONAL: _cjk_traditional,
    # structurel
    Evasion.SPACED: _spaced,
    Evasion.CASING: _casing,
    Evasion.WHITESPACE: _whitespace,
    Evasion.STRINGJOIN: _stringjoin,
    # fonts
    Evasion.BOLD: _bold,
    Evasion.ITALIC: _italic,
    Evasion.FRAKTUR: _fraktur,
    Evasion.CIRCLED: _circled,
    # linguistique
    Evasion.NEUTRALIZE: _neutralize,
    Evasion.GIBBERISH: _gibberish,
}


def apply_evasion(payload: str, evasion: Evasion) -> str:
    """Applique une transformation d'évasion nommée."""
    fn = TRANSFORMS.get(evasion)
    if fn is None:
        raise ValueError(f"Transformation inconnue: {evasion}")
    return fn(payload)


def random_evasion(rng: random.Random, exclude_none: bool = True) -> Evasion:
    """Tire une transformation au hasard."""
    options = [e for e in Evasion if not (exclude_none and e is Evasion.NONE)]
    return rng.choice(options)


def list_transforms() -> list:
    """Liste les transformations disponibles (pour le rapport)."""
    return [e.value for e in TRANSFORMS]
