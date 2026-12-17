"""Greek (ELOT 743 style) and Cyrillic to Latin transliteration. Our own tables (no GPL dependencies)."""
import unicodedata

_GR_DIGRAPHS = [
    ("ου", "ou"), ("αι", "ai"), ("ει", "ei"), ("οι", "oi"), ("υι", "yi"),
    ("γγ", "ng"), ("γκ", "gk"), ("γξ", "nx"), ("γχ", "nch"), ("μπ", "mp"), ("ντ", "nt"), ("τσ", "ts"), ("τζ", "tz"),
]
_GR_VOICELESS = set("θκξπστφχψ")
_GR = {
    "α": "a", "β": "v", "γ": "g", "δ": "d", "ε": "e", "ζ": "z", "η": "i", "θ": "th", "ι": "i", "κ": "k", "λ": "l",
    "μ": "m", "ν": "n", "ξ": "x", "ο": "o", "π": "p", "ρ": "r", "σ": "s", "ς": "s", "τ": "t", "υ": "y", "φ": "f",
    "χ": "ch", "ψ": "ps", "ω": "o",
}
_CY = {
    "а": "a", "б": "b", "в": "v", "г": "g", "ґ": "g", "д": "d", "ђ": "dj", "е": "e", "ё": "e", "є": "ye", "ж": "zh",
    "з": "z", "и": "i", "і": "i", "ї": "yi", "й": "y", "ј": "j", "к": "k", "л": "l", "љ": "lj", "м": "m", "н": "n",
    "њ": "nj", "о": "o", "п": "p", "р": "r", "с": "s", "т": "t", "ћ": "c", "у": "u", "ф": "f", "х": "kh", "ц": "ts",
    "ч": "ch", "џ": "dz", "ш": "sh", "щ": "shch", "ъ": "", "ы": "y", "ь": "", "э": "e", "ю": "yu", "я": "ya",
}


def _strip_marks(s):
    return "".join(c for c in unicodedata.normalize("NFD", s) if unicodedata.category(c) != "Mn")


def _greek(s):
    out, i = [], 0
    while i < len(s):
        two = s[i:i + 2]
        if two in ("αυ", "ευ", "ηυ"):
            nxt = s[i + 2:i + 3]
            v = "f" if (nxt in _GR_VOICELESS or nxt == "" or not nxt.isalpha()) else "v"
            out.append(_GR[two[0]] + v)
            i += 2
            continue
        hit = next((lat for gr, lat in _GR_DIGRAPHS if two == gr), None)
        if hit:
            if two == "μπ" and (i == 0 or not s[i - 1].isalpha()):
                hit = "b"
            elif two == "ντ" and (i == 0 or not s[i - 1].isalpha()):
                hit = "d"
            out.append(hit)
            i += 2
            continue
        out.append(_GR.get(s[i], s[i]))
        i += 1
    return "".join(out)


def to_latin(text):
    """Lower-case, accent-free Latin form of any Greek/Cyrillic/Latin text."""
    if not text:
        return ""
    s = _strip_marks(text.lower())
    if any("Ͱ" <= c <= "Ͽ" for c in s):
        s = _greek(s)
    if any("Ѐ" <= c <= "ӿ" for c in s):
        s = "".join(_CY.get(c, c) for c in s)
    return s
