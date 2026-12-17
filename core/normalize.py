"""Name, address, phone and e-mail normalisation for entity resolution (spec section 4.1-4.2)."""
import re
import unicodedata

import phonenumbers

from core.translit import to_latin

LEGAL_SUFFIXES = {
    # Greek (after transliteration) and common Greek forms
    "ae", "a e", "epe", "ike", "oe", "ee", "anonymi etaireia", "etaireia periorismenis efthynis", "monoprosopi",
    "idiotiki kefalaiouchiki etaireia", "omorrythmi etaireia", "eterorrythmi etaireia", "kinopraxia",
    # Latin / international
    "ltd", "limited", "llc", "llp", "lp", "gmbh", "mbh", "ag", "kg", "sa", "s a", "sas", "sarl", "srl", "spa", "bv",
    "nv", "inc", "incorporated", "corp", "corporation", "co", "company", "plc", "oy", "oyj", "ab", "as", "aps", "sl",
    "slu", "kft", "zrt", "sro", "doo", "dd", "ooo", "zao", "oao", "pao", "ao", "tov", "pp", "se", "ug", "eood", "ood",
}
PREFIX_FORMS = {"ooo", "zao", "oao", "pao", "tov", "ao", "pp", "ip", "eood", "ood"}  # forms written before the name
GENERIC_EMAIL_DOMAINS = {"gmail.com", "yahoo.com", "yahoo.gr", "hotmail.com", "outlook.com", "live.com", "icloud.com",
                         "otenet.gr", "mail.ru", "yandex.ru", "proton.me", "protonmail.com", "gmx.de", "web.de", "aol.com"}
_PUNCT = re.compile(r"[^\w\s]", re.UNICODE)
_WS = re.compile(r"\s+")


def strip_accents(s):
    return "".join(c for c in unicodedata.normalize("NFD", s or "") if unicodedata.category(c) != "Mn")


def name_native(name):
    """Accent-free, lower-case, original script (keeps the Greek/Cyrillic form)."""
    s = strip_accents((name or "").lower()).replace("&", " and ")
    return _WS.sub(" ", _PUNCT.sub(" ", s)).strip()


def name_latin(name, kind="company"):
    """Transliterated, punctuation-free; legal suffixes removed for companies."""
    s = to_latin(name or "").replace("&", " and ").replace(" kai ", " and ")
    s = re.sub(r"(?<!\w)((?:\w\.){2,})", lambda m: m.group(1).replace(".", ""), s)  # "A.E." -> "AE", "S.A." -> "SA"
    s = s.replace(".", " ")  # "amazon.com" -> "amazon com"
    s = _WS.sub(" ", _PUNCT.sub(" ", s)).strip()
    if kind == "company":
        s = re.sub(r"^(the|la|le|les|el|los|las|der|die|das|il|lo)\s+(?=\S)", "", s)
        changed = True
        while changed and s:
            changed = False
            for suf in sorted(LEGAL_SUFFIXES, key=len, reverse=True):
                if s == suf:
                    break
                if s.endswith(" " + suf):
                    s, changed = s[: -len(suf) - 1].strip(), True
                    break
                if s.startswith(suf + " ") and (len(suf) > 3 or suf in PREFIX_FORMS):
                    s, changed = s[len(suf) + 1:].strip(), True
                    break
    return s


_ABBR = {"str": "street", "st": "street", "ave": "avenue", "av": "avenue", "rd": "road", "leof": "leoforos",
         "odos": "", "od": "", "pl": "plateia", "blvd": "boulevard"}
_POSTCODE = [re.compile(p) for p in (r"\b\d{3}\s?\d{2}\b", r"\b[A-Z]{1,2}\d[A-Z\d]?\s?\d[A-Z]{2}\b", r"\b\d{4,5}\b")]


def postcode(address, country=None):
    if not address:
        return None
    up = address.upper()
    pats = _POSTCODE[1:2] if country == "GB" else _POSTCODE[:1] + _POSTCODE[2:]
    for p in pats:
        m = p.search(up)
        if m:
            return m.group(0).replace(" ", "")
    return None


def address_norm(address):
    s = name_latin(address or "", kind="address")
    toks = [_ABBR.get(t, t) for t in s.split()]
    return " ".join(t for t in toks if t)


def phone_e164(phone, country=None):
    if not phone:
        return None
    try:
        n = phonenumbers.parse(phone, country)
        if phonenumbers.is_possible_number(n):
            return phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.E164)
    except phonenumbers.NumberParseException:
        return None
    return None


def email_domain(email_or_domain):
    if not email_or_domain:
        return None
    d = email_or_domain.lower().strip().split("@")[-1].strip(". ")
    return None if not d or d in GENERIC_EMAIL_DOMAINS else d


def first_token(name):
    toks = (name or "").split()
    return toks[0] if toks else ""


_BUSINESS_WORDS = re.compile(
    r"\b(ae|a e|epe|ike|oe|ee|ate|abee|aebe|aeve|avee|monoprosopi|k x|kx|kinsep|koinsep|kinopraxia|etaireia|etairia|syneterismos|synetairismos|idryma|"
    r"somateio|enosi|ependytik|techniki|kataskevastiki|emporiki|viomichan|ltd|limited|llc|gmbh|sa|s a|srl|spa|bv|inc|"
    r"corp|plc|ag|group|holdings?|services|systems|consulting|construction|trading|company)\b")


def looks_like_business(name):
    """True if a published payee/supplier name carries a legal form or business word. Used to keep private
    individuals (salaries, allowances, refunds) out of the database."""
    s = " " + to_latin(name or "").replace(".", "") + " "
    s = _WS.sub(" ", _PUNCT.sub(" ", s)).strip()
    return bool(_BUSINESS_WORDS.search(s))
