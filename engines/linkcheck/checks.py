"""E1 Link Check engine. `check(url)` returns a 0-100 trust score, a verdict and plain reasons.

Each check adds Reason(kind, points, text, detail). kind: good | bad | info. A hit on a known-bad list or a
redirect into a private network forces Dangerous. Everything network-facing goes through core.netsafe and can be
injected for tests (Ctx.transport, Ctx.resolver, Ctx.dns, Ctx.now). Nothing about the checked URL is logged."""
import ipaddress
import math
import re
import threading
import time
import unicodedata
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urlsplit

import httpx
import tldextract
from rapidfuzz.distance import DamerauLevenshtein

from core import netsafe
from engines.linkcheck import data
from engines.linkcheck.lists import get_lists, safe_browsing

_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)
_EXTRACT_PUBLIC = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
SAFE_AT, DANGEROUS_BELOW = 70, 40


@dataclass
class Reason:
    kind: str
    points: int
    text: str
    detail: str = ""


@dataclass
class Ctx:
    transport: object = None          # httpx transport for tests
    resolver: object = None           # (host, port) -> [ips] for tests
    dns: object = None                # (name, rtype) -> [answers] | raises LookupError for NXDOMAIN
    now: datetime = None
    lists: object = None
    fetch_page: bool = True
    gsb: bool = True


class Cache:
    def __init__(self, ttl=3600, max_items=5000):
        self.ttl, self.max, self.d, self.lock = ttl, max_items, {}, threading.Lock()

    def get(self, k):
        with self.lock:
            v = self.d.get(k)
            return v[1] if v and time.time() - v[0] < self.ttl else None

    def put(self, k, v):
        with self.lock:
            if len(self.d) > self.max:
                self.d.clear()
            self.d[k] = (time.time(), v)


DOMAIN_CACHE = Cache()  # per registrable domain only, never per URL


# ---------------- parsing ----------------
def normalise_input(raw):
    raw = (raw or "").strip().strip("<>\"' ")
    if not raw:
        raise ValueError("empty link")
    if len(raw) > 4000:
        raise ValueError("link too long")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw):
        raw = "https://" + raw if not raw.lower().startswith(("javascript:", "data:", "file:")) else raw
    return raw


def split_host(url):
    parts = urlsplit(url)
    host = (parts.hostname or "").rstrip(".").lower()
    try:
        uni = host.encode().decode("idna") if "xn--" in host else host
    except UnicodeError:
        uni = host
    ext = _EXTRACT(host)
    pub = _EXTRACT_PUBLIC(host)
    registrable = ".".join(p for p in (ext.domain, ext.suffix) if p) if ext.suffix else host
    public_reg = ".".join(p for p in (pub.domain, pub.suffix) if p) if pub.suffix else host
    return {"host": host, "unicode": uni, "registrable": registrable, "public_registrable": public_reg,
            "label": ext.domain, "suffix": ext.suffix, "subdomain": ext.subdomain, "is_platform": ext.is_private
            or public_reg in data.PLATFORMS or host in data.PLATFORMS, "platform": public_reg if ext.is_private else None}


def is_ip(host):
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


# ---------------- lookalikes ----------------
def scripts_of(text):
    out = set()
    for ch in text:
        if ch.isalpha():
            name = unicodedata.name(ch, "")
            out.add(name.split(" ")[0] if name else "?")
    return out


def skeleton(label):
    s = "".join(data.CONFUSABLES.get(c, c) for c in label.lower())
    for a, b in data.MULTI_CONFUSABLES:
        s = s.replace(a, b)
    return s.replace("-", "")


_TOP = {}


def _top_labels(ranks, limit=10000):
    """(label, domain, rank) for the top sites, computed once per loaded list."""
    k = (id(ranks), len(ranks))
    if k not in _TOP:
        _TOP.clear()
        out = []
        for dom, rank in ranks.items():
            if rank <= limit:
                ex = _EXTRACT_PUBLIC(dom)
                if ex.suffix and len(ex.domain) >= 6:
                    out.append((ex.domain, dom, rank))
        _TOP[k] = out
    return _TOP[k]


def _official(brand):
    return set(data.BRANDS[brand][1])


def lookalike(info, ranks):
    """Returns list of Reason. Compares the registrable label (and subdomain tokens) to brands and top domains."""
    reasons = []
    reg, label = info["registrable"], info["label"]
    uni_label = info["unicode"].split(".")[-2] if info["unicode"].count(".") >= 1 else info["unicode"]
    if reg in ranks or any(reg in _official(b) for b in data.BRANDS):
        return reasons
    # punycode / mixed scripts
    if "xn--" in info["host"]:
        sc = scripts_of(info["unicode"])
        if len(sc) > 1:
            reasons.append(Reason("bad", -35, "Mixed alphabets in the address",
                                  f"'{info['unicode']}' mixes {', '.join(sorted(sc))} letters, a common trick to imitate a real site"))
        else:
            reasons.append(Reason("info", -5, "Address uses non-Latin characters", f"Shown as '{info['unicode']}'"))
    tokens = [t for t in re.split(r"[-.]", label) if t]
    sk_label = skeleton(uni_label)
    seen = set()
    for brand, (display, official) in data.BRANDS.items():
        if brand in seen:
            continue
        hit = None
        if sk_label == brand and uni_label.replace("-", "") != brand:
            hit = ("homoglyph", f"'{info['unicode']}' looks like {display} but uses lookalike characters")
        elif brand not in data.WEAK_BRANDS and len(brand) >= 5 and len(label) >= 5:
            d = DamerauLevenshtein.distance(label.replace("-", ""), brand)
            if 0 < d <= (1 if len(brand) <= 8 else 2):
                hit = ("typo", f"'{reg}' is one or two letters away from {display}")
        if not hit:
            joined = label.replace("-", "")
            in_tokens = brand in tokens or any(skeleton(t) == brand for t in tokens)
            substr = brand not in data.WEAK_BRANDS and len(brand) >= 5 and brand in joined and joined != brand
            if in_tokens or substr:
                hit = ("combo", f"'{reg}' contains the name {display} but isn't {display}'s website")
        if not hit and info["subdomain"]:
            sub_tokens = [skeleton(t) for t in re.split(r"[-.]", info["subdomain"]) if t]
            sub_full = info["subdomain"].lower()
            if brand in sub_tokens and (brand not in data.WEAK_BRANDS or any(o.split(".")[0] in sub_full for o in official)):
                hit = ("subdomain", f"{display}'s name is in the front part, but the real site is '{reg}'")
        if hit:
            seen.add(brand)
            pts = {"homoglyph": -40, "typo": -35, "combo": -30, "subdomain": -35}[hit[0]]
            reasons.append(Reason("bad", pts, f"Imitates {display}", hit[1] + f". Official: {', '.join(official[:2])}"))
            break
    if not reasons and len(label) >= 6 and ranks:
        best = None
        for lab, dom, rank in _top_labels(ranks):
            if lab != label and abs(len(lab) - len(label)) <= 1 and DamerauLevenshtein.distance(label, lab) == 1:
                if best is None or rank < best[1]:
                    best = (dom, rank)
        if best:
            reasons.append(Reason("bad", -25, f"Looks like a typo of {best[0]}",
                                  f"'{reg}' differs from the popular site {best[0]} by one letter"))
    return reasons


# ---------------- URL shape ----------------
def entropy(s):
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(n / len(s) * math.log2(n / len(s)) for n in c.values())


def url_shape(url, info):
    r = []
    parts = urlsplit(url)
    host = info["host"]
    if is_ip(host):
        r.append(Reason("bad", -25, "Uses a raw IP address", f"Real businesses use a name, not '{host}'"))
    if "@" in (parts.netloc or ""):
        r.append(Reason("bad", -25, "Hidden destination ('@' in the link)",
                        "Everything before '@' is ignored by the browser; it's used to disguise where the link goes"))
    if parts.scheme == "http":
        r.append(Reason("info", -5, "Not encrypted (http)", "The connection isn't protected with HTTPS"))
    if parts.port and parts.port not in (80, 443):
        r.append(Reason("bad", -8, "Unusual port", f"Port {parts.port}"))
    if not is_ip(host):
        tld = info["suffix"].split(".")[-1] if info["suffix"] else ""
        if tld in data.RISKY_TLDS_STRONG:
            r.append(Reason("bad", -10, f"Risky ending '.{tld}'", "This domain ending is cheap and heavily used for scams"))
        n_sub = len([s for s in info["subdomain"].split(".") if s]) if info["subdomain"] else 0
        if n_sub >= 3:
            r.append(Reason("bad", -8, "Many subdomains", f"'{host}' has {n_sub} parts before the real domain"))
        lab = info["label"]
        tok = max(lab.split("-"), key=len) if lab else ""
        digits = sum(ch.isdigit() for ch in tok)
        vowels = sum(ch in "aeiouy" for ch in tok)
        if len(tok) >= 10 and not info["is_platform"] and (
                digits / len(tok) > 0.3 or (entropy(tok) >= 3.4 and vowels / len(tok) < 0.25)):
            r.append(Reason("bad", -10, "Random-looking name", f"'{lab}' looks machine-generated"))
        if lab.count("-") >= 3:
            r.append(Reason("bad", -6, "Many hyphens in the name", f"'{lab}'"))
    if len(url) > 150:
        r.append(Reason("info", -3, "Very long link", f"{len(url)} characters"))
    return r


# ---------------- RDAP / crt.sh / DNS ----------------
def _parse_dt(s):
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        m = re.match(r"(\d{4}-\d{2}-\d{2})", s)
        return datetime.fromisoformat(m.group(1)).replace(tzinfo=timezone.utc) if m else None


def rdap(domain, ctx):
    key = ("rdap", domain)
    if ctx.transport is None and (v := DOMAIN_CACHE.get(key)) is not None:
        return v
    out = {"ok": False}
    try:
        r = netsafe.fetch(f"https://rdap.org/domain/{domain}", max_bytes=500_000, timeout=8, transport=ctx.transport,
                          resolver=ctx.resolver, accept="application/rdap+json, application/json")
        if r.status == 200:
            j = httpx.Response(200, content=r.body).json()
            ev = {e.get("eventAction"): e.get("eventDate") for e in j.get("events", [])}
            registrar = None
            for ent in j.get("entities", []) or []:
                if "registrar" in (ent.get("roles") or []):
                    for item in (ent.get("vcardArray") or [None, []])[1]:
                        if item and item[0] == "fn":
                            registrar = item[3]
            out = {"ok": True, "registered": _parse_dt(ev.get("registration")), "expires": _parse_dt(ev.get("expiration")),
                   "changed": _parse_dt(ev.get("last changed")), "registrar": registrar,
                   "status": j.get("status") or [],
                   "nameservers": [n.get("ldhName", "").lower() for n in j.get("nameservers", []) or []]}
        elif r.status == 404:
            out = {"ok": False, "missing": True}
        else:
            out = {"ok": False, "error": r.error or f"HTTP {r.status}"}
    except netsafe.BlockedURL as e:
        out = {"ok": False, "error": str(e)}
    except Exception as e:  # noqa: BLE001
        out = {"ok": False, "error": type(e).__name__}
    if ctx.transport is None and (out.get("ok") or out.get("missing")):
        DOMAIN_CACHE.put(key, out)
    return out


_NB = re.compile(rb'"not_before"\s*:\s*"(\d{4}-\d{2}-\d{2})')


def crtsh(domain, ctx):
    key = ("crt", domain)
    if ctx.transport is None and (v := DOMAIN_CACHE.get(key)) is not None:
        return v
    out = {"ok": False}
    try:
        r = netsafe.fetch(f"https://crt.sh/?q={domain}&output=json", max_bytes=1_500_000, timeout=12,
                          transport=ctx.transport, resolver=ctx.resolver, accept="application/json")
        if r.status == 200:
            dates = sorted(set(_NB.findall(r.body)))
            out = {"ok": True, "first": _parse_dt(dates[0].decode()) if dates else None,
                   "count": len(_NB.findall(r.body)), "many": r.truncated}
        else:
            out = {"ok": False, "error": r.error or f"HTTP {r.status}"}
    except Exception as e:  # noqa: BLE001
        out = {"ok": False, "error": type(e).__name__}
    if ctx.transport is None and out.get("ok"):
        DOMAIN_CACHE.put(key, out)
    return out


def dns_info(names, ctx):
    host, domain = names
    key = ("dns", host, domain)
    if ctx.dns is None and (v := DOMAIN_CACHE.get(key)) is not None:
        return v
    q = ctx.dns or _dns_query
    out = {"ok": True, "exists": True}
    try:
        out["a"] = q(host, "A") + q(host, "AAAA")
        out["mx"] = q(domain, "MX")
        out["ns"] = q(domain, "NS")
    except LookupError:
        out = {"ok": True, "exists": False}
    except Exception as e:  # noqa: BLE001
        out = {"ok": False, "error": type(e).__name__}
    if ctx.dns is None and out.get("ok"):
        DOMAIN_CACHE.put(key, out)
    return out


def _dns_query(name, rtype):
    import dns.exception
    import dns.resolver
    res = dns.resolver.Resolver()
    res.lifetime = 3.0
    try:
        return [str(x).rstrip(".") for x in res.resolve(name, rtype)]
    except dns.resolver.NXDOMAIN as e:
        raise LookupError(name) from e
    except (dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return []
    except dns.exception.Timeout as e:
        raise TimeoutError from e


# ---------------- page ----------------
class _Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title, self._in_title, self.forms, self.meta_refresh = "", False, [], None
        self.site_name, self.inputs_outside, self.script_text, self._in_script = None, [], [], False
        self.iframes = 0

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "title":
            self._in_title = True
        elif tag == "form":
            self.forms.append({"action": a.get("action", ""), "method": a.get("method", "get").lower(), "inputs": []})
        elif tag in ("input", "select"):
            item = {"type": a.get("type", "text").lower(), "name": a.get("name", "").lower(),
                    "autocomplete": a.get("autocomplete", "").lower(), "placeholder": a.get("placeholder", "").lower()}
            (self.forms[-1]["inputs"] if self.forms else self.inputs_outside).append(item)
        elif tag == "meta":
            if a.get("http-equiv", "").lower() == "refresh":
                self.meta_refresh = a.get("content", "")
            if a.get("property", "").lower() == "og:site_name":
                self.site_name = a.get("content", "")
        elif tag == "script":
            self._in_script = True
        elif tag == "iframe":
            self.iframes += 1

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        elif tag == "script":
            self._in_script = False

    def handle_data(self, d):
        if self._in_title and len(self.title) < 300:
            self.title += d
        if self._in_script and sum(len(x) for x in self.script_text) < 200_000:
            self.script_text.append(d)


_CARD = re.compile(r"card|cc-?num|cvv|cvc|cc-exp|expir|pan\b|kreditkarte|tarjeta|carte|κάρτα|karta", re.I)


def _meta_target(res):
    if not res or res.status != 200 or "html" not in (res.headers.get("content-type") or "") or len(res.body) > 200_000:
        return None
    m = None
    for tag in re.findall(rb"<meta\b[^>]*>", res.body[:200_000], re.I):
        if re.search(rb"http-equiv\s*=\s*[\"']?refresh", tag, re.I):
            m = re.search(rb"content\s*=\s*[\"']?\s*\d*\s*;?\s*url\s*=\s*[\"']?([^\"'>\s]+)", tag, re.I)
            if m:
                break
    if not m:
        return None
    import html as _h
    from urllib.parse import urljoin
    nxt = urljoin(res.url, _h.unescape(m.group(1).decode("utf-8", "ignore")))
    return nxt if nxt.startswith(("http://", "https://")) else None


def page_checks(res, info, young):
    """res: netsafe.FetchResult of the final page. young: domain under 1 year (or unknown)."""
    r = []
    ct = (res.headers.get("content-type") or "").lower()
    cd = (res.headers.get("content-disposition") or "").lower()
    path = urlsplit(res.url).path.lower()
    if "attachment" in cd or any(t in ct for t in data.DOWNLOAD_TYPES) or path.endswith(data.DOWNLOAD_EXT):
        r.append(Reason("bad", -20, "Starts a file download", "The link downloads a file instead of opening a page"
                        + (f" ({path.rsplit('/', 1)[-1]})" if path.endswith(data.DOWNLOAD_EXT) else "")))
        return r, {}
    if "html" not in ct and ct:
        return r, {"content_type": ct.split(";")[0]}
    p = _Page()
    try:
        p.feed(res.body.decode("utf-8", "ignore"))
    except Exception:  # noqa: BLE001 - malformed html is common
        pass
    all_inputs = [i for f in p.forms for i in f["inputs"]] + p.inputs_outside
    has_pw = any(i["type"] == "password" for i in all_inputs)
    has_card = any(_CARD.search(i["name"] + " " + i["autocomplete"] + " " + i["placeholder"]) for i in all_inputs)
    scheme = urlsplit(res.url).scheme
    title = " ".join((p.title or "").split())[:200]
    facts = {"title": title, "forms": len(p.forms), "password_field": has_pw, "card_field": has_card}
    if has_pw and scheme == "http":
        r.append(Reason("bad", -25, "Password box on an unencrypted page", "Anything typed here can be read in transit"))
    if (has_pw or has_card) and young:
        r.append(Reason("bad", -30, f"Asks for {'card details' if has_card else 'a password'} on a new site",
                        "New sites asking for logins or card numbers are the classic phishing pattern"))
    elif has_card:
        r.append(Reason("info", 0, "Asks for card details", "Only enter card details on shops you already trust"))
    for f in p.forms:
        act = f["action"].strip()
        if act.lower().startswith(("http://", "https://", "//")):
            ah = split_host(act if "://" in act else "https:" + act)
            if ah["registrable"] and ah["registrable"] != info["registrable"] and any(
                    i["type"] in ("password", "email", "tel") or _CARD.search(i["name"]) for i in f["inputs"]):
                r.append(Reason("bad", -15, "Form sends your details to another site",
                                f"Typed data goes to '{ah['registrable']}', not '{info['registrable']}'"))
                break
        if act.lower().startswith("mailto:") or "telegram" in act.lower() or "api.telegram.org" in act.lower():
            r.append(Reason("bad", -20, "Form sends your details by email/Telegram", "Real login pages never do this"))
            break
    text = f"{title} {p.site_name or ''}".lower()
    for brand, (display, official) in data.BRANDS.items():
        name = display.lower().split(" (")[0]
        if len(name) >= 4 and re.search(rf"\b{re.escape(name)}\b", text) and info["registrable"] not in official \
                and info["public_registrable"] not in official:
            if has_pw or has_card or (all_inputs and young):
                r.append(Reason("bad", -35, f"Pretends to be {display}",
                                f"The page title says '{title[:80]}' and asks for details, but the site is "
                                f"'{info['registrable']}', not {official[0]}"))
            else:
                facts["mentions_brand"] = display
            break
    if p.meta_refresh:
        m = re.search(r"url\s*=\s*['\"]?([^'\";]+)", p.meta_refresh, re.I)
        if m:
            dest = split_host(m.group(1) if "://" in m.group(1) else res.url)
            if dest["registrable"] != info["registrable"]:
                r.append(Reason("info", -3, "Page refreshes to another site", f"Goes on to '{dest['registrable']}'"))
    js = " ".join(p.script_text)
    if young and re.search(r"(window\.)?location(\.href)?\s*=|location\.replace\(", js) and len(res.body) < 5000:
        r.append(Reason("info", -5, "Tiny page that redirects with a script", "Often used to hide the real destination"))
    if re.search(r"eval\(\s*(atob|unescape|decodeURIComponent)\(", js):
        r.append(Reason("bad", -10, "Hidden (obfuscated) script", "The page decodes and runs hidden code"))
    return r, facts


# ---------------- main ----------------
def _age_days(dt, now):
    return (now - dt).days if dt else None


def _ago(days):
    if days is None:
        return "unknown"
    if days < 60:
        return f"{days} days ago"
    if days < 730:
        return f"{days // 30} months ago"
    return f"{days // 365} years ago"


def check(raw_url, ctx=None):
    ctx = ctx or Ctx()
    now = ctx.now or datetime.now(timezone.utc)
    lists = ctx.lists or get_lists()
    url = normalise_input(raw_url)
    netsafe.check_url(url)  # raises BlockedURL for private/internal targets → API returns 400
    reasons, skipped = [], []
    start = split_host(url)
    if start["host"] and not is_ip(start["host"]) and ctx.resolver is not None:
        netsafe.resolve_public(start["host"], 443, ctx.resolver)

    # 1) follow redirects (also fetches the page)
    page, hops, final_url, blocked = None, [], url, None
    if ctx.fetch_page:
        try:
            page = netsafe.fetch(url, max_bytes=2_000_000, timeout=10, max_redirects=10, transport=ctx.transport,
                                 resolver=ctx.resolver, accept="text/html,application/xhtml+xml;q=0.9,*/*;q=0.5")
            if page.status is None and url.startswith("https://") and not re.match(r"^https://", raw_url.strip(), re.I):
                alt = netsafe.fetch("http://" + url[8:], max_bytes=2_000_000, timeout=10, transport=ctx.transport,
                                    resolver=ctx.resolver, accept="text/html,*/*;q=0.5")
                if alt.status is not None:
                    page, url = alt, "http://" + url[8:]
            hops = [{"url": h.url, "status": h.status} for h in page.hops]
            for _ in range(2):  # follow <meta http-equiv=refresh> like a browser would (no scripts)
                nxt = _meta_target(page)
                if not nxt or split_host(nxt)["host"] == split_host(page.url)["host"] and nxt.rstrip("/") == page.url.rstrip("/"):
                    break
                page = netsafe.fetch(nxt, max_bytes=2_000_000, timeout=10, max_redirects=10, transport=ctx.transport,
                                     resolver=ctx.resolver, accept="text/html,*/*;q=0.5")
                hops[-1]["status"] = f"{hops[-1]['status']} (page refresh)"
                hops += [{"url": h.url, "status": h.status} for h in page.hops]
            final_url = page.url
        except netsafe.BlockedURL as e:
            blocked = str(e)
    final = split_host(final_url)
    if blocked:
        reasons.append(Reason("bad", -100, "Redirects into a private network",
                              "The link tries to reach an internal address; we stopped it. Treat as dangerous."))
    if start["registrable"] in data.SHORTENERS or start["host"] in data.SHORTENERS:
        if final["registrable"] != start["registrable"]:
            reasons.append(Reason("info", 0, "Short link expanded", f"{start['host']} → {final['host']}"))
        elif page is not None and page.error:
            reasons.append(Reason("info", -5, "Short link could not be expanded", page.error[:120]))
    elif len({split_host(h['url'])['registrable'] for h in hops}) > 2:
        reasons.append(Reason("bad", -8, "Bounces through several sites",
                              f"{len(hops)} hops across {len({split_host(h['url'])['registrable'] for h in hops})} domains"))

    # 2) domain facts in parallel (for the final destination)
    dom = final["registrable"] if not is_ip(final["host"]) else None
    rd, ct, dn = {}, {}, {}
    if dom:
        with ThreadPoolExecutor(3) as ex:
            f1 = ex.submit(rdap, final["platform"] or dom if final["is_platform"] else dom, ctx)
            f2 = ex.submit(crtsh, dom, ctx)
            f3 = ex.submit(dns_info, (final["host"], dom), ctx)
            rd, ct, dn = f1.result(), f2.result(), f3.result()

    # 3) known-bad lists
    for u in {url, final_url}:
        name, how = lists.lookup(u)
        if name and not (how == "host" and final["is_platform"]):
            reasons.append(Reason("bad", -100, f"On the {name} {'phishing/malware' if name != 'urlhaus' else 'malware'} list",
                                  "This exact link is reported" if how == "url" else "This site has reported phishing/malware links"))
            break
    if ctx.gsb and (threat := safe_browsing(final_url, ctx.transport)):
        reasons.append(Reason("bad", -100, "Flagged by Google Safe Browsing", threat.replace("_", " ").lower()))

    # 4) popularity
    rank = lists.rank.get(dom) if dom else None
    if rank and not final["is_platform"]:
        pts = 25 if rank <= 1000 else 18 if rank <= 10000 else 10 if rank <= 100000 else 4
        reasons.append(Reason("good", pts, "Well-known site", f"Ranked #{rank:,} among the most visited sites"))

    # 5) domain age
    reg_days = _age_days(rd.get("registered"), now) if rd.get("ok") else None
    if final["is_platform"]:
        reasons.append(Reason("info", -5, f"Hosted on a free platform ({final['platform'] or final['public_registrable']})",
                              "Anyone can publish here, so the platform's age and reputation say nothing about this page"))
    elif rd.get("ok") and reg_days is not None:
        when = rd["registered"].strftime("%-d %b %Y")
        if reg_days < 30:
            reasons.append(Reason("bad", -40, f"Registered {_ago(reg_days)}", f"Created {when}. Most scam sites are days old"))
        elif reg_days < 90:
            reasons.append(Reason("bad", -20, f"Registered {_ago(reg_days)}", f"Created {when}. Very new sites are risky"))
        elif reg_days < 365:
            reasons.append(Reason("info", -5, f"Registered {_ago(reg_days)}", f"Created {when}"))
        else:
            yrs = reg_days // 365
            pts = 20 if yrs >= 5 else 14 if yrs >= 3 else 8
            reasons.append(Reason("good", pts, f"Registered {_ago(reg_days)}", f"Created {when}"))
        if rd.get("changed") and reg_days > 365 and (now - rd["changed"]).days < 14 and not rank:
            reasons.append(Reason("info", -3, "Registration changed recently", f"Last change {_ago((now - rd['changed']).days)}"))
        if any("hold" in s for s in rd.get("status", [])):
            reasons.append(Reason("bad", -20, "Domain is on hold", "The registry or registrar suspended it"))
    elif dom and dn.get("exists", True):
        skipped.append("domain age (registry has no public RDAP)" if rd.get("missing") else "domain age (lookup failed)")

    # 6) certificates
    if ct.get("ok") and not final["is_platform"]:
        if ct.get("first"):
            cd = _age_days(ct["first"], now)
            if cd is not None and cd < 30 and not ct.get("many"):
                reasons.append(Reason("bad", -10, f"First HTTPS certificate {_ago(cd)}", "The site went online very recently"))
            elif cd is not None and cd >= 365:
                reasons.append(Reason("good", 5, f"HTTPS certificates since {ct['first']:%Y}", f"First seen {_ago(cd)}"))
        elif not ct.get("count"):
            reasons.append(Reason("info", -3, "No HTTPS certificate on record", "No certificate was ever logged for this domain"))
    elif dom and not final["is_platform"] and dn.get("exists", True):
        skipped.append("certificate history (crt.sh unavailable)")

    # 7) DNS
    if dn.get("ok"):
        if not dn.get("exists"):
            reasons.append(Reason("bad", -30, "Domain doesn't exist", "No DNS record: the link is dead or mistyped"))
        elif not dn.get("a") and not blocked:
            reasons.append(Reason("info", -5, "Domain has no web server address", ""))
        if dn.get("exists") and not dn.get("mx") and reg_days is not None and reg_days < 365 and not final["is_platform"]:
            reasons.append(Reason("info", -3, "No email set up for this domain", "Real businesses usually receive email"))
    elif dom:
        skipped.append("DNS (lookup failed)")

    # 8) shape + lookalikes (start and final)
    reasons += url_shape(final_url, final)
    la = lookalike(final, lists.rank)
    if not la and start["registrable"] != final["registrable"] and start["registrable"] not in data.SHORTENERS:
        la = lookalike(start, lists.rank)
    reasons += la

    # 9) page content
    young = (reg_days is None or reg_days < 365) and not rank
    facts = {}
    if page is not None and not blocked:
        if page.error and page.status is None:
            if dn.get("exists", True):
                reasons.append(Reason("info", -5, "Page didn't load", page.error[:120]))
        elif page.status:
            pr, facts = page_checks(page, final, young)
            reasons += pr
            if page.status >= 400:
                reasons.append(Reason("info", 0, f"Page returned HTTP {page.status}", ""))

    score = max(0, min(100, 60 + sum(r.points for r in reasons)))
    if any(r.points <= -100 for r in reasons):
        score = min(score, 5)
    strong_bad = [r for r in reasons if r.kind == "bad" and r.points <= -30]
    if strong_bad and score >= SAFE_AT:
        score = SAFE_AT - 1
    verdict = "Safe" if score >= SAFE_AT else "Suspicious" if score >= DANGEROUS_BELOW else "Dangerous"
    reasons.sort(key=lambda r: r.points)
    return {
        "url": url, "final_url": final_url, "score": score, "verdict": verdict,
        "reasons": [asdict(r) for r in reasons if r.kind != "info" or r.points != 0 or r.text],
        "redirects": hops,
        "domain": {"name": dom, "host": final["host"], "unicode": final["unicode"] if final["unicode"] != final["host"] else None,
                   "registered": rd.get("registered").date().isoformat() if rd.get("registered") else None,
                   "age_days": reg_days, "registrar": rd.get("registrar"),
                   "expires": rd.get("expires").date().isoformat() if rd.get("expires") else None,
                   "cert_first_seen": ct.get("first").date().isoformat() if ct.get("first") else None,
                   "nameservers": (rd.get("nameservers") or dn.get("ns") or [])[:4], "mx": bool(dn.get("mx")),
                   "rank": rank, "platform": final["platform"] if final["is_platform"] else None},
        "page": facts, "skipped": skipped, "lists": lists.available,
        "checked_at": now.isoformat(timespec="seconds"),
    }
