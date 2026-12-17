"""Known-bad URL lists and the Tranco popularity list, cached on disk under DATA_DIR/lists and refreshed by
`python -m cli lists-refresh` (hourly timer; Tranco daily). Every list is optional: a missing key or a failed
download skips that list and is logged in source health. Lookups are local, so checked links never leave the server
(except Google Safe Browsing, only when its key is set)."""
import csv
import io
import logging
import time
import zipfile

from core import config, netsafe

log = logging.getLogger("linkcheck.lists")
LIST_DIR = config.DATA_DIR / "lists"

FEEDS = {
    # name: (url, header-key env var or None, parser)
    "openphish": ("https://openphish.com/feed.txt", None, "lines"),
    "urlhaus": ("https://urlhaus.abuse.ch/downloads/text_online/", "URLHAUS_AUTH_KEY", "lines"),
    "phishtank": ("https://data.phishtank.com/data/{key}/online-valid.csv", "PHISHTANK_APP_KEY", "phishtank"),
}
TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"


def norm_url(u):
    u = (u or "").strip()
    if "://" not in u:
        u = "http://" + u
    scheme, rest = u.split("://", 1)
    host, _, path = rest.partition("/")
    host = host.lower().rstrip(".")
    if host.endswith(":80") or host.endswith(":443"):
        host = host.rsplit(":", 1)[0]
    path = path.rstrip("/")
    return f"{host}/{path}" if path else host


class Lists:
    def __init__(self, directory=None):
        self.dir = directory or LIST_DIR
        self.urls = {}    # norm url -> list name
        self.hosts = {}   # host -> list name
        self.rank = {}    # registrable domain -> tranco rank
        self.loaded_at = 0.0
        self.available = []

    def load(self):
        self.urls, self.hosts, self.available = {}, {}, []
        for name in FEEDS:
            p = self.dir / f"{name}.txt"
            if not p.exists():
                continue
            self.available.append(name)
            for line in p.read_text(errors="ignore").splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                n = norm_url(line)
                self.urls.setdefault(n, name)
                self.hosts.setdefault(n.split("/", 1)[0], name)
        tp = self.dir / "tranco.csv"
        if tp.exists():
            with tp.open() as f:
                for row in csv.reader(f):
                    if len(row) >= 2:
                        self.rank[row[1].lower()] = int(row[0])
            self.available.append("tranco")
        else:
            from engines.linkcheck.data import TOP_FALLBACK
            self.rank = {d: i + 1 for i, d in enumerate(TOP_FALLBACK)}
        self.loaded_at = time.time()
        return self

    def maybe_reload(self, max_age=900):
        if time.time() - self.loaded_at > max_age:
            self.load()
        return self

    def lookup(self, url):
        n = norm_url(url)
        if n in self.urls:
            return self.urls[n], "url"
        host = n.split("/", 1)[0]
        if host in self.hosts:
            return self.hosts[host], "host"
        return None, None


_LISTS = None


def get_lists():
    global _LISTS
    if _LISTS is None:
        _LISTS = Lists().load()
    return _LISTS.maybe_reload()


def _write(name, lines):
    LIST_DIR.mkdir(parents=True, exist_ok=True)
    tmp = LIST_DIR / f".{name}.tmp"
    tmp.write_text("\n".join(lines))
    tmp.replace(LIST_DIR / f"{name}.txt")


def refresh(session=None, transport=None, tranco=False):
    """Download every list we have access to. Returns {name: count or skip reason}."""
    from core import health
    out = {}
    for name, (url, key_var, kind) in FEEDS.items():
        key = config.get(key_var) if key_var else None
        if key_var and not key:
            out[name] = f"skipped: {key_var} not set"
            log.info("%s skipped (no %s)", name, key_var)
            continue
        try:
            headers_url = url.format(key=key or "")
            r = _fetch(headers_url, transport, auth=key if name == "urlhaus" else None)
            text = r.body.decode("utf-8", "ignore")
            if kind == "phishtank":
                lines = [row["url"] for row in csv.DictReader(io.StringIO(text)) if row.get("url")]
            else:
                lines = [l for l in text.splitlines() if l and not l.startswith("#")]
            if r.status != 200 or not lines:
                raise RuntimeError(f"HTTP {r.status}, {len(lines)} lines")
            _write(name, lines)
            out[name] = len(lines)
            if session is not None:
                health.record_ok(session, f"list:{name}", len(lines), {"kind": kind}, expected_interval_s=3 * 3600)
        except Exception as e:  # noqa: BLE001 - every failure is logged and the old copy stays in use
            out[name] = f"failed: {e}"
            if session is not None:
                health.record_fail(session, f"list:{name}", str(e), expected_interval_s=3 * 3600)
    if tranco:
        try:
            r = _fetch(TRANCO_URL, transport, max_bytes=40_000_000)
            z = zipfile.ZipFile(io.BytesIO(r.body))
            rows = z.read(z.namelist()[0]).decode().splitlines()[:200_000]
            LIST_DIR.mkdir(parents=True, exist_ok=True)
            (LIST_DIR / "tranco.csv").write_text("\n".join(rows))
            out["tranco"] = len(rows)
        except Exception as e:  # noqa: BLE001
            out["tranco"] = f"failed: {e}"
    global _LISTS
    _LISTS = None
    return out


def _fetch(url, transport=None, auth=None, max_bytes=60_000_000):
    if auth:
        # urlhaus wants an Auth-Key header; netsafe.fetch doesn't take custom headers, so use a pinned client call
        import httpx
        u, host, port = netsafe.check_url(url)
        if transport is None and config.EGRESS == "direct":
            netsafe.resolve_public(host, port)
        with httpx.Client(transport=transport, timeout=30, follow_redirects=False,
                          headers={"User-Agent": "SuiteLists/1.0", "Auth-Key": auth}) as c:
            r = c.get(url)
            return netsafe.FetchResult(url, r.status_code, dict(r.headers), r.content[:max_bytes], False)
    return netsafe.fetch(url, max_bytes=max_bytes, timeout=60)


def safe_browsing(url, transport=None):
    """Google Safe Browsing Lookup v4, only when GOOGLE_SAFE_BROWSING_KEY is set. Returns threat type or None.
    Note: Lookup API is for non-commercial use; switch to Web Risk if the tool is monetised."""
    key = config.get("GOOGLE_SAFE_BROWSING_KEY")
    if not key:
        return None
    import httpx
    body = {"client": {"clientId": "suite-linkcheck", "clientVersion": "1.0"},
            "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE",
                                           "POTENTIALLY_HARMFUL_APPLICATION"],
                           "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
                           "threatEntries": [{"url": url}]}}
    try:
        with httpx.Client(transport=transport, timeout=6) as c:
            r = c.post("https://safebrowsing.googleapis.com/v4/threatMatches:find", params={"key": key}, json=body)
        m = (r.json() or {}).get("matches") or []
        return m[0]["threatType"] if m else None
    except Exception:  # noqa: BLE001
        return None
