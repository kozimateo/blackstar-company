"""Source archive: download -> hash -> content-addressed copy -> source_document row.
Every flag points at archived documents so evidence survives when the original is changed or deleted."""
import hashlib
import mimetypes
from pathlib import Path

from core import config, netsafe
from core.models import SourceDocument, now


def _ext(content_type, url):
    ct = (content_type or "").split(";")[0].strip()
    ext = mimetypes.guess_extension(ct) if ct else None
    if not ext:
        suffix = Path(url.split("?")[0]).suffix
        ext = suffix if 1 < len(suffix) <= 6 else ".bin"
    return ext


def store_bytes(data, content_type=None, url=""):
    sha = hashlib.sha256(data).hexdigest()
    path = config.ARCHIVE_DIR / sha[:2] / sha[2:4] / f"{sha}{_ext(content_type, url)}"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".part")
        tmp.write_bytes(data)
        tmp.replace(path)
    return sha, path


def archive_bytes(session, data, *, url, source, content_type=None, meta=None):
    sha, path = store_bytes(data, content_type, url)
    doc = session.query(SourceDocument).filter_by(url=url, sha256=sha).first()
    if doc:
        return doc
    doc = SourceDocument(source=source, url=url, fetched_at=now(), sha256=sha, size=len(data),
                         content_type=content_type, archive_path=str(path), meta=meta)
    session.add(doc)
    session.flush()
    return doc


def archive_url(session, url, *, source, max_bytes=50_000_000, timeout=60.0, **fetch_kw):
    r = netsafe.fetch(url, max_bytes=max_bytes, timeout=timeout, **fetch_kw)
    if r.error or r.status is None or r.status >= 400:
        raise IOError(f"archive fetch failed for {url}: {r.error or r.status}")
    return archive_bytes(session, r.body, url=r.url, source=source, content_type=r.headers.get("content-type"),
                         meta={"truncated": r.truncated, "status": r.status})


def verify(doc):
    """True if the archived copy still matches its recorded hash."""
    p = Path(doc.archive_path or "")
    return p.is_file() and hashlib.sha256(p.read_bytes()).hexdigest() == doc.sha256
