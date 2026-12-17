"""Source health (spec section 13.4): last successful fetch, expected volume, format-change detection, Telegram
alerts to Kozi when a source fails, goes silent or changes shape, plus a daily summary."""
import hashlib
import traceback
from contextlib import contextmanager
from datetime import timedelta

from core.alerts import notify_admin
from core.models import Case, Flag, SourceHealth, SourceRun, now


def _get(session, source, expected_interval_s=None, expected_volume=None):
    h = session.get(SourceHealth, source)
    if not h:
        h = SourceHealth(source=source, expected_interval_s=expected_interval_s or 86400, expected_volume=expected_volume)
        session.add(h)
    if expected_interval_s:
        h.expected_interval_s = expected_interval_s
    if expected_volume is not None:
        h.expected_volume = expected_volume
    return h


def schema_hash(sample):
    """Hash of the field names of a sample record: a change means the source's format changed."""
    if isinstance(sample, dict):
        keys = sorted(sample.keys())
    elif isinstance(sample, (list, tuple)):
        keys = sorted({k for r in sample if isinstance(r, dict) for k in r})
    else:
        return None
    return hashlib.sha256("|".join(keys).encode()).hexdigest()


def record_ok(session, source, n_records, sample=None, channels=None, **expect):
    h = _get(session, source, **expect)
    h.last_ok_at, h.last_volume, h.last_error = now(), n_records, None
    sh = schema_hash(sample) if sample is not None else None
    if sh and h.schema_hash and sh != h.schema_hash:
        h.status = "changed"
        notify_admin(f"⚠ Source {source}: format changed (field set differs). Check the parser.", channels, session,
                     f"health:{source}:changed:{sh[:12]}")
    else:
        h.status = "ok"
    if sh:
        h.schema_hash = sh
    session.flush()
    return h


def record_fail(session, source, error, channels=None, **expect):
    h = _get(session, source, **expect)
    h.last_fail_at, h.last_error, h.status = now(), str(error)[:2000], "failing"
    notify_admin(f"❌ Source {source} failed: {str(error)[:300]}", channels, session,
                 f"health:{source}:fail:{now():%Y-%m-%d}")
    session.flush()
    return h


@contextmanager
def tracked(session, source, channels=None, **expect):
    """with tracked(s, "diavgeia", expected_interval_s=3600) as run: ...; run.n_records = n; run.sample = rec"""
    run = SourceRun(source=source, started_at=now())
    session.add(run)
    session.flush()
    run.sample = None
    try:
        yield run
        run.ok, run.finished_at = True, now()
        record_ok(session, source, run.n_records or 0, run.sample, channels, **expect)
    except Exception as e:
        run.ok, run.finished_at, run.error = False, now(), traceback.format_exc()[-2000:]
        record_fail(session, source, f"{type(e).__name__}: {e}", channels, **expect)
        raise


def check(session, channels=None, at=None):
    """Mark silent / low-volume sources and alert (once per source+status+day)."""
    at = at or now()
    problems = []
    for h in session.query(SourceHealth):
        status = h.status
        if h.last_ok_at is None or at - h.last_ok_at > timedelta(seconds=2 * h.expected_interval_s):
            status = "silent" if h.last_ok_at else "failing"
        elif h.expected_volume and h.last_volume is not None and h.last_volume < 0.2 * h.expected_volume:
            status = "low_volume"
        elif status not in ("changed",):
            status = "ok"
        if status != "ok":
            problems.append((h.source, status))
            notify_admin(f"⚠ Source {h.source}: {status} (last ok {h.last_ok_at or 'never'})", channels, session,
                         f"health:{h.source}:{status}:{at:%Y-%m-%d}")
        h.status = status
    session.flush()
    return problems


def daily_summary(session, channels=None, at=None, send=True):
    at = at or now()
    since = at - timedelta(days=1)
    runs = session.query(SourceRun).filter(SourceRun.started_at >= since).all()
    new_records = sum(r.n_records or 0 for r in runs if r.ok)
    failed = sorted({r.source for r in runs if r.ok is False})
    new_flags = session.query(Flag).filter(Flag.created_at >= since).count()
    crit = session.query(Case).filter(Case.tier == "critical", Case.first_seen >= since).count()
    text = (f"Daily summary {at:%Y-%m-%d}: {new_records} new records from {len({r.source for r in runs})} sources, "
            f"{new_flags} new flags, {crit} new critical cases." + (f" Failed: {', '.join(failed)}." if failed else ""))
    if send:
        notify_admin(text, channels, session, f"summary:{at:%Y-%m-%d}")
    return text
