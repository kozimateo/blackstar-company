"""ICIJ Offshore Leaks database (Panama, Paradise, Pandora Papers, ...). Licence: ODbL / CC BY-SA, cite ICIJ.
Weekly bulk load into leak_node / leak_edge. A name match is a lead for a reviewer, never identity, and people are
never matched on name alone."""
import csv
import io
import zipfile

from sqlalchemy import delete, insert

from core import normalize as N
from core.models import LeakEdge, LeakNode
from ingest.http import client, get

URL = "https://offshoreleaks-data.icij.org/offshoreleaks/csv/full-oldb.LATEST.zip"
FILES = {"nodes-entities.csv": "entity", "nodes-officers.csv": "officer", "nodes-intermediaries.csv": "intermediary",
         "nodes-others.csv": "other"}
NODE_URL = "https://offshoreleaks.icij.org/nodes/{id}"


def load(session, zip_bytes=None, transport=None, batch=5000):
    if zip_bytes is None:
        with client(transport, timeout=600) as c:
            zip_bytes = get(c, URL, max_bytes=300_000_000).content
    z = zipfile.ZipFile(io.BytesIO(zip_bytes))
    names = {n.rsplit("/", 1)[-1]: n for n in z.namelist()}
    session.execute(delete(LeakEdge))
    session.execute(delete(LeakNode))
    counts = {}
    for fname, kind in FILES.items():
        if fname not in names:
            continue
        rows, n = [], 0
        with z.open(names[fname]) as f:
            for r in csv.DictReader(io.TextIOWrapper(f, encoding="utf-8", errors="ignore")):
                name = (r.get("name") or "").strip()
                if not r.get("node_id") or not name:
                    continue
                rows.append({"id": int(r["node_id"]), "kind": kind, "name": name[:500],
                             "name_latin": N.name_latin(name, "person" if kind == "officer" else "company")[:500],
                             "countries": (r.get("country_codes") or r.get("countries") or "")[:200],
                             "jurisdiction": (r.get("jurisdiction_description") or r.get("jurisdiction") or "")[:80] or None,
                             "incorporation_date": (r.get("incorporation_date") or "")[:20] or None,
                             "source": (r.get("sourceID") or "")[:80] or None})
                if len(rows) >= batch:
                    session.execute(insert(LeakNode), rows)
                    n += len(rows)
                    rows = []
        if rows:
            session.execute(insert(LeakNode), rows)
            n += len(rows)
        counts[kind] = n
    rel = names.get("relationships.csv")
    if rel:
        rows, n = [], 0
        with z.open(rel) as f:
            for r in csv.DictReader(io.TextIOWrapper(f, encoding="utf-8", errors="ignore")):
                try:
                    rows.append({"start_id": int(r["node_id_start"]), "end_id": int(r["node_id_end"]),
                                 "rel_type": (r.get("rel_type") or r.get("link") or "")[:60]})
                except (KeyError, ValueError):
                    continue
                if len(rows) >= batch:
                    session.execute(insert(LeakEdge), rows)
                    n += len(rows)
                    rows = []
        if rows:
            session.execute(insert(LeakEdge), rows)
            n += len(rows)
        counts["edges"] = n
    session.flush()
    return counts


def matches(session, entity, limit=10):
    """Company name matches in the leaks (exact normalised name). Returns dicts with the ICIJ node link."""
    if entity.kind == "person" or not entity.name_latin or len(entity.name_latin) < 4:
        return []
    q = session.query(LeakNode).filter(LeakNode.name_latin == entity.name_latin, LeakNode.kind == "entity").limit(limit)
    return [{"node_id": n.id, "name": n.name, "jurisdiction": n.jurisdiction, "source": n.source,
             "incorporation_date": n.incorporation_date, "url": NODE_URL.format(id=n.id)} for n in q]
