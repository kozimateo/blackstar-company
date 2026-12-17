"""GLEIF (Legal Entity Identifier) — free, CC0. On-demand lookup by LEI or name, parent/child links, and an
incremental per-country sync. https://api.gleif.org/api/v1"""
import json
import re

from core.archive import archive_bytes
from core.models import Relation
from core.resolve import upsert_entity
from ingest.http import client, get

API = "https://api.gleif.org/api/v1"


def _addr(a):
    if not a:
        return None
    lines = [l for l in (a.get("addressLines") or []) if l]
    return ", ".join(lines + [x for x in (a.get("postalCode"), a.get("city")) if x and x not in " ".join(lines)])


def _postcode(a):
    pc = ((a or {}).get("postalCode") or "").replace(" ", "").upper()
    if re.match(r"^[A-Z]{2}-", pc):  # "FI-00950"
        pc = pc[3:]
    if (a or {}).get("country") == "US":
        pc = pc[:5]
    return pc or None


def to_entity(session, rec, raw=None, url=None):
    at, ent = rec["attributes"], rec["attributes"]["entity"]
    doc = archive_bytes(session, raw or json.dumps(rec).encode(), url=url or f"{API}/lei-records/{rec['id']}",
                        source="gleif", content_type="application/json")
    hq, legal = ent.get("headquartersAddress") or {}, ent.get("legalAddress") or {}
    country = (hq.get("country") or legal.get("country") or ent.get("jurisdiction") or "")[:2]
    ids = {"lei": at["lei"]}
    if ent.get("registeredAs"):
        ids["registry"] = f"{(ent.get('jurisdiction') or country)}:{ent['registeredAs']}"
    attrs = {"address": _addr(hq) or _addr(legal), "postcode": _postcode(hq) or _postcode(legal),
             "city": ((hq.get("city") or legal.get("city") or "")).lower() or None,
             "registered_address": _addr(legal), "registered_postcode": _postcode(legal),
             "incorporation_date": (ent.get("creationDate") or "")[:10] or None,
             "status": (ent.get("status") or "").lower() or None, "legal_form": (ent.get("legalForm") or {}).get("id"),
             "jurisdiction": ent.get("jurisdiction") if "-" in (ent.get("jurisdiction") or "") or len(ent.get("jurisdiction") or "") == 2 else None, "lei_status": at["registration"].get("status"),
             "other_names": [n.get("name") for n in ent.get("otherNames") or []][:5] or None}
    if (ent.get("expiration") or {}).get("date"):
        attrs["dissolution_date"] = ent["expiration"]["date"][:10]
    return upsert_entity(session, "company", ent["legalName"]["name"], country, ids=ids, attrs=attrs,
                         source_doc_id=doc.id)


def by_lei(session, lei, transport=None):
    with client(transport) as c:
        r = get(c, f"{API}/lei-records/{lei}", ok=(200, 404))
        if r.status_code == 404:
            return None
        return to_entity(session, r.json()["data"], r.content, str(r.url))


def search(session, name, country=None, limit=10, transport=None, min_score=70):
    """Full-text search, re-ranked by name similarity; weak matches are dropped instead of shown."""
    from rapidfuzz import fuzz

    from core.normalize import name_latin
    params = {"filter[fulltext]": name, "page[size]": 25}
    if country:
        params["filter[entity.legalAddress.country]"] = country.upper()
    want = name_latin(name, "company")
    with client(transport) as c:
        fz = get(c, f"{API}/fuzzycompletions", params={"field": "entity.legalName", "q": name}).json().get("data", [])
        leis = [((x.get("relationships") or {}).get("lei-records") or {}).get("data", {}).get("id") for x in fz[:15]]
        leis = [l for l in leis if l]
        recs = get(c, f"{API}/lei-records", params={"filter[lei]": ",".join(leis), "page[size]": 25}).json().get("data", []) \
            if leis else []
        if len(recs) < 3:
            recs += get(c, f"{API}/lei-records", params=params).json().get("data", [])
    scored = []
    for rec in recs:
        ent = rec["attributes"]["entity"]
        names = [ent["legalName"]["name"]] + [n.get("name") for n in ent.get("otherNames") or [] if n.get("name")]
        sc = max(fuzz.token_set_ratio(want, name_latin(n, "company")) for n in names)
        active = ent.get("status") == "ACTIVE"
        if sc >= min_score:
            scored.append((sc + (2 if active else 0), rec))
    scored.sort(key=lambda x: -x[0])
    return [to_entity(session, rec) for _, rec in scored[:limit]]


def parents(session, child, lei, transport=None):
    """Adds owner_of relations from the direct and ultimate accounting parents (where reported)."""
    out = []
    with client(transport) as c:
        for kind in ("direct-parent", "ultimate-parent"):
            r = get(c, f"{API}/lei-records/{lei}/{kind}", ok=(200, 404))
            if r.status_code != 200 or not r.json().get("data"):
                continue
            p = to_entity(session, r.json()["data"], r.content, str(r.url))
            if p.id != child.id and not session.query(Relation).filter_by(src_id=p.id, dst_id=child.id, type="owner_of").first():
                session.add(Relation(src_id=p.id, dst_id=child.id, type="owner_of", source_doc_id=p.source_doc_id,
                                     attrs={"basis": f"GLEIF {kind} (accounting consolidation)"}))
            out.append(p)
    session.flush()
    return out


def sync_country(session, country, since=None, max_pages=None, transport=None):
    """Incremental: records updated since `since` (ISO date) for one country. Returns count."""
    params = {"filter[entity.legalAddress.country]": country.upper(), "page[size]": 200, "page[number]": 1,
              "sort": "-registration.lastUpdateDate"}
    if since:
        params["filter[registration.lastUpdateDate]"] = f">={since}"
    n = 0
    with client(transport) as c:
        while True:
            r = get(c, f"{API}/lei-records", params=params)
            j = r.json()
            for rec in j.get("data", []):
                to_entity(session, rec)
                n += 1
            session.flush()
            last = (j.get("meta", {}).get("pagination") or {}).get("lastPage", 1)
            if params["page[number]"] >= last or (max_pages and params["page[number]"] >= max_pages):
                return n
            params["page[number]"] += 1
