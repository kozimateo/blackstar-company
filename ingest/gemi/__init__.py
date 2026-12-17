"""GEMI (Greek business registry) Open Data API. Needs a personal key (GEMI_API_KEY): apply at
https://opendata.businessportal.gr. Endpoints from the official OpenAPI spec (/api-docs, swagger 2.0):
GET /companies?afm=&name=&arGemi=   GET /companies/{arGemi}   (header `api_key`)."""
import logging
from datetime import date

from core import config
from core.archive import archive_bytes
from core.models import Relation
from core.resolve import upsert_entity
from ingest.http import client, get

API = "https://opendata-api.businessportal.gr/api/opendata/v1"
log = logging.getLogger("ingest.gemi")
OWNER_ROLES = ("μέτοχ", "εταίρ", "shareholder", "partner", "ιδιοκτήτ")


def enabled():
    return config.has("GEMI_API_KEY")


def _c(transport):
    return client(transport, headers={"api_key": config.get("GEMI_API_KEY") or ""})


def _d(s):
    try:
        return date.fromisoformat((s or "")[:10]) if s else None
    except ValueError:
        return None


def to_entity(session, co, doc_id):
    addr = " ".join(x for x in (co.get("street"), co.get("streetNumber")) if x)
    addr = ", ".join(x for x in (addr, co.get("zipCode"), co.get("city")) if x) or None
    st = co.get("status") or {}
    acts = [a for a in co.get("activities") or [] if not a.get("dtTo")]
    attrs = {"address": addr, "postcode": (co.get("zipCode") or "").replace(" ", "") or None,
             "city": (co.get("city") or "").lower() or None, "website": co.get("url") or None, "email": co.get("email") or None,
             "incorporation_date": (co.get("incorporationDate") or "")[:10] or None,
             "status": (st.get("descrEn") or st.get("descr") or "").lower() or None, "active": st.get("isActive"),
             "status_changed": (co.get("lastStatusChange") or "")[:10] or None,
             "legal_form": (co.get("legalType") or {}).get("descrEn") or (co.get("legalType") or {}).get("descr"),
             "activity_codes": [f"KAD:{(a.get('activity') or {}).get('id')}" for a in acts if (a.get("activity") or {}).get("id")] or None,
             "objective": (co.get("objective") or "")[:500] or None,
             "names_en": co.get("coNamesEn") or None}
    if not attrs["active"] and st:
        attrs["dissolution_date"] = attrs["status_changed"]
    ids = {"gemi": str(co["arGemi"])}
    if co.get("afm"):
        ids["vat"] = f"EL{co['afm']}"
    e = upsert_entity(session, "company", co.get("coNameEl") or (co.get("coNamesEn") or [""])[0], "GR", ids=ids,
                      attrs=attrs, source_doc_id=doc_id)
    for p in co.get("persons") or []:
        name = p.get("personName") or p.get("businessName")
        if not name:
            continue
        kind = "company" if p.get("businessName") and not p.get("personName") else "person"
        pe = upsert_entity(session, kind, name, "GR", source_doc_id=doc_id)
        role = (p.get("role") or "").lower()
        typ = "owner_of" if any(r in role for r in OWNER_ROLES) or p.get("percentage") else "officer_of"
        if not session.query(Relation).filter_by(src_id=pe.id, dst_id=e.id, type=typ).first():
            session.add(Relation(src_id=pe.id, dst_id=e.id, type=typ, start=_d(p.get("dtFrom")), end=_d(p.get("dtTo")),
                                 source_doc_id=doc_id, attrs={"role": p.get("role"), "percentage": p.get("percentage")}))
    session.flush()
    return e


def by_gemi(session, ar_gemi, transport=None):
    if not enabled():
        log.info("gemi skipped: GEMI_API_KEY not set")
        return None
    with _c(transport) as c:
        r = get(c, f"{API}/companies/{ar_gemi}", ok=(200, 404))
    if r.status_code == 404:
        return None
    doc = archive_bytes(session, r.content, url=str(r.url), source="gemi", content_type="application/json")
    return to_entity(session, r.json(), doc.id)


def search(session, name=None, afm=None, transport=None, limit=10):
    if not enabled():
        return []
    params = {"resultsSize": limit}
    if afm:
        params["afm"] = afm.upper().removeprefix("EL").removeprefix("GR")
    if name:
        params["name"] = name
    with _c(transport) as c:
        r = get(c, f"{API}/companies", params=params)
    out = []
    for co in (r.json().get("searchResults") or [])[:limit]:
        out.append(by_gemi(session, co["arGemi"], transport) or None)
    return [e for e in out if e]
