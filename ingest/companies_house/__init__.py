"""UK Companies House (free API key: COMPANIES_HOUSE_KEY). Company profile, officers, people with significant control
(PSC). Skipped and logged when the key is missing."""
import logging

import httpx

from core import config
from core.archive import archive_bytes
from core.models import Relation
from core.resolve import upsert_entity
from ingest.http import client, get

API = "https://api.company-information.service.gov.uk"
log = logging.getLogger("ingest.companies_house")
INSOLVENT = {"liquidation", "insolvency-proceedings", "administration", "receivership", "voluntary-arrangement"}


def enabled():
    return config.has("COMPANIES_HOUSE_KEY")


def _c(transport):
    return client(transport, auth=httpx.BasicAuth(config.get("COMPANIES_HOUSE_KEY") or "", ""))


def _addr(a):
    a = a or {}
    return ", ".join(x for x in (a.get("premises"), a.get("address_line_1"), a.get("address_line_2"), a.get("locality"),
                                 a.get("postal_code")) if x) or None


def _person_name(n):
    # "SMITH, John Paul" -> "John Paul Smith"
    if "," in (n or ""):
        last, first = n.split(",", 1)
        return f"{first.strip()} {last.strip().title()}"
    return n


def company(session, number, transport=None, with_people=True):
    if not enabled():
        log.info("companies_house skipped: COMPANIES_HOUSE_KEY not set")
        return None
    number = number.strip().upper()
    with _c(transport) as c:
        r = get(c, f"{API}/company/{number}", ok=(200, 404))
        if r.status_code == 404:
            return None
        p = r.json()
        doc = archive_bytes(session, r.content, url=str(r.url), source="companies_house", content_type="application/json")
        acc = p.get("accounts") or {}
        attrs = {"address": _addr(p.get("registered_office_address")),
                 "postcode": ((p.get("registered_office_address") or {}).get("postal_code") or "").replace(" ", "").upper() or None,
                 "incorporation_date": p.get("date_of_creation"), "dissolution_date": p.get("date_of_cessation"),
                 "status": p.get("company_status"), "status_detail": p.get("company_status_detail"),
                 "activity_codes": [f"SIC:{s}" for s in p.get("sic_codes") or []] or None,
                 "last_accounts": (acc.get("last_accounts") or {}).get("made_up_to"),
                 "accounts_overdue": acc.get("overdue"), "accounts_type": (acc.get("last_accounts") or {}).get("type"),
                 "insolvency_history": p.get("has_insolvency_history"), "legal_form": p.get("type")}
        e = upsert_entity(session, "company", p["company_name"], "GB", ids={"companies_house": number}, attrs=attrs,
                          source_doc_id=doc.id)
        if not with_people:
            return e
        r = get(c, f"{API}/company/{number}/officers", params={"items_per_page": 100}, ok=(200, 404))
        if r.status_code == 200:
            odoc = archive_bytes(session, r.content, url=str(r.url), source="companies_house", content_type="application/json")
            for o in r.json().get("items", []):
                dob = o.get("date_of_birth") or {}
                oid = ((o.get("links") or {}).get("officer") or {}).get("appointments", "").split("/")[2:3]
                kind = "company" if o.get("officer_role", "").startswith("corporate") else "person"
                ids = {"ch_officer": oid[0]} if oid else {}
                pe = upsert_entity(session, kind, _person_name(o["name"]) if kind == "person" else o["name"], "GB",
                                   ids=ids, attrs={"dob": f"{dob['year']}-{dob['month']:02d}" if dob.get("year") else None,
                                                   "nationality": o.get("nationality")}, source_doc_id=odoc.id)
                _rel(session, pe, e, "officer_of", odoc.id, o.get("appointed_on"), o.get("resigned_on"),
                     {"role": o.get("officer_role")})
        r = get(c, f"{API}/company/{number}/persons-with-significant-control", ok=(200, 404))
        if r.status_code == 200:
            pdoc = archive_bytes(session, r.content, url=str(r.url), source="companies_house", content_type="application/json")
            items = r.json().get("items", [])
            if not items:
                e.attrs = {**(e.attrs or {}), "psc_statement": "none-listed"}
            for it in items:
                k = it.get("kind", "")
                if "statement" in k:
                    e.attrs = {**(e.attrs or {}), "psc_statement": it.get("statement")}
                    continue
                if k.startswith("individual"):
                    dob = it.get("date_of_birth") or {}
                    own = upsert_entity(session, "person", it.get("name", ""), (it.get("country_of_residence") or "")[:2] or None,
                                        attrs={"dob": f"{dob['year']}-{dob['month']:02d}" if dob.get("year") else None,
                                               "nationality": it.get("nationality")}, source_doc_id=pdoc.id)
                else:
                    ident = it.get("identification") or {}
                    cc = _country_code(ident.get("country_registered") or ident.get("place_registered"))
                    reg = ident.get("registration_number")
                    own = upsert_entity(session, "company", it.get("name", ""), cc,
                                        ids={"registry": f"{cc}:{reg}"} if reg and cc else None,
                                        attrs={"legal_form": ident.get("legal_form")}, source_doc_id=pdoc.id)
                _rel(session, own, e, "owner_of", pdoc.id, it.get("notified_on"), it.get("ceased_on"),
                     {"natures": it.get("natures_of_control")})
        session.flush()
        return e


def _rel(session, a, b, typ, doc_id, start, end, attrs):
    if not session.query(Relation).filter_by(src_id=a.id, dst_id=b.id, type=typ).first():
        from datetime import date
        session.add(Relation(src_id=a.id, dst_id=b.id, type=typ, source_doc_id=doc_id, attrs=attrs,
                             start=date.fromisoformat(start) if start else None, end=date.fromisoformat(end) if end else None))


_CC = {"united kingdom": "GB", "england": "GB", "wales": "GB", "scotland": "GB", "british virgin islands": "VG",
       "virgin islands, british": "VG", "cayman islands": "KY", "jersey": "JE", "guernsey": "GG", "isle of man": "IM",
       "cyprus": "CY", "luxembourg": "LU", "netherlands": "NL", "ireland": "IE", "panama": "PA", "seychelles": "SC",
       "belize": "BZ", "bermuda": "BM", "gibraltar": "GI", "malta": "MT", "greece": "GR", "united states": "US",
       "delaware": "US", "marshall islands": "MH", "liberia": "LR", "bahamas": "BS", "united arab emirates": "AE"}


def _country_code(s):
    s = (s or "").strip().lower()
    return _CC.get(s) or (s.upper() if len(s) == 2 else None)


def search(session, q, transport=None, limit=5):
    if not enabled():
        return []
    with _c(transport) as c:
        r = get(c, f"{API}/search/companies", params={"q": q, "items_per_page": limit})
    return [company(session, it["company_number"], transport, with_people=False) for it in r.json().get("items", [])][:limit]
