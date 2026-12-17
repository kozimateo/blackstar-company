"""E2 Real Company: find a company by name, VAT, LEI, registry number or website, pull fresh registry data, resolve it
into one cluster and build the profile page data. People appear only in their public registry role (name, role,
dates): no birth dates, home addresses or private details."""
import logging
import re
from datetime import date

from sqlalchemy import or_

from core import normalize as N
from core.models import Contract, Entity, Flag, Identifier, Relation, SanctionEntry, SanctionMatch, SourceDocument
from core.resolve import resolve
from detectors._company import cluster_attrs

log = logging.getLogger("engines.company")
LEI_RE = re.compile(r"^[A-Z0-9]{18}[0-9]{2}$")
VAT_RE = re.compile(r"^(AT|BE|BG|CY|CZ|DE|DK|EE|EL|GR|ES|FI|FR|HR|HU|IE|IT|LT|LU|LV|MT|NL|PL|PT|RO|SE|SI|SK|XI)[0-9A-Z]{2,13}$")
UKCO_RE = re.compile(r"^(\d{8}|(SC|NI|OC|SO|NC|R0|IP|SP|NF|FC|LP|SL|SF|NL|NO|NP|ES|GE|GN|GS|AC|SA|SR|ZC)\d{6})$")
DOMAIN_RE = re.compile(r"^(https?://)?([a-z0-9-]+\.)+[a-z]{2,24}(/.*)?$", re.I)


def classify(q):
    s = (q or "").strip()
    c = re.sub(r"[\s.\-]", "", s).upper()
    if LEI_RE.match(c):
        return "lei", c
    if VAT_RE.match(c):
        return "vat", ("EL" + c[2:]) if c.startswith("GR") else c
    if UKCO_RE.match(c):
        return "uk_company", c
    if c.isdigit() and len(c) == 9:  # bare Greek AFM
        return "vat", "EL" + c
    if DOMAIN_RE.match(s) and " " not in s:
        return "domain", s.lower().split("//")[-1].split("/")[0].removeprefix("www.")
    return "name", s


def _local(session, kind, value, limit=10):
    if kind in ("lei", "vat", "uk_company"):
        scheme = {"lei": "lei", "vat": "vat", "uk_company": "companies_house"}[kind]
        q = session.query(Entity).join(Identifier, Identifier.entity_id == Entity.id) \
            .filter(Identifier.scheme == scheme, Identifier.value == value)
        return q.limit(limit).all()
    if kind == "domain":
        out = []
        for e in session.query(Entity).filter(Entity.kind == "company").limit(20000):
            w = (e.attrs or {}).get("website") or ""
            if value in w.lower():
                out.append(e)
                if len(out) >= limit:
                    break
        return out
    nl = N.name_latin(value, "company")
    if not nl:
        return []
    return session.query(Entity).filter(Entity.kind == "company", or_(Entity.name_latin == nl, Entity.name_latin.like(f"{nl}%"))) \
        .order_by(Entity.name_latin).limit(limit).all()


def _live(session, kind, value, transport=None, notes=None):
    from ingest import companies_house, gemi, gleif, vies
    out, notes = [], notes if notes is not None else []
    try:
        if kind == "lei":
            e = gleif.by_lei(session, value, transport)
            out += [e] if e else []
        elif kind == "vat":
            r = vies.check(session, value, transport)
            if r.get("entity"):
                out.append(r["entity"])
            elif r.get("error") in ("MS_UNAVAILABLE", "SERVICE_UNAVAILABLE", "TIMEOUT", "MS_MAX_CONCURRENT_REQ"):
                notes.append("The EU VAT service (VIES) for this country is temporarily unavailable. Try again later.")
            elif not r.get("valid"):
                notes.append("This VAT number is not active in the EU VAT register (VIES).")
            if value.startswith("EL") and gemi.enabled():
                out += gemi.search(session, afm=value, transport=transport, limit=1)
        elif kind == "uk_company":
            e = companies_house.company(session, value, transport)
            out += [e] if e else []
        elif kind == "name":
            out += gleif.search(session, value, limit=5, transport=transport)
            out += companies_house.search(session, value, transport=transport, limit=3)
            out += gemi.search(session, name=value, transport=transport, limit=3)
        if kind in ("uk_company",) and not companies_house.enabled():
            notes.append("UK Companies House isn't connected yet (needs a free API key).")
        if kind == "vat" and value.startswith("EL") and not gemi.enabled():
            notes.append("The Greek business registry (GEMI) isn't connected yet (needs an API key).")
    except Exception as e:  # noqa: BLE001 - live sources are best-effort; local data still answers
        log.warning("live lookup failed (%s): %s", kind, type(e).__name__)
        notes.append("A registry didn't answer; showing what we already have.")
    return [e for e in out if e]


def search(session, q, live=True, transport=None):
    kind, value = classify(q)
    found = {e.cluster_id: e for e in _local(session, kind, value)}
    notes = []
    if live:
        new = _live(session, kind, value, transport, notes)
        if new:
            resolve(session, entity_ids=[e.id for e in new])
            for e in new:
                session.refresh(e)
                found.setdefault(e.cluster_id, e)
    session.commit()
    rows = []
    for cl, e in found.items():
        a = cluster_attrs(session, cl)
        rows.append({"id": cl, "name": e.canonical_name, "country": e.country, "status": a.get("status"),
                     "incorporated": a.get("incorporation_date"), "city": a.get("city"),
                     "ids": sorted({f"{i.scheme}:{i.value}" for i in session.query(Identifier).join(Entity, Entity.id == Identifier.entity_id)
                                    .filter(Entity.cluster_id == cl)})[:6]})
    return {"query": q, "kind": kind, "results": rows[:15], "notes": notes}


def _age(inc):
    try:
        d = date.fromisoformat(str(inc)[:10])
    except (TypeError, ValueError):
        return None
    return (date.today() - d).days


def profile(session, cluster_id, live=True, transport=None):
    members = session.query(Entity).filter_by(cluster_id=cluster_id).all()
    if not members:
        return None
    main = min(members, key=lambda e: e.id)
    ids = sorted({(i.scheme, i.value) for i in session.query(Identifier).filter(Identifier.entity_id.in_([m.id for m in members]))})
    if live:
        _refresh_parents(session, main, dict(ids), transport)
        _screen(session, cluster_id, transport)
    a = cluster_attrs(session, cluster_id)
    member_ids = [m.id for m in members]
    people = []
    for r, e in session.query(Relation, Entity).join(Entity, Entity.id == Relation.src_id) \
            .filter(Relation.dst_id.in_(member_ids), Relation.type.in_(("officer_of", "owner_of"))):
        people.append({"id": e.cluster_id, "name": e.canonical_name, "kind": e.kind, "country": e.country if e.kind != "person" else None,
                       "relation": "owner" if r.type == "owner_of" else "officer", "role": (r.attrs or {}).get("role"),
                       "share": (r.attrs or {}).get("percentage") or (r.attrs or {}).get("natures"),
                       "basis": (r.attrs or {}).get("basis"), "from": str(r.start) if r.start else None,
                       "to": str(r.end) if r.end else None, "source_doc": r.source_doc_id})
    subs = [{"id": e.cluster_id, "name": e.canonical_name, "country": e.country}
            for r, e in session.query(Relation, Entity).join(Entity, Entity.id == Relation.dst_id)
            .filter(Relation.src_id.in_(member_ids), Relation.type == "owner_of")]
    linked_ids = member_ids + [p["id"] for p in people]
    sanctions = []
    for m, se in session.query(SanctionMatch, SanctionEntry).join(SanctionEntry, SanctionEntry.id == SanctionMatch.entry_id) \
            .filter(SanctionMatch.entity_id.in_(linked_ids), SanctionMatch.status != "rejected"):
        who = "company" if m.entity_id in member_ids else next((p["name"] for p in people if p["id"] == m.entity_id), "linked person")
        sanctions.append({"who": who, "list_name": se.name, "topics": se.topics, "datasets": se.datasets, "basis": m.basis,
                          "score": m.score, "url": f"https://www.opensanctions.org/entities/{se.id}/"})
    from ingest import icij
    leaks = icij.matches(session, main)
    contracts = session.query(Contract).filter(Contract.supplier_id.in_(member_ids)).order_by(Contract.award_date.desc()).all()
    bought = session.query(Contract).filter(Contract.buyer_id.in_(member_ids)).count()
    flags = [f for f in session.query(Flag).order_by(Flag.strength.desc()).limit(5000) if cluster_id in (f.entity_ids or [])]
    docs = {m.source_doc_id for m in members if m.source_doc_id}
    sources = [{"id": d.id, "source": d.source, "url": d.url, "fetched": str(d.fetched_at)[:10]}
               for d in session.query(SourceDocument).filter(SourceDocument.id.in_(docs))] if docs else []
    session.commit()
    return {
        "id": cluster_id, "name": main.canonical_name, "other_names": sorted({m.canonical_name for m in members} - {main.canonical_name}),
        "country": main.country, "ids": [{"scheme": s, "value": v} for s, v in ids],
        "registered": {"incorporated": a.get("incorporation_date"), "age_days": _age(a.get("incorporation_date")),
                       "status": a.get("status"), "legal_form": a.get("legal_form"), "dissolved": a.get("dissolution_date"),
                       "address": a.get("address"), "registered_address": a.get("registered_address"),
                       "activity": a.get("activity") or a.get("activity_codes"), "website": a.get("website"),
                       "last_accounts": a.get("last_accounts") or a.get("last_filing_date")},
        "people": people, "subsidiaries": subs[:50], "sanctions": sanctions, "offshore_leaks": leaks,
        "contracts": {"count": len(contracts), "total_eur": round(sum(c.value_eur or 0 for c in contracts), 2), "as_buyer": bought,
                      "latest": [{"id": c.id, "title": c.title, "value_eur": c.value_eur, "date": str(c.award_date) if c.award_date else None,
                                  "cpv": c.cpv} for c in contracts[:15]]},
        "flags": [{"id": f.id, "detector": f.detector_id, "strength": f.strength, "summary": f.summary,
                   "innocent_reasons": f.innocent_reasons} for f in flags[:30]],
        "sources": sources,
    }


def _refresh_parents(session, main, ids, transport):
    lei = ids.get("lei")
    if not lei or (main.attrs or {}).get("parents_checked"):
        return
    try:
        from ingest import gleif
        gleif.parents(session, main, lei, transport)
        main.attrs = {**(main.attrs or {}), "parents_checked": str(date.today())}
    except Exception as e:  # noqa: BLE001
        log.warning("gleif parents failed: %s", type(e).__name__)


def _screen(session, cluster_id, transport):
    from ingest import opensanctions
    ents = session.query(Entity).filter_by(cluster_id=cluster_id).all()
    ids = [e.id for e in ents]
    linked = [e for _, e in session.query(Relation, Entity).join(Entity, Entity.id == Relation.src_id)
              .filter(Relation.dst_id.in_(ids), Relation.type.in_(("officer_of", "owner_of")))]
    for e in (ents + linked)[:40]:
        try:
            opensanctions.match_entity(session, e, transport)
        except Exception as ex:  # noqa: BLE001
            log.warning("screening failed: %s", type(ex).__name__)


def check_website(session, cluster_id, link_ctx=None):
    """E1 on the company's website; stores website_registered (used by C02) and returns the Link Check result."""
    from engines.linkcheck.checks import check
    members = session.query(Entity).filter_by(cluster_id=cluster_id).all()
    a = cluster_attrs(session, cluster_id)
    site = a.get("website")
    main = min(members, key=lambda e: e.id)
    if not site:
        main.attrs = {**(main.attrs or {}), "website_checked": str(date.today())}
        session.commit()
        return None
    r = check(site, link_ctx) if link_ctx else check(site)
    main.attrs = {**(main.attrs or {}), "website_checked": str(date.today()),
                  "website_registered": r["domain"].get("registered")}
    session.commit()
    return r
