"""OpenSanctions: sanctions, politically exposed persons, crime and debarment lists.

Licence: free for non-commercial use (CC BY-NC); commercial use needs a licence. Two modes:
- OPENSANCTIONS_API_KEY set -> /match API on demand (licensed use).
- OPENSANCTIONS_BULK=1 -> download the `sanctions` and `peps` simple CSVs (non-commercial use only).
Neither set -> skipped and logged. Matches need >= 2 attributes (spec C06): an identifier, or name + country for
companies, or name + birth date for people. Never name alone."""
import csv
import io
import logging

from core import config
from core import normalize as N
from core.models import Identifier, SanctionEntry, SanctionMatch
from ingest.http import client, get

log = logging.getLogger("ingest.opensanctions")
BULK = "https://data.opensanctions.org/datasets/latest/{ds}/targets.simple.csv"
MATCH = "https://api.opensanctions.org/match/default"
COMPANY_SCHEMAS = {"Company", "Organization", "LegalEntity", "PublicBody"}


def _split(v):
    return [x.strip() for x in (v or "").split(";") if x.strip()]


def load_bulk(session, datasets=("sanctions", "peps"), transport=None, max_rows=None):
    if config.get("OPENSANCTIONS_BULK") != "1":
        log.info("opensanctions bulk skipped (set OPENSANCTIONS_BULK=1 for non-commercial use)")
        return 0
    n = 0
    with client(transport, timeout=300) as c:
        for ds in datasets:
            r = get(c, BULK.format(ds=ds), max_bytes=600_000_000)
            topic = "sanction" if ds == "sanctions" else "role.pep" if ds == "peps" else ds
            rows = csv.DictReader(io.StringIO(r.content.decode("utf-8", "ignore")))
            for row in rows:
                upsert_entry(session, {
                    "id": row["id"], "schema": row.get("schema") or "LegalEntity", "name": row.get("name") or "",
                    "aliases": _split(row.get("aliases")), "countries": _split(row.get("countries")),
                    "birth_date": (_split(row.get("birth_date")) or [None])[0], "identifiers": _split(row.get("identifiers")),
                    "datasets": _split(row.get("dataset")), "topics": [topic], "last_seen": row.get("last_seen")})
                n += 1
                if n % 5000 == 0:
                    session.flush()
                if max_rows and n >= max_rows:
                    break
    session.flush()
    return n


def upsert_entry(session, d):
    kind = "company" if d["schema"] in COMPANY_SCHEMAS else "person"
    e = session.get(SanctionEntry, d["id"]) or SanctionEntry(id=d["id"])
    e.schema, e.name = d["schema"], d["name"]
    e.name_latin = N.name_latin(d["name"], kind)
    e.aliases = d.get("aliases") or []
    e.alias_latin = sorted({N.name_latin(a, kind) for a in e.aliases if a})[:50]
    e.countries = [c.upper()[:2] for c in d.get("countries") or []]
    e.birth_date, e.identifiers = d.get("birth_date"), d.get("identifiers") or []
    e.datasets = d.get("datasets") or []
    e.topics = sorted(set((e.topics or []) + (d.get("topics") or [])))
    e.last_seen = d.get("last_seen")
    session.merge(e)
    return e


def match_entity(session, ent, transport=None):
    """Find sanction/PEP entries for one entity (API when keyed, else local table). Stores SanctionMatch rows."""
    found = []
    if config.has("OPENSANCTIONS_API_KEY"):
        found = _api_match(session, ent, transport)
    ids = {i.value.upper() for i in session.query(Identifier).filter_by(entity_id=ent.id)}
    kind_schemas = COMPANY_SCHEMAS if ent.kind != "person" else {"Person"}
    q = session.query(SanctionEntry).filter(SanctionEntry.name_latin == ent.name_latin)
    cands = list(q.limit(50))
    if ent.name_latin and len(cands) < 50:
        # alias hits (JSON contains is dialect-specific; scan entries whose aliases mention the first token)
        tok = N.first_token(ent.name_latin)
        for se in session.query(SanctionEntry).filter(SanctionEntry.name_latin.like(f"%{tok}%")).limit(500):
            if ent.name_latin in (se.alias_latin or []) and se not in cands:
                cands.append(se)
    for se in cands:
        if se.schema not in kind_schemas:
            continue
        basis = ["name"]
        if ids & {x.upper().replace(" ", "") for x in se.identifiers or []}:
            basis.append("identifier")
        a = ent.attrs or {}
        if ent.kind == "person":
            if se.birth_date and a.get("dob") and str(se.birth_date).startswith(a["dob"][:7]):
                basis.append("birth_date")
        elif ent.country and ent.country in (se.countries or []):
            basis.append("country")
        if len(basis) < 2:
            continue  # never on name alone
        score = 0.9 if "identifier" in basis else 0.8 if "birth_date" in basis else 0.6
        found.append((se, score, basis))
    out = []
    for se, score, basis in found:
        m = session.query(SanctionMatch).filter_by(entity_id=ent.id, entry_id=se.id).first()
        if not m:
            m = SanctionMatch(entity_id=ent.id, entry_id=se.id, score=score, basis=basis, topics=se.topics)
            session.add(m)
        out.append(m)
    session.flush()
    return out


def _api_match(session, ent, transport=None):
    schema = "Person" if ent.kind == "person" else "Company"
    props = {"name": [ent.canonical_name]}
    if ent.country:
        props["country" if ent.kind == "person" else "jurisdiction"] = [ent.country.lower()]
    if ent.kind == "person" and (ent.attrs or {}).get("dob"):
        props["birthDate"] = [ent.attrs["dob"]]
    body = {"queries": {"q": {"schema": schema, "properties": props}}}
    try:
        with client(transport, headers={"Authorization": f"ApiKey {config.get('OPENSANCTIONS_API_KEY')}"}) as c:
            r = c.post(MATCH, json=body)
        res = r.json()["responses"]["q"]["results"]
    except Exception as e:  # noqa: BLE001
        log.warning("opensanctions api failed: %s", type(e).__name__)
        return []
    out = []
    for x in res:
        if not x.get("match"):
            continue
        p = x.get("properties", {})
        se = upsert_entry(session, {"id": x["id"], "schema": x["schema"], "name": x.get("caption", ""),
                                    "aliases": p.get("alias", []), "countries": p.get("country", []) + p.get("jurisdiction", []),
                                    "birth_date": (p.get("birthDate") or [None])[0], "identifiers": p.get("registrationNumber", []),
                                    "datasets": x.get("datasets", []), "topics": x.get("topics", [])})
        out.append((se, min(0.9, float(x.get("score", 0.7))), ["api-match"] + (["birth_date"] if "birthDate" in props else ["country"])))
    return out
