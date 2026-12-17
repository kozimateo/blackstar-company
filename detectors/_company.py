"""Shared helpers for the C (company) detectors."""
from collections import defaultdict
from datetime import date

from core.models import Contract, Entity, Relation

OFFSHORE = {"VG", "KY", "PA", "BZ", "SC", "BS", "MH", "LR", "JE", "GG", "IM", "BM", "AI", "WS", "VU", "LI", "MU", "TC",
            "KN", "AG", "DM", "LC", "VC", "GD", "CK", "NU", "NR", "MC", "AD", "GI", "LB", "BN", "LA"}
# CPV division -> NACE divisions that plausibly supply it (C10). Wholesale/retail (46, 47) may supply any goods (03-44, 48).
CPV_NACE = {
    "03": {"01", "02", "03", "10"}, "09": {"05", "06", "19", "35"}, "14": {"05", "07", "08", "23"},
    "15": {"10", "11", "56"}, "16": {"28", "29"}, "18": {"13", "14", "15"}, "19": {"13", "15", "20", "22"},
    "22": {"18", "58"}, "24": {"20", "21"}, "30": {"26", "28", "62"}, "31": {"26", "27", "43"},
    "32": {"26", "61"}, "33": {"21", "26", "32", "86"}, "34": {"29", "30", "33", "45"}, "35": {"25", "30", "80"},
    "37": {"32"}, "38": {"26", "27", "28", "32"}, "39": {"31", "13", "22", "32"}, "41": {"36"},
    "42": {"28", "33"}, "43": {"28", "33"}, "44": {"16", "22", "23", "24", "25", "43"},
    "45": {"41", "42", "43", "71"}, "48": {"58", "62", "63"}, "50": {"33", "45", "95", "43", "62"},
    "51": {"33", "43"}, "55": {"55", "56"}, "60": {"49", "50", "51", "52", "53"}, "63": {"52", "79"},
    "64": {"53", "61"}, "65": {"35", "36", "37"}, "66": {"64", "65", "66"}, "70": {"68"},
    "71": {"71", "74", "41", "42", "43"}, "72": {"58", "62", "63"}, "73": {"72"},
    "75": {"84"}, "76": {"09"}, "77": {"01", "02", "81"}, "79": {"69", "70", "73", "74", "78", "82", "63"},
    "80": {"85"}, "85": {"86", "87", "88"}, "90": {"37", "38", "39", "81"}, "92": {"59", "60", "90", "91", "93"},
    "98": {"94", "96", "81"},
}
GOODS = {f"{i:02d}" for i in range(3, 45)} | {"48"}


def d(s):
    if not s:
        return None
    if isinstance(s, date):
        return s
    try:
        return date.fromisoformat(str(s)[:10])
    except ValueError:
        return None


def nace_divisions(codes):
    out = set()
    for c in codes or []:
        scheme, _, val = str(c).partition(":")
        val = val.replace(".", "")
        if scheme in ("KAD", "NACE") and len(val) >= 2:
            out.add(val[:2])
        elif scheme == "SIC" and len(val) == 5:  # UK SIC 2007 is NACE-based
            out.add(val[:2])
    return out


def supplier_contracts(session):
    """{supplier cluster id: [Contract, ...]} plus {cluster: [Entity]}"""
    by_cluster = defaultdict(list)
    ents = {}
    for c, e in session.query(Contract, Entity).join(Entity, Entity.id == Contract.supplier_id):
        by_cluster[e.cluster_id].append(c)
        ents.setdefault(e.cluster_id, e)
    return by_cluster, ents


_CACHE = {"on": False, "attrs": None, "people": None}


def begin(session):
    """Bulk-load entity attrs and officer/owner links once for a detector run (avoids a query per company)."""
    attrs, members = defaultdict(dict), {}
    for e in session.query(Entity).order_by(Entity.id):
        members[e.id] = e
        for k, v in (e.attrs or {}).items():
            if v not in (None, "", []):
                attrs[e.cluster_id].setdefault(k, v)
    people = defaultdict(list)
    for r in session.query(Relation).filter(Relation.type.in_(("officer_of", "owner_of"))):
        dst, src = members.get(r.dst_id), members.get(r.src_id)
        if dst is not None and src is not None:
            people[dst.cluster_id].append((r, src))
    _CACHE.update(on=True, attrs=attrs, people=people)


def end():
    _CACHE.update(on=False, attrs=None, people=None)


def cluster_attrs(session, cluster_id):
    if _CACHE["on"]:
        return dict(_CACHE["attrs"].get(cluster_id, {}))
    merged = {}
    for e in session.query(Entity).filter_by(cluster_id=cluster_id).order_by(Entity.id):
        for k, v in (e.attrs or {}).items():
            if v not in (None, "", []):
                merged.setdefault(k, v)
    return merged


def people_of(session, cluster_id, types=("officer_of", "owner_of")):
    """Clusters of persons/companies linked to the company cluster as officer/owner."""
    if _CACHE["on"]:
        return [(r, e) for r, e in _CACHE["people"].get(cluster_id, []) if r.type in types]
    ids = [e.id for e in session.query(Entity.id).filter_by(cluster_id=cluster_id)]
    rows = session.query(Relation, Entity).join(Entity, Entity.id == Relation.src_id) \
        .filter(Relation.dst_id.in_(ids), Relation.type.in_(types)).all()
    return [(r, e) for r, e in rows]


def owner_chain(session, cluster, depth=4):
    """Owners up the chain: list of (level, owner Entity)."""
    out, frontier, seen = [], {cluster}, {cluster}
    for level in range(1, depth + 1):
        nxt = set()
        for cl in frontier:
            for r, e in people_of(session, cl, types=("owner_of",)):
                if e.cluster_id not in seen:
                    seen.add(e.cluster_id)
                    nxt.add(e.cluster_id)
                    out.append((level, e))
        frontier = nxt
        if not frontier:
            break
    return out
