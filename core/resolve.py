"""Entity resolution (spec section 4): normalise -> block -> compare -> Fellegi-Sunter match probability.
>= 0.95 auto-merge, 0.80-0.95 human review queue, < 0.80 reject. People need >= 2 strong attributes, never name alone.
Every merge keeps provenance in merge_log and can be undone.

The weights below are hand-set Fellegi-Sunter log-likelihood ratios (Splink's model). `fit_weights()` re-estimates
them from reviewed candidates once there are labels; Splink itself can replace `pair_probability` later without
changing callers."""
import math
from collections import defaultdict

from rapidfuzz import fuzz
from rapidfuzz.distance import JaroWinkler

from core import normalize as N
from core.models import AuditLog, Entity, Identifier, MatchCandidate, MergeLog, Position, Relation, SourceDocument, now

AUTO_MERGE, REVIEW = 0.95, 0.80
STRONG_SCHEMES = {"vat", "lei", "registry", "companies_house", "gemi", "wikidata", "opensanctions", "duns", "edrpou",
                  "cik", "ein", "ch_officer", "ep_mep", "uk_mp", "bioguide", "fec_candidate"}
PRIOR = 0.02  # prior probability that two records in the same block are the same entity
W = {
    "name_exact": 4.0, "name_high": 2.5, "name_mid": 0.8, "name_low": -3.0,
    "postcode_same": 1.6, "postcode_diff": -0.8,
    "addr_same": 2.2, "addr_near": 0.8, "addr_far": -1.5,
    "officer_shared": 2.0, "phone_same": 2.5, "email_domain_same": 1.8,
    "country_diff": -4.0, "id_conflict": -6.0,
    "dob_same": 4.0, "dob_diff": -8.0, "same_office": 3.0, "same_role_city": 2.5,
    "jurisdiction_same": 1.0, "jurisdiction_diff": -1.0, "name_exact_same_registry": 3.0,
}
# registered-agent hubs: thousands of companies share these postcodes, so they say nothing about location
AGENT_POSTCODES = {("US", "19801"), ("US", "19808"), ("US", "19899"), ("US", "82801"), ("US", "89501"), ("US", "89169"),
                   ("US", "87501"), ("US", "10011")}


def _postcodes(e):
    a = e.attrs or {}
    out = {p for p in (a.get("postcode"), a.get("registered_postcode")) if p}
    if e.country == "US":
        out = {p[:5] for p in out}
    return {p for p in out if (e.country, p) not in AGENT_POSTCODES}


def _first_line(addr):
    return N.address_norm((addr or "").split(",")[0]) if addr else ""


def upsert_entity(session, kind, name, country=None, ids=None, attrs=None, source_doc_id=None, reuse_exact_name=False):
    """Find by a strong identifier, else create. Returns the Entity (cluster_id set).
    reuse_exact_name: for bulk feeds whose records lack IDs (TED buyers), reuse an organisation with the same
    normalised name, kind and country instead of creating a duplicate. Never applies to people."""
    ids = {k: str(v).strip().upper().replace(" ", "") for k, v in (ids or {}).items() if v}
    for scheme, value in ids.items():
        if scheme in STRONG_SCHEMES:
            hit = (session.query(Entity).join(Identifier, Identifier.entity_id == Entity.id)
                   .filter(Identifier.scheme == scheme, Identifier.value == value, Entity.kind == kind).first())
            if hit:
                if attrs:
                    hit.attrs = {**(hit.attrs or {}), **{k: v for k, v in _clean_attrs(attrs, country).items() if v is not None}}
                if kind == "person":
                    _note_join(session, hit, name, scheme, value, source_doc_id)
                have = {(i.scheme, i.value) for i in session.query(Identifier).filter_by(entity_id=hit.id)}
                for sc, val in ids.items():
                    if (sc, val) not in have:
                        session.add(Identifier(entity_id=hit.id, scheme=sc, value=val, source_doc_id=source_doc_id))
                session.flush()
                return hit
    if reuse_exact_name and not ids and kind != "person":
        nl = N.name_latin(name, kind)
        if nl and len(nl) >= 3:
            hit = session.query(Entity).filter(Entity.kind == kind, Entity.country == country, Entity.name_latin == nl).first()
            if hit:
                if attrs:
                    hit.attrs = {**(hit.attrs or {}), **{k: v for k, v in _clean_attrs(attrs, country).items() if v is not None}}
                return hit
    e = Entity(kind=kind, canonical_name=name.strip(), name_norm=N.name_native(name),
               name_latin=N.name_latin(name, "company" if kind != "person" else "person"),
               country=(country or "").upper()[:2] or None, attrs=_clean_attrs(attrs, country),
               source_doc_id=source_doc_id)
    session.add(e)
    session.flush()
    e.cluster_id = e.id
    for scheme, value in ids.items():
        session.add(Identifier(entity_id=e.id, scheme=scheme, value=value, source_doc_id=source_doc_id))
    session.flush()
    return e


def _note_join(session, e, name, scheme, value, source_doc_id):
    """People joined on a strong ID keep a record of the name each other source used (for the person-merge audit;
    `_` attributes are never shown on public pages)."""
    if not source_doc_id or source_doc_id == e.source_doc_id:
        return
    src = session.get(SourceDocument, source_doc_id)
    seen = list((e.attrs or {}).get("_seen_names") or [])
    key = (N.name_native(name), src.source if src else None)
    if any((N.name_native(x["name"]), x.get("source")) == key for x in seen) or len(seen) >= 10:
        return
    seen.append({"name": name, "source": src.source if src else None, "via": f"{scheme}:{value}", "doc": source_doc_id})
    e.attrs = {**(e.attrs or {}), "_seen_names": seen}


def _clean_attrs(attrs, country):
    a = dict(attrs or {})
    if a.get("address") and not a.get("postcode"):
        a["postcode"] = N.postcode(a["address"], country)
    if a.get("phone"):
        a["phone"] = N.phone_e164(a["phone"], country) or a["phone"]
    if a.get("email"):
        a["email_domain"] = N.email_domain(a.pop("email"))
    elif a.get("website"):
        a.setdefault("email_domain", N.email_domain(a["website"].split("//")[-1].split("/")[0].removeprefix("www.")))
    return a


def _haversine_m(a, b):
    la1, lo1, la2, lo2 = map(math.radians, (a[0], a[1], b[0], b[1]))
    h = math.sin((la2 - la1) / 2) ** 2 + math.cos(la1) * math.cos(la2) * math.sin((lo2 - lo1) / 2) ** 2
    return 2 * 6371000 * math.asin(math.sqrt(h))


class Context:
    """Per-run lookups: identifiers, officers, offices."""

    def __init__(self, session):
        self.ids = defaultdict(set)
        for i in session.query(Identifier).all():
            self.ids[i.entity_id].add((i.scheme, i.value))
        self.officers = defaultdict(set)  # company entity -> person clusters (officer/owner)
        self.roles = defaultdict(set)     # person entity -> (company cluster, city)
        ent_cluster = dict(session.query(Entity.id, Entity.cluster_id).all())
        city = {e.id: (e.attrs or {}).get("city") for e in session.query(Entity).filter(Entity.kind == "company")}
        for r in session.query(Relation).filter(Relation.type.in_(("officer_of", "owner_of"))):
            self.officers[r.dst_id].add(ent_cluster.get(r.src_id))
            self.roles[r.src_id].add((ent_cluster.get(r.dst_id), (city.get(r.dst_id) or "").lower()))
        self.offices = defaultdict(set)
        for p in session.query(Position).all():
            self.offices[p.person_id].add((ent_cluster.get(p.body_id), (p.role or "").lower()))


def compare(a, b, ctx):
    """Return (features, log-likelihood sum, strong_count, decisive_id)."""
    f, ll, strong = {}, 0.0, 0
    aa, ba = a.attrs or {}, b.attrs or {}
    ida, idb = ctx.ids.get(a.id, set()), ctx.ids.get(b.id, set())
    shared = {(s, v) for s, v in ida & idb if s in STRONG_SCHEMES}
    conflict = {s for s, _ in ida if s in STRONG_SCHEMES} & {s for s, _ in idb if s in STRONG_SCHEMES}
    conflict = {s for s in conflict if {v for x, v in ida if x == s}.isdisjoint({v for x, v in idb if x == s})}
    if shared:
        f["id_match"] = sorted(f"{s}:{v}" for s, v in shared)
        strong += 1
    if conflict:
        f["id_conflict"] = sorted(conflict)
        ll += W["id_conflict"]
    jw = JaroWinkler.similarity(a.name_latin or "", b.name_latin or "")
    ts = fuzz.token_set_ratio(a.name_latin or "", b.name_latin or "") / 100
    sim = max(jw, ts)
    f["name_sim"] = round(sim, 3)
    if a.name_latin and a.name_latin == b.name_latin:
        ll += W["name_exact"]
    elif sim >= 0.95:
        ll += W["name_high"]
    elif sim >= 0.85:
        ll += W["name_mid"]
    else:
        ll += W["name_low"]
    if a.country and b.country and a.country != b.country:
        ll += W["country_diff"]
        f["country_diff"] = True
    pa, pb = _postcodes(a), _postcodes(b)
    if pa and pb:
        same = bool(pa & pb)
        ll += W["postcode_same"] if same else W["postcode_diff"]
        f["postcode_same"] = same
    ja, jb = aa.get("jurisdiction"), ba.get("jurisdiction")
    if a.kind != "person" and ja and jb:
        if ja == jb:
            ll += W["jurisdiction_same"]
            f["jurisdiction_same"] = True
            if a.name_latin and a.name_latin == b.name_latin:
                ll += W["name_exact_same_registry"]  # a registry doesn't allow two live companies with one name
                f["name_exact_same_registry"] = True
        else:
            ll += W["jurisdiction_diff"]
            f["jurisdiction_diff"] = True
    if aa.get("lat") is not None and ba.get("lat") is not None:
        d = _haversine_m((aa["lat"], aa["lon"]), (ba["lat"], ba["lon"]))
        f["distance_m"] = round(d)
        ll += W["addr_same"] if d <= 100 else W["addr_near"] if d <= 1000 else W["addr_far"] if d > 20000 else 0
    elif aa.get("address") and ba.get("address") and (N.address_norm(aa["address"]) == N.address_norm(ba["address"])
                                                       or (f.get("postcode_same") and len(_first_line(aa["address"])) >= 6
                                                           and _first_line(aa["address"]) == _first_line(ba["address"]))):
        ll += W["addr_same"]
        f["address_same"] = True
    if a.kind == "company":
        so = (ctx.officers.get(a.id, set()) & ctx.officers.get(b.id, set())) - {None}
        if so:
            f["shared_officers"] = len(so)
            ll += W["officer_shared"] * min(2, len(so))
    if aa.get("phone") and aa.get("phone") == ba.get("phone"):
        ll += W["phone_same"]
        f["phone_same"] = True
    if aa.get("email_domain") and aa.get("email_domain") == ba.get("email_domain"):
        ll += W["email_domain_same"]
        f["email_domain_same"] = True
    if a.kind == "person":
        if aa.get("dob") and ba.get("dob"):
            if aa["dob"] == ba["dob"]:
                ll += W["dob_same"]
                strong += 1
                f["dob_same"] = True
            else:
                ll += W["dob_diff"]
                f["dob_diff"] = True
        if ctx.offices.get(a.id, set()) & ctx.offices.get(b.id, set()):
            ll += W["same_office"]
            strong += 1
            f["same_office"] = True
        if (ctx.roles.get(a.id, set()) & ctx.roles.get(b.id, set())) - {(None, "")}:
            ll += W["same_role_city"]
            strong += 1
            f["same_role_city"] = True
    return f, ll, strong, bool(shared)


def pair_probability(a, b, ctx):
    f, ll, strong, decisive = compare(a, b, ctx)
    logit = math.log(PRIOR / (1 - PRIOR)) + ll
    p = 1 / (1 + math.exp(-max(-40, min(40, logit))))
    if decisive and "id_conflict" not in f and "dob_diff" not in f:
        p = max(p, 0.995)
    if a.kind == "person" and strong < 2:
        p = min(p, 0.5)
        f["blocked"] = "people need 2+ strong attributes (registry id, official dob, same office, same role+city)"
    f["strong_attributes"] = strong
    return round(p, 4), f


def blocking_keys(e, ctx):
    keys = set()
    tok = N.first_token(e.name_latin)
    if len(tok) >= 2:
        keys.add(f"t|{e.kind}|{e.country}|{tok}")
    pc = (e.attrs or {}).get("postcode")
    if pc and e.kind != "person":
        keys.add(f"p|{e.kind}|{e.country}|{pc}")
    for s, v in ctx.ids.get(e.id, ()):
        if s in STRONG_SCHEMES:
            keys.add(f"i|{e.kind}|{s}|{v}")
    return keys


def merge(session, keep_cluster, merged_cluster, probability, features, decided_by="auto"):
    if keep_cluster == merged_cluster:
        return None
    moved = [e.id for e in session.query(Entity).filter(Entity.cluster_id == merged_cluster)]
    session.query(Entity).filter(Entity.cluster_id == merged_cluster).update({Entity.cluster_id: keep_cluster})
    log = MergeLog(kept_cluster=keep_cluster, merged_cluster=merged_cluster, moved_entity_ids=moved,
                   probability=probability, features=features, decided_by=decided_by)
    session.add(log)
    session.flush()
    session.add(AuditLog(actor=decided_by, action="merge", object_type="merge_log", object_id=log.id,
                         detail={"kept": keep_cluster, "merged": merged_cluster, "p": probability}))
    return log


def undo_merge(session, merge_id, actor):
    log = session.get(MergeLog, merge_id)
    if not log or log.undone_at:
        return False
    origin = (log.features or {}).get("origin")
    if origin:  # group merge: each entity goes back to its own former cluster
        by_cluster = defaultdict(list)
        for eid, cl in origin.items():
            by_cluster[cl].append(int(eid))
        for cl, eids in by_cluster.items():
            session.query(Entity).filter(Entity.id.in_(eids)).update({Entity.cluster_id: cl}, synchronize_session=False)
    else:
        session.query(Entity).filter(Entity.id.in_(log.moved_entity_ids)).update(
            {Entity.cluster_id: log.merged_cluster}, synchronize_session=False)
    log.undone_at = now()
    session.add(AuditLog(actor=actor, action="undo_merge", object_type="merge_log", object_id=log.id))
    return True


def resolve(session, entity_ids=None, actor="auto"):
    """Compare records within blocks. With entity_ids, only pairs touching those entities (incremental runs)."""
    ctx = Context(session)
    ents = session.query(Entity).all()
    by_id = {e.id: e for e in ents}
    blocks = defaultdict(list)
    for e in ents:
        for k in blocking_keys(e, ctx):
            blocks[k].append(e.id)
    focus = set(entity_ids) if entity_ids else None
    rejected = {(c.a_id, c.b_id) for c in session.query(MatchCandidate).filter(MatchCandidate.status != "pending")}
    pending = {(c.a_id, c.b_id) for c in session.query(MatchCandidate).filter(MatchCandidate.status == "pending")}
    stats = {"pairs": 0, "merged": 0, "review": 0}
    members_of = defaultdict(set)
    for e in ents:
        members_of[e.cluster_id].add(e.id)

    def _merge_group(keep, gones):
        """One statement for a whole exact-name group (a TED buyer may appear in hundreds of notices)."""
        gones = [g for g in dict.fromkeys(gones) if g != keep]
        origin = {str(eid): g for g in gones for eid in members_of.get(g, ())}
        moved = sorted(int(e) for e in origin)
        session.query(Entity).filter(Entity.cluster_id.in_(gones)).update({Entity.cluster_id: keep}, synchronize_session=False)
        log = MergeLog(kept_cluster=keep, merged_cluster=gones[0], moved_entity_ids=moved, probability=0.97,
                       features={"exact_name_same_country": True, "merged_clusters": gones, "origin": origin}, decided_by=actor)
        session.add(log)
        session.flush()
        session.add(AuditLog(actor=actor, action="merge", object_type="merge_log", object_id=log.id,
                             detail={"kept": keep, "merged": gones[:50], "n": len(gones), "rule": "exact_name"}))
        for g in gones:
            for eid in members_of.pop(g, ()):
                by_id[eid].cluster_id = keep
                members_of[keep].add(eid)
        stats["merged"] += len(gones)

    def _merge(keep, gone, p, feats):
        merge(session, keep, gone, p, feats, actor)
        for eid in members_of.pop(gone, ()):
            by_id[eid].cluster_id = keep
            members_of[keep].add(eid)
        stats["merged"] += 1

    # exact normalised name + same kind + same country (not people): a registry doesn't hold two live
    # organisations with one name, so merge unless a strong identifier disagrees
    exact = defaultdict(list)
    for e in ents:
        if e.kind != "person" and e.name_latin and len(e.name_latin) >= 4 and (not focus or e.id in focus or True):
            exact[(e.kind, e.country, e.name_latin)].append(e.id)
    for key, ids_ in exact.items():
        if len(ids_) < 2 or (focus and not focus.intersection(ids_)):
            continue
        ids_.sort()
        keeper = by_id[ids_[0]]
        kid = {(sc, v) for sc, v in ctx.ids.get(keeper.id, ()) if sc in STRONG_SCHEMES}
        gone = []
        for other in ids_[1:]:
            o = by_id[other]
            if o.cluster_id == keeper.cluster_id or o.cluster_id in gone:
                continue
            oid = {(sc, v) for sc, v in ctx.ids.get(o.id, ()) if sc in STRONG_SCHEMES}
            if {sc for sc, _ in kid} & {sc for sc, _ in oid} and not (kid & oid):
                continue  # same name, different VAT/LEI: different organisations
            kc, oc = (keeper.attrs or {}).get("city"), (o.attrs or {}).get("city")
            if kc and oc and N.address_norm(kc) != N.address_norm(oc):
                continue  # e.g. "Τμήμα Περιβάλλοντος" exists in many towns
            if o.kind == "company":
                ka, oa = (keeper.attrs or {}).get("address"), (o.attrs or {}).get("address")
                kp, op = _postcodes(keeper), _postcodes(o)
                if (kp and op and not kp & op) or (ka and oa and _first_line(ka) != _first_line(oa)):
                    continue  # conflicting address: leave it to the scored comparison / review queue
            gone.append(o.cluster_id)
            kid |= oid
        if gone:
            _merge_group(keeper.cluster_id, gone)
    seen = set()
    for members in blocks.values():
        if len(members) < 2 or len(members) > 500:  # oversized blocks are skipped (too generic a key)
            continue
        for i, x in enumerate(members):
            for y in members[i + 1:]:
                a_id, b_id = min(x, y), max(x, y)
                if (a_id, b_id) in seen or (focus and a_id not in focus and b_id not in focus):
                    continue
                seen.add((a_id, b_id))
                a, b = by_id[a_id], by_id[b_id]
                if a.cluster_id == b.cluster_id or (a_id, b_id) in rejected:
                    continue
                stats["pairs"] += 1
                p, feats = pair_probability(a, b, ctx)
                if p >= AUTO_MERGE:
                    keep, gone = sorted((a.cluster_id, b.cluster_id))
                    _merge(keep, gone, p, feats)
                elif p >= REVIEW and (a_id, b_id) not in pending:
                    session.add(MatchCandidate(a_id=a_id, b_id=b_id, probability=p, features=feats))
                    pending.add((a_id, b_id))
                    stats["review"] += 1
    session.flush()
    return stats


def decide_candidate(session, cand_id, accept, reviewer):
    c = session.get(MatchCandidate, cand_id)
    if not c or c.status != "pending":
        return None
    c.status = "accepted" if accept else "rejected"
    session.add(AuditLog(actor=reviewer, action="match_" + c.status, object_type="match_candidate", object_id=c.id))
    if accept:
        a, b = session.get(Entity, c.a_id), session.get(Entity, c.b_id)
        keep, gone = sorted((a.cluster_id, b.cluster_id))
        return merge(session, keep, gone, c.probability, c.features, reviewer)
    return None


def fit_weights(session):
    """Re-estimate W from reviewed candidates (needs labels): per feature, log(P(f|match) / P(f|non-match))."""
    rows = session.query(MatchCandidate).filter(MatchCandidate.status.in_(("accepted", "rejected"))).all()
    if len(rows) < 50:
        return None
    out = {}
    for feat in ("postcode_same", "phone_same", "email_domain_same", "same_office", "address_same"):
        m = sum(1 for r in rows if r.status == "accepted" and (r.features or {}).get(feat)) + 1
        u = sum(1 for r in rows if r.status == "rejected" and (r.features or {}).get(feat)) + 1
        n_m = sum(1 for r in rows if r.status == "accepted") + 2
        n_u = sum(1 for r in rows if r.status == "rejected") + 2
        out[feat] = round(math.log((m / n_m) / (u / n_u)), 2)
    return out
