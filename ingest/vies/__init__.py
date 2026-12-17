"""EU VIES VAT check (on demand only; the service is for validating a specific number, not bulk download)."""
import json
import re

from core.archive import archive_bytes
from core.resolve import upsert_entity
from ingest.http import client, get

API = "https://ec.europa.eu/taxation_customs/vies/rest-api/ms/{cc}/vat/{num}"
EU = {"AT", "BE", "BG", "CY", "CZ", "DE", "DK", "EE", "EL", "ES", "FI", "FR", "HR", "HU", "IE", "IT", "LT", "LU", "LV",
      "MT", "NL", "PL", "PT", "RO", "SE", "SI", "SK", "XI"}


def parse_vat(s):
    s = re.sub(r"[\s.\-]", "", s or "").upper()
    m = re.match(r"^([A-Z]{2})([0-9A-Z]{2,13})$", s)
    if not m:
        return None
    cc = "EL" if m.group(1) == "GR" else m.group(1)
    return (cc, m.group(2)) if cc in EU else None


def check(session, vat, transport=None, upsert=True):
    p = parse_vat(vat)
    if not p:
        return {"valid": False, "error": "not an EU VAT number"}
    cc, num = p
    url = API.format(cc=cc, num=num)
    with client(transport) as c:
        r = get(c, url, ok=(200, 400, 404))
    j = r.json() if r.status_code == 200 else {}
    out = {"valid": bool(j.get("isValid")), "vat": cc + num, "name": (j.get("name") or "").strip() or None,
           "address": " ".join((j.get("address") or "").split()) or None, "checked": j.get("requestDate")}
    if j.get("userError") and j["userError"] not in ("VALID", "INVALID"):
        out["error"] = j["userError"]  # e.g. MS_UNAVAILABLE
    if upsert and out["valid"] and out["name"] and out["name"] != "---":
        doc = archive_bytes(session, json.dumps(j).encode(), url=url, source="vies", content_type="application/json")
        out["entity"] = upsert_entity(session, "company", out["name"], "GR" if cc == "EL" else cc, ids={"vat": cc + num},
                                      attrs={"address": out["address"]}, source_doc_id=doc.id)
    return out
