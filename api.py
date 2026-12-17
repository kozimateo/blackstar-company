"""Real Company: is this company real? Search by name, VAT, LEI, UK company number or website."""
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.concurrency import run_in_threadpool

from engines.company import lookup
from products.shield.common import RateLimit, page
from web.deps import get_session

router = APIRouter()
limit = RateLimit(per_minute=20)


@router.get("/api/company/search")
async def api_search(q: str = Query(min_length=2, max_length=200), s=Depends(get_session), _=Depends(limit)):
    return await run_in_threadpool(lookup.search, s, q)


@router.get("/api/company/{cluster_id}")
async def api_profile(cluster_id: int, s=Depends(get_session), _=Depends(limit)):
    p = await run_in_threadpool(lookup.profile, s, cluster_id)
    if not p:
        raise HTTPException(404, "Company not found")
    return p


@router.post("/api/company/{cluster_id}/website")
async def api_website(cluster_id: int, s=Depends(get_session), _=Depends(limit)):
    r = await run_in_threadpool(lookup.check_website, s, cluster_id)
    return r or {"verdict": None, "detail": "No website on record"}


@router.get("/tools/company")
def company_page():
    return page("company.html")


@router.get("/company/{cluster_id}")
def company_profile_page(cluster_id: int):
    return page("company.html")
