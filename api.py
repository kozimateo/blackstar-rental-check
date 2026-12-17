"""Place tools: Rental Check (public), Plot Watch (reviewer login: it stores polygons and sends alerts),
satellite thumbnails for Plot Watch alerts."""
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from core import config, netsafe
from core.models import PlotAlert, PlotWatch
from products.shield.common import RateLimit, page

from web.deps import get_session

router = APIRouter()
rl = RateLimit(per_minute=6)


class RentalIn(BaseModel):
    url: str = Field(min_length=8, max_length=2000)
    country: str | None = Field(default=None, max_length=2)


@router.post("/api/rental/check")
async def rental_check(body: RentalIn, s=Depends(get_session), _=Depends(rl)):
    from engines import rental
    try:
        return await run_in_threadpool(rental.check, s, body.url, None, None, (body.country or "").upper() or None)
    except netsafe.BlockedURL as e:
        raise HTTPException(400, f"That link can't be checked: {e}") from e


@router.get("/tools/rental-check")
def rental_page():
    return page("rental.html")


