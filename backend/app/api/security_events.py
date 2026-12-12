"""Authenticated activity history and extension outcome reporting."""

from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from app.services.authentication import AuthStoreUnavailable, require_authenticated_user, validate_request_origin
from app.services.security_events import (
    InvalidScanReference,
    OutcomeNotEligible,
    SecurityEventStoreUnavailable,
    get_security_event_repository,
)

router = APIRouter(prefix="/api/v1/security-events", tags=["Security Events"])


class OutcomeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scan_reference: str = Field(min_length=40, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")
    event_type: Literal["warning", "block"]


class SecurityEventResponse(BaseModel):
    event_id: str
    timestamp: datetime
    event_type: Literal["scan", "warning", "block"]
    url: str = Field(min_length=1, max_length=2048)
    hostname: str = Field(min_length=1, max_length=253)
    scheme: Literal["http", "https"]
    url_fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    risk_level: Literal["LOW", "MEDIUM", "HIGH", "UNKNOWN"]
    risk_points: int = Field(ge=0, le=100)
    phishing_probability: float = Field(ge=0, le=1)
    allowed: bool
    source: Literal["dashboard", "extension"]
    reasons: list[str] = Field(max_length=20)


class SecurityEventListResponse(BaseModel):
    items: list[SecurityEventResponse]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1, le=100)


class ActivityResponse(BaseModel):
    period_start: datetime
    period_end: datetime
    total_events: int = Field(ge=0)
    total_scans: int = Field(ge=0)
    confirmed_threats: int = Field(ge=0)
    warnings: int = Field(ge=0)
    allowed_urls: int = Field(ge=0)
    blocked_urls: int = Field(ge=0)
    by_type: dict[str, int]
    by_risk: dict[str, int]
    daily: list[dict[str, int | str]]


def _event_response(item: dict) -> dict:
    return {
        "event_id": str(item["_id"]),
        "timestamp": item["timestamp"],
        "event_type": item["event_type"],
        "url": item.get("url") or f"{item.get('scheme', 'https')}://{item['hostname']}/",
        "hostname": item["hostname"],
        "scheme": item["scheme"],
        "url_fingerprint": item["url_fingerprint"],
        "risk_level": item["risk_level"],
        "risk_points": item["risk_points"],
        "phishing_probability": item["phishing_probability"],
        "allowed": item["allowed"],
        "source": item["source"],
        "reasons": item["reasons"],
    }


def _date_window(start: datetime | None, end: datetime | None) -> tuple[datetime | None, datetime | None]:
    if start and start.tzinfo is None:
        start = start.replace(tzinfo=timezone.utc)
    if end and end.tzinfo is None:
        end = end.replace(tzinfo=timezone.utc)
    if start and end and start > end:
        raise HTTPException(status_code=422, detail="The start date must be before the end date.")
    return start, end


@router.post("/outcomes")
def record_extension_outcome(
    payload: OutcomeRequest,
    request: Request,
    user: dict = Depends(require_authenticated_user),
):
    if getattr(request.state, "auth_transport", None) != "bearer":
        raise HTTPException(status_code=403, detail="Extension outcomes require an extension session.")
    validate_request_origin(request)
    try:
        created = get_security_event_repository().record_outcome(
            str(user["_id"]), payload.scan_reference, payload.event_type, "extension"
        )
        return {"accepted": True, "duplicate": not created}
    except InvalidScanReference as exc:
        raise HTTPException(status_code=404, detail="The scan reference is invalid or expired.") from exc
    except OutcomeNotEligible as exc:
        raise HTTPException(status_code=422, detail="The server assessment does not qualify for this outcome.") from exc
    except (SecurityEventStoreUnavailable, AuthStoreUnavailable) as exc:
        raise HTTPException(status_code=503, detail="Security event storage is unavailable.") from exc


@router.get("", response_model=SecurityEventListResponse)
def list_security_events(
    start: datetime | None = None,
    end: datetime | None = None,
    risk_level: Literal["LOW", "MEDIUM", "HIGH", "UNKNOWN"] | None = None,
    event_type: Literal["scan", "warning", "block"] | None = None,
    page: int = Query(default=1, ge=1, le=1000000),
    page_size: int = Query(default=20, ge=1, le=100),
    user: dict = Depends(require_authenticated_user),
):
    start, end = _date_window(start, end)
    try:
        result = get_security_event_repository().list_events(
            str(user["_id"]), page, page_size, start, end, risk_level, event_type
        )
        return {"items": [_event_response(item) for item in result["items"]], "total": result["total"], "page": page, "page_size": page_size}
    except (SecurityEventStoreUnavailable, AuthStoreUnavailable) as exc:
        raise HTTPException(status_code=503, detail="Security event storage is unavailable.") from exc


@router.get("/activity", response_model=ActivityResponse)
def security_activity(
    days: int = Query(default=30, ge=1, le=365),
    user: dict = Depends(require_authenticated_user),
):
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    try:
        return {"period_start": start, "period_end": end, **get_security_event_repository().activity(str(user["_id"]), start, end)}
    except (SecurityEventStoreUnavailable, AuthStoreUnavailable) as exc:
        raise HTTPException(status_code=503, detail="Security event storage is unavailable.") from exc


@router.delete("")
def clear_security_events(user: dict = Depends(require_authenticated_user)):
    try:
        return get_security_event_repository().clear_user(str(user["_id"]))
    except (SecurityEventStoreUnavailable, AuthStoreUnavailable) as exc:
        raise HTTPException(status_code=503, detail="Security event storage is unavailable.") from exc
