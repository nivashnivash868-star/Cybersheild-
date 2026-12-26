"""Case-scoped telephone-number metadata and internal security observations.

Numbering-plan metadata is not subscriber identity, device location, or live carrier data.
"""
from datetime import timedelta
from typing import Literal
import phonenumbers
from phonenumbers import carrier, geocoder
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from app.database import get_db
from app.models import AuditLog, Incident, PhoneThreatReport, User, naive_utc_now
from app.utils.auth import require_roles
from app.utils.crypto import hmac_hex
from app.utils.ratelimit import enforce

router = APIRouter(prefix="/phone-intelligence", tags=["Phone Threat Intelligence"])
owner = require_roles(["Super Admin"])


class Lookup(BaseModel):
    number: str = Field(..., min_length=8, max_length=32)
    incident_id: str = Field(..., min_length=1, max_length=64)


class Report(Lookup):
    category: Literal["Suspected scam", "Suspected phishing", "Unsolicited spam"]


def _parse(payload, db):
    if not payload.number.strip().startswith("+"):
        raise HTTPException(422, "Use international format beginning with + and the country calling code.")
    try:
        number = phonenumbers.parse(payload.number, None)
    except phonenumbers.NumberParseException:
        raise HTTPException(422, "Invalid telephone number format.")
    if not phonenumbers.is_valid_number(number) or number.extension:
        raise HTTPException(422, "Number is not valid in the numbering plan.")
    if not db.query(Incident.id).filter(Incident.incident_id == payload.incident_id).first():
        raise HTTPException(404, "Use an existing incident ID for an authorized investigation.")
    canonical = phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.E164)
    return number, hmac_hex("phone-observation-v1", canonical)


@router.post("/lookup")
def lookup(payload: Lookup, request: Request, db: Session = Depends(get_db), user: User = Depends(owner)):
    enforce(request, "phone-intel-lookup", 20)
    number, digest = _parse(payload, db)
    # Only aggregated internal, recent case observations; no unrelated case identities.
    rows = db.query(PhoneThreatReport).filter(
        PhoneThreatReport.number_digest == digest,
        PhoneThreatReport.reported_at >= naive_utc_now() - timedelta(days=90),
    ).all()
    counts = {}
    for row in rows:
        counts[row.category] = counts.get(row.category, 0) + 1
    db.add(AuditLog(action="PHONE_INTEL_LOOKUP", actor=user.email, resource_type="Incident",
                    resource_id=payload.incident_id, details="Case-linked numbering metadata and internal observations consulted."))
    db.commit()
    return {"numbering_country": geocoder.country_name_for_number(number, "en") or "Unknown",
            "calling_code": f"+{number.country_code}", "region_code": phonenumbers.region_code_for_number(number),
            "original_carrier": carrier.name_for_number(number, "en") or "Not available",
            "number_type": phonenumbers.PhoneNumberType.to_string(phonenumbers.number_type(number)),
            "observations": counts, "total_observations": len(rows),
            "source": "Offline libphonenumber numbering metadata; internal case reports (last 90 days)",
            "limitation": "Not subscriber identity, current carrier, real-time GPS, or a verified maliciousness verdict."}


@router.post("/report", status_code=201)
def report(payload: Report, request: Request, db: Session = Depends(get_db), user: User = Depends(owner)):
    enforce(request, "phone-intel-report", 10)
    _, digest = _parse(payload, db)
    db.add(PhoneThreatReport(number_digest=digest, incident_id=payload.incident_id, category=payload.category))
    db.add(AuditLog(action="PHONE_THREAT_OBSERVATION", actor=user.email, resource_type="Incident",
                    resource_id=payload.incident_id, details=f"Internal case observation recorded: {payload.category}."))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "A report already exists for this number and incident.")
    return {"status": "recorded"}
