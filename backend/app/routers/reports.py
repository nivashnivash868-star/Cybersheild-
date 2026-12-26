"""Aggregated actual security telemetry, excluding simulated events by default."""
from datetime import timedelta
from fastapi import APIRouter, Depends, Query
from sqlalchemy import func
from sqlalchemy.orm import Session
from app.database import get_db
from app.models import SecurityEvent, Incident, naive_utc_now

router = APIRouter(prefix="/reports", tags=["Security Reports"])


@router.get("/summary")
def summary(days: int = Query(30, ge=1, le=365), db: Session = Depends(get_db)):
    cutoff = naive_utc_now() - timedelta(days=days)
    query = db.query(SecurityEvent).filter(SecurityEvent.timestamp >= cutoff, SecurityEvent.is_simulated.is_(False))
    def grouped(column):
        return [{"name": name, "count": count} for name, count in query.with_entities(column, func.count(SecurityEvent.id)).group_by(column).order_by(func.count(SecurityEvent.id).desc()).limit(100).all()]
    def trend():
        date = func.date(SecurityEvent.timestamp)
        return [{"date": str(d), "count": n} for d, n in query.with_entities(date, func.count(SecurityEvent.id)).group_by(date).order_by(date).all()]
    incidents = db.query(Incident).filter(Incident.created_at >= cutoff, Incident.incident_id.in_(
        query.with_entities(SecurityEvent.incident_id).filter(SecurityEvent.incident_id.isnot(None)).distinct()))
    return {"days": days, "generated_at": naive_utc_now(), "total": query.count(),
            "severity": grouped(SecurityEvent.severity), "categories": grouped(SecurityEvent.threat_category),
            "sources": grouped(SecurityEvent.event_source), "daily": trend(), "incident_count": incidents.count(),
            "incident_status": [{"name": name, "count": count} for name, count in incidents.with_entities(Incident.status, func.count(Incident.id)).group_by(Incident.status).all()]}
