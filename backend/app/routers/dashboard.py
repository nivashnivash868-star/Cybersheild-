from datetime import datetime, timedelta, timezone
from typing import Optional, List
from fastapi import APIRouter, Depends, Query, Request, HTTPException
from sqlalchemy.orm import Session
from sqlalchemy import func
from app.database import get_db, get_db_status
from app.models import SecurityEvent, Incident, ThreatAnalysis, SecretFinding, Employee, AuditLog, IngestState
from app.schemas import DashboardMetrics, ThreatSeverityDistribution, ActivityDataPoint, SecurityEventResponse, CategoryCount
from fastapi.responses import StreamingResponse
from app.config import settings
from app.services import analytics, monitor
from app.services.analytics import count_if
from app.utils.auth import require_authenticated_user
from app.utils.ratelimit import limiter

router = APIRouter(prefix="/dashboard", tags=["Dashboard Analytics"])

PHISHING_LIKE = ("%phish%", "%credential harvest%")
NETWORK_LIKE = ("%network%", "%scan%", "%recon%", "%brute%", "%exfil%", "%c2%", "%traffic%", "%compromise%")


def _like_any(column, patterns):
    cond = None
    for p in patterns:
        c = column.ilike(p)
        cond = c if cond is None else (cond | c)
    return cond


def _naive_now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


@router.get("/metrics", response_model=DashboardMetrics)
def get_dashboard_metrics(db: Session = Depends(get_db)):
    now = _naive_now()
    day_ago, two_days_ago = now - timedelta(hours=24), now - timedelta(hours=48)
    e, inc, a = SecurityEvent, Incident, ThreatAnalysis
    (total_events, threats, network_anomalies, last_24, prev_24, critical_24, simulated) = db.query(
        func.count(e.id), count_if(e.risk_score >= 35), count_if(_like_any(e.threat_category, NETWORK_LIKE)),
        count_if(e.timestamp.between(day_ago, now)),
        count_if((e.timestamp >= two_days_ago) & (e.timestamp < day_ago)),
        count_if(e.timestamp.between(day_ago, now) & (e.severity == "Critical")),
        count_if(e.is_simulated.is_(True))).one()
    critical_inc, high_inc, open_investigations = db.query(
        count_if(inc.severity == "Critical"), count_if(inc.severity == "High"),
        count_if(inc.status.in_(["New", "Investigating", "Contained"]))).one()
    phishing_scans, suspicious_urls = db.query(
        count_if(a.analysis_type.in_(["url", "email", "sms"])),
        count_if((a.analysis_type == "url") & (a.risk_score >= 35))).one()
    secret_leaks = db.query(SecretFinding).filter(SecretFinding.status.in_(["NEW", "CONTAINED"])).count()
    active_employees = db.query(Employee).filter(Employee.is_active.is_(True)).count()

    return DashboardMetrics(
        total_events_analyzed=total_events,
        threats_detected=threats,
        critical_incidents=critical_inc,
        high_incidents=high_inc,
        phishing_scans_total=phishing_scans,
        network_anomalies_total=network_anomalies,
        secret_leaks_total=secret_leaks,
        active_employees_monitored=active_employees,
        open_investigations=open_investigations,
        system_status="Operational",
        db_mode=get_db_status()["provider"],
        reputation_service_status=("AbuseIPDB configured for manual checks" if settings.ABUSEIPDB_API_KEY
                                   else "AbuseIPDB not configured"),
        ml_models_active=True,
        events_last_24h=last_24,
        events_prev_24h=prev_24,
        critical_events_last_24h=critical_24,
        suspicious_urls_total=suspicious_urls,
        zetaris_connected_sources=db.query(IngestState).filter(IngestState.last_status == "OK").count(),
        simulated_events_total=simulated,
    )


@router.get("/critical-alerts", response_model=List[SecurityEventResponse])
def get_critical_alerts(limit: int = Query(15, ge=1, le=50), db: Session = Depends(get_db)):
    """High and Critical alerts still open (not closed by L1 or a person), newest first, unacknowledged ahead of acknowledged."""
    return (db.query(SecurityEvent)
            .filter(SecurityEvent.severity.in_(("Critical", "High")), SecurityEvent.analysis_status != "Closed")
            .order_by(SecurityEvent.is_acknowledged.asc(), SecurityEvent.timestamp.desc()).limit(limit).all())


@router.get("/severity-distribution", response_model=ThreatSeverityDistribution)
def get_severity_distribution(db: Session = Depends(get_db)):
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    results = db.query(SecurityEvent.severity, func.count(SecurityEvent.id)).group_by(SecurityEvent.severity).all()
    for sev, count in results:
        if sev in counts:
            counts[sev] = count
    return ThreatSeverityDistribution(
        critical=counts["Critical"], high=counts["High"], medium=counts["Medium"], low=counts["Low"])


@router.get("/category-distribution", response_model=List[CategoryCount])
def get_category_distribution(limit: int = Query(6, ge=1, le=12), db: Session = Depends(get_db)):
    rows = (db.query(SecurityEvent.threat_category, func.count(SecurityEvent.id))
            .group_by(SecurityEvent.threat_category).order_by(func.count(SecurityEvent.id).desc()).all())
    top = [CategoryCount(category=c, count=n) for c, n in rows[:limit]]
    rest = sum(n for _, n in rows[limit:])
    if rest:
        top.append(CategoryCount(category="Other", count=rest))
    return top


@router.get("/activity-timeline", response_model=List[ActivityDataPoint])
def get_activity_timeline(db: Session = Depends(get_db)):
    """Seven 4-hour buckets ending now. Counts are exactly what is in the database: empty periods read zero."""
    now = _naive_now()
    rows = analytics.buckets(db, now, timedelta(hours=4), 7,
                             count_if(SecurityEvent.risk_score >= 50),
                             count_if(_like_any(SecurityEvent.threat_category, PHISHING_LIKE)),
                             count_if(_like_any(SecurityEvent.threat_category, NETWORK_LIKE)))
    return [ActivityDataPoint(time_label=end.strftime("%b %d %H:%M"), bucket_end=end.isoformat() + "Z",
                              total_events=total, threats=threats, phishing=phishing, network=network)
            for end, total, threats, phishing, network in rows]


@router.get("/analytics")
def analytics_report(days: int = 1, include_simulated: bool = True, db: Session = Depends(get_db),
                     user=Depends(require_authenticated_user)):
    if days not in (1, 7, 30, 90):
        raise HTTPException(422, "Choose a 1, 7, 30 or 90 day window.")
    if not limiter.hit(f"analytics:{user.id}", 40, 60):
        raise HTTPException(429, "Please wait before refreshing analytics.")
    return analytics.summary(db, days, include_simulated)


@router.get("/queue")
def queue(db: Session = Depends(get_db), user=Depends(require_authenticated_user)):
    if not limiter.hit(f"queue:{user.id}", 90, 60):
        raise HTTPException(429, "Please wait before refreshing the queue.")
    return analytics.queue_snapshot(db)


@router.get("/stream")
def stream(request: Request, db: Session = Depends(get_db), user=Depends(require_authenticated_user)):
    if not limiter.hit(f"stream:{user.id}", 12, 60):
        raise HTTPException(429, "Too many stream connections.")
    db.close()
    return StreamingResponse(monitor.changes(request), media_type="text/event-stream",
                             headers={"X-Accel-Buffering": "no"})


@router.get("/recent-events", response_model=List[SecurityEventResponse])
def get_recent_events(
    severity: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = Query(15, ge=1, le=100),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db)
):
    query = db.query(SecurityEvent)
    if severity and severity != "All":
        query = query.filter(SecurityEvent.severity == severity)
    if search:
        s = f"%{search}%"
        query = query.filter(
            SecurityEvent.event_id.ilike(s) |
            SecurityEvent.threat_category.ilike(s) |
            SecurityEvent.event_source.ilike(s) |
            SecurityEvent.evidence.ilike(s) |
            SecurityEvent.source_ip.ilike(s) |
            SecurityEvent.user_account.ilike(s)
        )
    events = query.order_by(SecurityEvent.timestamp.desc()).offset(offset).limit(limit).all()
    return events
