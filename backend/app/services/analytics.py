"""Read-only, UTC reporting over stored events. Never return raw payloads or evidence."""
from datetime import timedelta

from sqlalchemy import case, func
from sqlalchemy.orm import Session

from app.models import Incident, SecurityEvent as Event, naive_utc_now


def count_if(predicate):
    return func.count(case((predicate, 1)))


def buckets(db, end, width, size, *extra_counts, include_simulated=True):
    """One bounded scan, including empty intervals, on PostgreSQL and SQLite."""
    start = end - size * width
    ends = [start + (i + 1) * width for i in range(size)]
    bucket = case(*[(Event.timestamp <= edge, i) for i, edge in enumerate(ends[:-1])],
                  else_=size - 1).label("bucket")
    query = db.query(bucket, func.count(), *extra_counts).filter(
        Event.timestamp > start, Event.timestamp <= end)
    if not include_simulated:
        query = query.filter(Event.is_simulated.is_(False))
    counts = {row[0]: row[1:] for row in query.group_by(bucket)}
    return [(edge, *counts.get(i, (0,) * (1 + len(extra_counts)))) for i, edge in enumerate(ends)]


def summary(db: Session, days: int, include_simulated: bool):
    now = naive_utc_now()
    start = now - timedelta(days=days)
    size = 24 if days == 1 else min(days, 30)
    series = buckets(db, now, (now - start) / size, size,
                     count_if(Event.risk_score >= 35), count_if(Event.is_simulated.is_(True)),
                     include_simulated=include_simulated)
    events = db.query(Event).filter(Event.timestamp > start, Event.timestamp <= now)
    cases = db.query(Incident).filter(Incident.created_at > start, Incident.created_at <= now)
    simulated_case = Incident.events.any(Event.is_simulated.is_(True))
    if not include_simulated:
        events = events.filter(Event.is_simulated.is_(False))
        # Unlinked cases have unknown provenance. Mixed cases are excluded too.
        cases = cases.filter(Incident.events.any(), ~simulated_case)

    categories = (events.with_entities(Event.threat_category, func.count())
                  .group_by(Event.threat_category).order_by(func.count().desc(), Event.threat_category).limit(6))
    severities = events.with_entities(Event.severity, func.count()).group_by(Event.severity)
    statuses = cases.with_entities(Incident.status, func.count()).group_by(Incident.status)
    return {
        "days": days, "from_utc": start.isoformat() + "Z", "to_utc": now.isoformat() + "Z",
        "include_simulated": include_simulated,
        "trend": [{"end": end.isoformat() + "Z", "events": n, "flagged": flagged, "simulated": sim}
                  for end, n, flagged, sim in series],
        "categories": [{"category": k, "count": n} for k, n in categories],
        "severity": dict(severities.all()), "incidents": dict(statuses.all()),
        "simulated_incidents": cases.filter(simulated_case).count() if include_simulated else 0,
    }


def queue_snapshot(db: Session):
    """Use a narrow projection for the hot path. Details require the existing investigation route."""
    selected = db.query(Event.event_id, Event.timestamp, Event.event_source, Event.threat_category,
                        Event.risk_score, Event.severity, Event.is_simulated, Event.is_acknowledged,
                        Event.incident_id, Event.source_ip)
    priority = selected.filter(Event.severity.in_(("High", "Critical")), Event.analysis_status != "Closed")
    recent = selected.order_by(Event.timestamp.desc(), Event.id.desc()).limit(20)
    first = priority.order_by(Event.is_acknowledged, Event.timestamp.desc(), Event.id.desc()).limit(20)
    pending = priority.filter(Event.is_acknowledged.is_(False)).count()
    active = db.query(Incident).filter(Incident.status.in_(("New", "Investigating", "Contained")))
    open_count, unassigned, simulated = active.with_entities(
        func.count(Incident.id), count_if(Incident.assigned_analyst == "Unassigned"),
        count_if(Incident.events.any(Event.is_simulated.is_(True)))).one()
    return {
        "as_of": naive_utc_now().isoformat() + "Z",
        "recent": [dict(r._mapping) for r in recent],
        "priority": [dict(r._mapping) for r in first],
        "pending": pending, "simulated_pending": priority.filter(
            Event.is_acknowledged.is_(False), Event.is_simulated.is_(True)).count(),
        "open": open_count, "unassigned": unassigned, "simulated_open": simulated,
    }
