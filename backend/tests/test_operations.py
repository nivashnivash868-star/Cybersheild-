"""Regression and access tests for the SOC overview, reports and manual enrichment."""
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from fastapi import HTTPException
from sqlalchemy import event

from app.config import settings
from app.database import engine
from app.models import AuditLog, Incident, SecurityEvent, naive_utc_now
from app.routers.dashboard import get_activity_timeline, get_dashboard_metrics
from app.services import analytics, monitor, reputation
from scripts.evaluate_phishing import dataset, evaluate

API = "/api/v1"


def alert(eid, **kw):
    return SecurityEvent(event_id=eid, event_source="unit", threat_category="Test signal",
                         evidence="private details", recommended_action="review", risk_score=75,
                         severity="High", **kw)


@pytest.fixture
def sample(db):
    db.add_all([alert("OPS-1", source_ip="8.8.8.8"), alert("OPS-2", source_ip="10.1.2.3"),
                alert("OPS-3", source_ip="8.8.4.4", is_simulated=True)])
    db.commit()
    yield
    db.query(SecurityEvent).filter(SecurityEvent.event_id.like("OPS-%")).delete(synchronize_session=False)
    db.commit()


def test_staff_scope(anon, employee):
    for url in ("queue", "analytics", "stream"):
        path = f"{API}/dashboard/{url}"
        assert anon.get(path).status_code == 401
        assert employee.get(path).status_code == 403
    assert employee.post(f"{API}/events/OPS-1/reputation").status_code == 403


def test_rollup_edges_and_simulation_provenance(db, monkeypatch):
    now = naive_utc_now()
    monkeypatch.setattr(analytics, "naive_utc_now", lambda: now)
    db.query(SecurityEvent).delete()
    db.query(Incident).delete()
    for key in ("MIXED", "LOCAL", "UNKNOWN"):
        db.add(Incident(incident_id=key, title="case", description="case", threat_category="x",
                        severity="High", risk_score=65, created_at=now))
    db.flush()
    db.add_all([
        alert("start", timestamp=now - timedelta(days=1)),
        alert("end", timestamp=now, incident_id="LOCAL"),
        alert("future", timestamp=now + timedelta(seconds=1)),
        alert("middle", timestamp=now - timedelta(hours=1), incident_id="MIXED"),
        alert("sim", timestamp=now, is_simulated=True, incident_id="MIXED"),
    ])
    db.flush()
    all_data = analytics.summary(db, 1, True)
    assert all_data["simulated_incidents"] == 1
    assert len(all_data["trend"]) == 24
    assert all_data["trend"][-2]["events"] == 1
    assert all_data["trend"][-1]["events"] == 2
    assert all_data["trend"][-1]["simulated"] == 1
    assert sum(t["events"] for t in all_data["trend"]) == 3
    filtered = analytics.summary(db, 1, False)
    assert filtered["incidents"] == {"New": 1}
    assert filtered["severity"] == {"High": 2}
    assert filtered["categories"] == [{"category": "Test signal", "count": 2}]
    assert sum(t["simulated"] for t in filtered["trend"]) == 0
    assert sum(t["flagged"] for t in filtered["trend"]) == 2
    db.rollback()


def test_bounds_and_data_minimization(analyst, sample):
    assert analyst.get(f"{API}/dashboard/analytics?days=365").status_code == 422
    for days, intervals in ((1, 24), (7, 7), (30, 30), (90, 30)):
        report = analyst.get(f"{API}/dashboard/analytics?days={days}").json()
        assert len(report["trend"]) == intervals and report["days"] == days
        assert sum(row["events"] for row in report["trend"]) == sum(report["severity"].values())
    response = analyst.get(f"{API}/dashboard/queue")
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    assert "evidence" not in response.text and "raw_payload" not in response.text
    assert len(response.json()["recent"]) <= 20
    assert response.json()["pending"] >= 3


def test_query_budget(db):
    seen = []

    def capture(*args):
        seen.append(1)

    event.listen(engine, "before_cursor_execute", capture)
    try:
        get_activity_timeline(db)
        assert len(seen) == 1
        seen.clear()
        get_dashboard_metrics(db)
        assert len(seen) <= 6
    finally:
        event.remove(engine, "before_cursor_execute", capture)


def test_stream_notifies_without_payloads(analyst, monkeypatch):
    values = iter([("private", 1), ("private", 1), ("new", 2)])
    monkeypatch.setattr(monitor, "_revision", lambda: next(values))
    changes = monitor.changes
    monkeypatch.setattr(monitor, "changes", lambda req: changes(req, ticks=2, interval=0))
    res = analyst.get(f"{API}/dashboard/stream")
    assert res.headers["content-type"].startswith("text/event-stream")
    assert "data: ready" in res.text and res.text.count("data: refresh") == 1
    assert "private" not in res.text and "new" not in res.text.replace("renew", "")


def test_manual_checks_are_opt_in(analyst, sample, monkeypatch, db):
    monkeypatch.setattr(settings, "ABUSEIPDB_API_KEY", None)
    path = f"{API}/events/OPS-1/reputation"
    assert analyst.post(path).status_code == 422
    monkeypatch.setattr(settings, "ABUSEIPDB_API_KEY", "test-key")
    calls = []
    monkeypatch.setattr(reputation, "check", lambda ip: calls.append(ip) or {"ip": ip})
    assert analyst.get(f"{API}/events/OPS-1").json()["reputation_disabled_reason"] is None
    for eid in ("OPS-2", "OPS-3"):
        assert analyst.post(f"{API}/events/{eid}/reputation").status_code == 422
    assert not calls
    assert analyst.post(path).status_code == 200
    assert calls == ["8.8.8.8"]
    assert db.query(AuditLog).filter_by(action="IP_REPUTATION_REQUEST", resource_id="OPS-1").count() >= 1
    del analyst.headers["X-CSRF-Token"]
    assert analyst.post(path).status_code == 403


@pytest.mark.parametrize("ip", ["127.0.0.1", "::1", "ff02::1", "fe80::2", "100.64.1.1", "0.0.0.0",
                                 "::ffff:10.0.0.1", "invalid", "", "192.0.2.2", "169.254.1.1"])
def test_nonpublic_address_is_local(ip, monkeypatch):
    monkeypatch.setattr(settings, "ABUSEIPDB_API_KEY", "test-key")
    assert reputation.eligibility(alert("unit", source_ip=ip))


def test_provider_contract_and_cache(monkeypatch):
    monkeypatch.setattr(settings, "ABUSEIPDB_API_KEY", "test-key")
    monkeypatch.setattr(reputation, "_cache", reputation.OrderedDict())
    calls = []

    def provider(request):
        calls.append(request)
        assert str(request.url).split("?")[0] == reputation.CHECK_URL
        assert request.headers["Key"] == "test-key"
        assert dict(request.url.params) == {"ipAddress": "8.8.8.8", "maxAgeInDays": "90"}
        return httpx.Response(200, json={"data": {"ipAddress": "8.8.8.8", "abuseConfidenceScore": 12,
                                                 "totalReports": 3, "ignored": "private"}})

    for cached in (False, True):
        result = reputation.check("8.8.8.8", transport=httpx.MockTransport(provider))
        assert result["cached"] is cached and result["score"] == 12 and "private" not in str(result)
    assert len(calls) == 1


@pytest.mark.parametrize("status,expected", [(200, 502), (302, 502), (401, 502), (429, 429), (503, 502)])
def test_provider_failure_is_unknown(status, expected, monkeypatch):
    monkeypatch.setattr(settings, "ABUSEIPDB_API_KEY", "test-key")
    transport = httpx.MockTransport(lambda req: httpx.Response(status, text="private response"))
    with pytest.raises(HTTPException) as err:
        reputation.check("1.1.1.1", transport=transport)
    assert err.value.status_code == expected and "private" not in err.value.detail


def test_incidents_filter_before_pagination(analyst, db):
    for index in range(24):
        db.add(Incident(incident_id=f"OPS-CASE-{index}", title="queue", description="case", threat_category="x",
                        severity="High", risk_score=75, status="Resolved" if index >= 2 else "Contained",
                        assigned_analyst="Unassigned" if index else "Assigned"))
    db.commit()
    try:
        res = analyst.get(f"{API}/incidents?search=OPS-CASE&open_only=true&unassigned=true&limit=1")
        assert [i["incident_id"] for i in res.json()] == ["OPS-CASE-1"]
    finally:
        db.query(Incident).filter(Incident.incident_id.like("OPS-CASE-%")).delete(synchronize_session=False)
        db.commit()


def test_phishing_regression_cases():
    baseline = evaluate(dataset())
    assert baseline["fp"] <= 2 and baseline["fn"] <= 2
    challenge = evaluate(dataset(Path(__file__).parent / "data" / "phishing_challenge.jsonl"))
    assert challenge["f1"] >= 0.65 and challenge["fp"] <= 4


def test_monitoring_channels_and_simulation(analyst, db, admin):
    assert analyst.get(f"{API}/monitoring/capabilities").json() == {"can_simulate": False}
    assert admin.get(f"{API}/monitoring/capabilities").json() == {"can_simulate": True}
    samples = analyst.get(f"{API}/phishing/samples").json()
    preset = next(item for item in samples if item["id"] == "email_bec_wire")
    result = analyst.post(f"{API}/phishing/analyze", json=preset)
    assert result.status_code == 200 and result.json()["risk_score"] >= 35
    res = analyst.get(f"{API}/events?hours=1&channel=email&search=User%20Submission")
    record = res.json()[0]
    assert record["is_simulated"] is True
    assert analyst.get(f"{API}/events?hours=0").status_code == 422
    assert analyst.get(f"{API}/events?channel=unknown").status_code == 422
    assert not analyst.get(f"{API}/events?channel=files&search=" + record["event_id"]).json()
    db.query(SecurityEvent).filter_by(event_id=record["event_id"]).delete()
    db.commit()
