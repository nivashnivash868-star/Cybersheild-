from app.models import User, UserSession, PasswordResetToken, NotificationDelivery, Incident, SecurityEvent, PhoneThreatReport, naive_utc_now
from app.utils.auth import get_password_hash
from app.services import outbox
from app.config import settings
from tests.conftest import login, make_client, ACCOUNTS
from datetime import timedelta

API = "/api/v1"
TEMP = "Temporary-Unique-29!Alpha"


def test_owner_protection(admin, secadmin, db):
    boss = next(u for u in admin.get(f"{API}/users").json() if u["email"] == ACCOUNTS["admin"])
    assert admin.delete(f"{API}/users/{boss['id']}").status_code == 409
    assert secadmin.delete(f"{API}/users/{boss['id']}").status_code == 403
    assert admin.post(f"{API}/users", json={"email":"other@company.com","role":"Super Admin","full_name":"Other","temporary_password":TEMP}).status_code == 403
    db.add(User(email="legacy-owner@example.org", full_name="Legacy", role="Super Admin", hashed_password=get_password_hash(TEMP)))
    db.commit()
    with make_client() as c:
        assert login(c, "legacy-owner@example.org", TEMP).status_code == 401
        assert c.post(f"{API}/auth/login", json={"email":ACCOUNTS["analyst"], "password":"CyberShield@2026!", "owner_portal":True}).status_code == 401


def test_invitation_delivery_password_reset_and_delete(admin, employee, db, monkeypatch):
    sent = []
    monkeypatch.setattr(settings,"SMTP_HOST","smtp.test")
    monkeypatch.setattr(settings,"SMTP_FROM","alerts@example.org")
    monkeypatch.setattr(outbox,"send_email",lambda to, subject, body: sent.append((to,body)) or "<id@test>")
    payload = {"email":"owner-test@example.org","full_name":"Invited Staff","role":"Employee","temporary_password":TEMP}
    res = admin.post(f"{API}/users",json=payload)
    assert res.status_code == 201, res.text
    uid = res.json()["id"]
    assert res.json()["employee_id"]
    assert employee.delete(f"{API}/users/{uid}").status_code == 403
    assert admin.get(f"{API}/users/invites").json()["invitations"][payload["email"]]["status"] == "QUEUED"
    outbox.process_outbox(db,batch=1000)
    assert any(to==payload["email"] and TEMP not in body and "install=1" in body for to,body in sent)
    assert admin.get(f"{API}/users/invites").json()["invitations"][payload["email"]]["status"] == "SENT"
    with make_client() as c:
        assert login(c,payload["email"],TEMP).status_code == 200
        assert c.get(f"{API}/employees/me/events").status_code==403
        assert admin.post(f"{API}/users/{uid}/reset-password",json={"temporary_password":"Replacement-88!Long"}).status_code==200
        assert c.get(f"{API}/auth/me").status_code==401
        assert login(c,payload["email"],"Replacement-88!Long").status_code==200
        assert admin.delete(f"{API}/users/{uid}").status_code==200
        assert c.get(f"{API}/auth/me").status_code==401
    assert db.query(User).filter_by(id=uid).count()==0
    assert db.query(UserSession).filter_by(user_id=uid).count()==0
    assert db.query(PasswordResetToken).filter_by(user_id=uid).count()==0


def test_phone_metadata_and_reports_are_case_scoped(admin, analyst, db):
    inc = Incident(incident_id="INC-PHONE-TEST", title="Reported scam", description="Test", threat_category="Fraud", severity="Low", risk_score=10)
    db.add(inc)
    db.commit()
    payload={"number":"+12025550123","incident_id":inc.incident_id}
    assert analyst.post(f"{API}/phone-intelligence/lookup",json=payload).status_code==403
    assert admin.post(f"{API}/phone-intelligence/lookup",json={**payload,"incident_id":"missing"}).status_code==404
    r=admin.post(f"{API}/phone-intelligence/lookup",json=payload)
    assert r.status_code==200 and r.json()["calling_code"]=="+1"
    assert admin.post(f"{API}/phone-intelligence/report",json={**payload,"category":"Suspected scam"}).status_code==201
    assert admin.post(f"{API}/phone-intelligence/report",json={**payload,"category":"Suspected scam"}).status_code==409
    assert admin.post(f"{API}/phone-intelligence/lookup",json=payload).json()["total_observations"]==1
    assert "+12025550123" not in db.query(PhoneThreatReport).filter_by(incident_id=inc.incident_id).one().number_digest


def test_actual_telemetry_excludes_simulation(admin,db):
    for key,sim in (("LIVE-UPGRADE",False),("SIM-UPGRADE",True)):
        db.add(SecurityEvent(event_id=key,timestamp=naive_utc_now(),event_source="DNS",threat_category="Suspicious domain",severity="High",risk_score=75,evidence="test",recommended_action="investigate",is_simulated=sim))
    db.commit()
    rows=admin.get(f"{API}/events",params={"actual_only":True,"search":"UPGRADE","surface":"web"}).json()
    assert [e["event_id"] for e in rows]==["LIVE-UPGRADE"]
    report=admin.get(f"{API}/reports/summary",params={"days":7}).json()
    assert report["total"]>=1 and isinstance(report["daily"],list)
