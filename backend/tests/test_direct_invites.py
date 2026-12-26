"""In-memory database and mocked SMTP. No network calls or real accounts."""
from unittest.mock import Mock

import pytest
from fastapi import Request
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.config import Settings, settings
from app.database import Base
from app.models import NotificationDelivery, User
from app.routers import users
from app.schemas import UserCreateRequest
from app.services import outbox


@pytest.fixture
def context(monkeypatch):
    for key, value in dict(SMTP_HOST="smtp.example.com", SMTP_FROM="sender@example.com",
                           OUTBOX_WORKER_ENABLED=False, PUBLIC_BASE_URL="https://portal.example.com").items():
        monkeypatch.setattr(settings, key, value)
    sender = Mock(return_value="provider-1")
    monkeypatch.setattr(outbox, "send_email", sender)
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        admin = User(email=settings.OWNER_EMAIL, full_name="Admin", role="Super Admin", hashed_password="fixture")
        db.add(admin)
        db.commit()
        yield db, admin, sender
    engine.dispose()


def request():
    return Request({"type": "http", "client": ("127.0.0.12", 44001)})


def create(db, admin):
    return users.create_user(UserCreateRequest(email="employee@example.com", full_name="Test Employee",
                             role="Employee", temporary_password="Temp-9jK7!f4mZq"), request(), db, admin)


def test_direct_create_resend_and_isolation(context):
    db, admin, sender = context
    unrelated = outbox.enqueue_email(db, "other@example.com", "alert", "other")
    employee = create(db, admin)
    sender.assert_called_once()
    to, _, body = sender.call_args.args
    assert to == employee.email and "https://portal.example.com/" in body
    assert "Temp-9jK7" not in body
    row = db.query(NotificationDelivery).filter_by(recipient_type="ACCOUNT_INVITE").one()
    assert row.delivery_status == "SENT" and row.message_body is None
    outbox.deliver_invite(db, row.id)
    outbox.deliver_invite(db, unrelated.id)
    assert sender.call_count == 1 and unrelated.delivery_status == "QUEUED"
    assert users.resend_invite(employee.id, request(), db, admin)["status"] == "SENT"
    assert sender.call_count == 2


def test_missing_sender(context, monkeypatch):
    db, admin, sender = context
    monkeypatch.setattr(settings, "SMTP_HOST", None)
    user = create(db, admin)
    assert users.invitation_status(db, admin)["invitations"][user.email]["status"] == "NOT_CONFIGURED"
    sender.assert_not_called()


@pytest.mark.parametrize("error", [TimeoutError(), outbox.PermanentDeliveryError("SMTP refused")])
def test_failure_keeps_account_and_resend_works(context, error):
    db, admin, sender = context
    sender.side_effect = error
    user = create(db, admin)
    assert db.get(User, user.id).is_active
    assert users.invitation_status(db, admin)["invitations"][user.email]["status"] == "FAILED"
    sender.side_effect = None
    assert users.resend_invite(user.id, request(), db, admin)["status"] == "SENT"


def test_worker_mode(context, monkeypatch):
    db, admin, sender = context
    monkeypatch.setattr(settings, "OUTBOX_WORKER_ENABLED", True)
    create(db, admin)
    sender.assert_not_called()
    assert outbox.process_outbox(db)["sent"] == 1
    sender.assert_called_once()


def test_gmail_config():
    cfg = Settings(ENVIRONMENT="development", OWNER_EMAIL="sample@gmail.com", BOOTSTRAP_ADMIN_EMAIL=None,
                   SMTP_HOST=None, GMAIL_APP_PASSWORD="abcd efgh ijkl mnop")
    assert (cfg.SMTP_HOST, cfg.SMTP_PORT, cfg.SMTP_SECURITY) == ("smtp.gmail.com", 465, "ssl")
    assert cfg.SMTP_FROM == cfg.SMTP_USERNAME == cfg.OWNER_EMAIL
    assert cfg.SMTP_PASSWORD == "abcdefghijklmnop"
