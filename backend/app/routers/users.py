"""Owner-managed accounts and verifiable onboarding email delivery."""
import secrets
import uuid
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, EmailStr, Field, TypeAdapter, ValidationError
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import AuditLog, Employee, NotificationDelivery, PasswordResetToken, User, UserSession, naive_utc_now
from app.schemas import UserAdminUpdateRequest, UserCreateRequest, UserProfileResponse
from app.services.outbox import deliver_invite, email_configured, enqueue_email
from app.utils.auth import (
    ADMIN_ROLES, STAFF_ROLES, get_password_hash, require_roles, revoke_user_sessions, validate_password_strength,
)
from app.utils.ratelimit import enforce

router = APIRouter(prefix="/users", tags=["User Administration"])
OWNER = require_roles(["Super Admin"])
DELEGATED_ROLES = {"Security Administrator", "SOC Analyst", "Employee"}


class AnalystOut(BaseModel):
    id: int
    full_name: str
    email: str
    role: str


class TemporaryPassword(BaseModel):
    temporary_password: str = Field(..., min_length=1, max_length=256)


def _target(db: Session, user_id: int, actor: User, *, allow_self: bool = False) -> User:
    user = db.query(User).filter(User.id == user_id).with_for_update().first()
    if not user:
        raise HTTPException(404, "User not found.")
    if user.email.lower() == settings.OWNER_EMAIL:
        if not (allow_self and user.id == actor.id):
            raise HTTPException(409, "The Super Admin account is protected.")
    return user


def _audit(db, admin, action, user, details):
    db.add(AuditLog(action=action, actor=admin.email, resource_type="User", resource_id=str(user.id), details=details))


def _cancel_invites(db, user):
    db.query(NotificationDelivery).filter(
        NotificationDelivery.recipient_type == "ACCOUNT_INVITE",
        NotificationDelivery.recipient_address == user.email,
        NotificationDelivery.delivery_status.in_(["QUEUED", "NOT_CONFIGURED", "FAILED"]),
    ).update({"delivery_status": "CANCELLED", "message_body": None, "last_error": None}, synchronize_session=False)


def _send_invite(db, user):
    _cancel_invites(db, user)
    link = settings.PUBLIC_BASE_URL.rstrip("/") + "/"
    row = enqueue_email(
        db, to=user.email, subject="You have been invited to CYBERSHIELD AI",
        body=(f"Hello {user.full_name},\n\nYour security administrator created a CYBERSHIELD AI account for you.\n"
              f"Role: {user.role}\nLogin email: {user.email}\n\n"
              f"Sign in: {link}\nInstall the app: {link}?install=1\n\n"
              "Ask your administrator for your temporary password through a separate secure channel. "
              "You will change it on first sign-in and set up MFA if required. "
              "We never send passwords in email. If unexpected, contact your security administrator."),
        recipient_type="ACCOUNT_INVITE", redact_after_send=True,
        status="QUEUED" if email_configured() else "NOT_CONFIGURED",
    )
    return row


def _dispatch_invite(db, row):
    # Vercel can freeze after the HTTP response. Finish the SMTP transaction before returning.
    if not settings.OUTBOX_WORKER_ENABLED and row.delivery_status == "QUEUED":
        deliver_invite(db, row.id)
        db.refresh(row)


def _revoke_credentials(db, user):
    revoke_user_sessions(db, user.id)
    db.query(PasswordResetToken).filter(PasswordResetToken.user_id == user.id, PasswordResetToken.used_at.is_(None)).update(
        {PasswordResetToken.used_at: naive_utc_now()}, synchronize_session=False)


@router.get("/analysts", response_model=List[AnalystOut])
def assignable_staff(db: Session = Depends(get_db), _: User = Depends(require_roles(STAFF_ROLES))):
    rows = db.query(User).filter(User.is_active.is_(True), User.role.in_(STAFF_ROLES)).order_by(User.full_name).all()
    return [AnalystOut(id=u.id, full_name=u.full_name, email=u.email, role=u.role) for u in rows
            if u.role != "Super Admin" or u.email.lower() == settings.OWNER_EMAIL]


@router.get("", response_model=List[UserProfileResponse])
def list_users(db: Session = Depends(get_db), _: User = Depends(require_roles(ADMIN_ROLES))):
    return db.query(User).order_by(User.id).all()


@router.get("/invites")
def invitation_status(db: Session = Depends(get_db), _: User = Depends(OWNER)):
    latest_ids = db.query(func.max(NotificationDelivery.id)).filter(NotificationDelivery.recipient_type == "ACCOUNT_INVITE").group_by(NotificationDelivery.recipient_address)
    rows = db.query(NotificationDelivery).filter(NotificationDelivery.id.in_(latest_ids)).all()
    latest = {}
    for row in rows:
        if row.recipient_address not in latest:
            latest[row.recipient_address] = {"status": row.delivery_status, "queued_at": row.sent_at,
                "accepted_at": row.dispatched_at, "error": row.last_error}
    return {"configured": email_configured(), "invitations": latest}


@router.post("", response_model=UserProfileResponse, status_code=status.HTTP_201_CREATED)
def create_user(payload: UserCreateRequest, request: Request, db: Session = Depends(get_db), admin: User = Depends(OWNER)):
    enforce(request, "owner-create-user", 30)
    try:
        email = str(TypeAdapter(EmailStr).validate_python(payload.email.strip())).lower()
    except ValidationError:
        raise HTTPException(422, "Enter a valid work email.")
    if payload.role == "Super Admin" or email == settings.OWNER_EMAIL:
        raise HTTPException(403, "There can only be one Super Admin.")
    if payload.role not in DELEGATED_ROLES:
        raise HTTPException(422, "Invalid role.")
    if not payload.full_name.strip() or not payload.temporary_password:
        raise HTTPException(422, "Full name and an administrator-set temporary password are required.")
    validate_password_strength(payload.temporary_password, email)
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(409, "A user with that email already exists.")
    emp = db.query(Employee).filter(Employee.company_email == email).first()
    if payload.employee_id and (not emp or emp.employee_id != payload.employee_id):
        raise HTTPException(422, "Employee ID must match the directory email.")
    if not emp and payload.role == "Employee":
        emp = Employee(employee_id=f"EMP-{uuid.uuid4().hex[:12].upper()}", full_name=payload.full_name.strip(),
                       company_email=email, department=payload.department or "General", role_title="Employee",
                       monitoring_policy="Standard Workstation")
        db.add(emp)
    if emp:
        emp.is_active = True
    user = User(email=email, full_name=payload.full_name.strip(), role=payload.role, department=payload.department,
                employee_id=emp.employee_id if emp else None, hashed_password=get_password_hash(payload.temporary_password),
                must_change_password=True, password_changed_at=naive_utc_now())
    db.add(user)
    try:
        db.flush()
        row = _send_invite(db, user)
        _audit(db, admin, "USER_CREATED", user, f"Created {email} as {payload.role}; temporary password set; invitation {row.delivery_status}.")
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "A user or directory entry already exists.")
    _dispatch_invite(db, row)
    return user


@router.post("/{user_id}/resend-invite")
def resend_invite(user_id: int, request: Request, db: Session = Depends(get_db), admin: User = Depends(OWNER)):
    enforce(request, "owner-resend-invite", 10)
    user = _target(db, user_id, admin)
    if not user.is_active:
        raise HTTPException(409, "Activate the account before inviting.")
    row = _send_invite(db, user)
    _audit(db, admin, "USER_INVITE_RESENT", user, f"Invitation {row.delivery_status} for {user.email}.")
    db.commit()
    _dispatch_invite(db, row)
    return {"status": row.delivery_status}


@router.patch("/{user_id}", response_model=UserProfileResponse)
def update_user(user_id: int, payload: UserAdminUpdateRequest, db: Session = Depends(get_db), admin: User = Depends(OWNER)):
    user = _target(db, user_id, admin)
    changes = []
    if payload.role is not None:
        if payload.role not in DELEGATED_ROLES:
            raise HTTPException(403, "Super Admin cannot be assigned to another account.")
        changes.append(f"role {user.role} -> {payload.role}")
        user.role = payload.role
    if payload.is_active is not None:
        changes.append(f"active {user.is_active} -> {payload.is_active}")
        user.is_active = payload.is_active
        if not user.is_active:
            _cancel_invites(db, user)
        emp = db.query(Employee).filter(Employee.company_email == user.email).first()
        if emp:
            emp.is_active = user.is_active
    if changes:
        _revoke_credentials(db, user)
        _audit(db, admin, "USER_UPDATED", user, "; ".join(changes) + ". Sessions revoked.")
    db.commit()
    return user


@router.post("/{user_id}/reset-password")
def reset_password(user_id: int, payload: TemporaryPassword, request: Request, db: Session = Depends(get_db), admin: User = Depends(OWNER)):
    enforce(request, "owner-reset-password", 15)
    user = _target(db, user_id, admin)
    validate_password_strength(payload.temporary_password, user.email)
    user.hashed_password = get_password_hash(payload.temporary_password)
    user.must_change_password = True
    user.password_changed_at = naive_utc_now()
    user.failed_login_count, user.locked_until = 0, None
    _revoke_credentials(db, user)
    _audit(db, admin, "USER_TEMP_PASSWORD_RESET", user, "Temporary password set; all sessions and reset links revoked.")
    db.commit()
    return {"status": "success"}


@router.post("/{user_id}/reset-mfa")
def reset_mfa(user_id: int, db: Session = Depends(get_db), admin: User = Depends(OWNER)):
    user = _target(db, user_id, admin, allow_self=True)
    user.mfa_enabled, user.totp_secret_enc, user.totp_pending_enc, user.totp_last_counter = False, None, None, None
    _revoke_credentials(db, user)
    _audit(db, admin, "USER_MFA_RESET", user, "MFA cleared; enrol again at next login.")
    db.commit()
    return {"status": "success"}


@router.post("/{user_id}/revoke-sessions")
def revoke_sessions(user_id: int, db: Session = Depends(get_db), admin: User = Depends(OWNER)):
    user = _target(db, user_id, admin, allow_self=True)
    count = revoke_user_sessions(db, user.id)
    _audit(db, admin, "USER_SESSIONS_REVOKED", user, f"{count} sessions revoked.")
    db.commit()
    return {"status": "success", "sessions_revoked": count}


@router.delete("/{user_id}")
def delete_user(user_id: int, db: Session = Depends(get_db), admin: User = Depends(OWNER)):
    user = _target(db, user_id, admin)
    _cancel_invites(db, user)
    db.query(PasswordResetToken).filter(PasswordResetToken.user_id == user.id).delete(synchronize_session=False)
    db.query(UserSession).filter(UserSession.user_id == user.id).delete(synchronize_session=False)
    emp = db.query(Employee).filter(Employee.company_email == user.email).first()
    if emp:
        emp.is_active = False
    _audit(db, admin, "USER_DELETED", user, f"Removed account {user.email}; directory record inactive; historical audit and incidents retained.")
    db.delete(user)
    db.commit()
    return {"status": "deleted"}
