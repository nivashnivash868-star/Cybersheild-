"""Send invalidation hints only. Sensitive data always goes through authenticated REST."""
import asyncio
import threading
import time

from sqlalchemy import func, select
from starlette.concurrency import run_in_threadpool

from app.database import SessionLocal
from app.models import AuditLog, SecurityEvent

_lock = threading.Lock()
_next_poll = 0.0
_marker = None


def _revision():
    # Share two indexed MAX lookups across every connected tab on this worker.
    global _next_poll, _marker
    with _lock:
        if time.monotonic() >= _next_poll:
            with SessionLocal() as db:
                _marker = db.execute(select(
                    select(func.max(SecurityEvent.id)).scalar_subquery(),
                    select(func.max(AuditLog.id)).scalar_subquery(),
                )).one()
            _next_poll = time.monotonic() + 1.5
        return _marker


async def changes(request, *, ticks=30, interval=2):
    """Renew the authenticated connection every minute, with no open DB transaction between ticks."""
    previous = await run_in_threadpool(_revision)
    yield "retry: 1500\ndata: ready\n\n"
    for tick in range(1, ticks + 1):
        await asyncio.sleep(interval)
        if await request.is_disconnected():
            return
        current = await run_in_threadpool(_revision)
        if current != previous:
            previous = current
            yield "data: refresh\n\n"
        elif tick % 5 == 0:
            yield "data: heartbeat\n\n"
    yield "data: renew\n\n"
