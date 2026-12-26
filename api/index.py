"""Vercel API entrypoint. Refuses to initialize without persistent production configuration."""
import os
import sys
from pathlib import Path
from fastapi import FastAPI
from fastapi.responses import JSONResponse

os.environ.setdefault("ENVIRONMENT", "production")
os.environ["OUTBOX_WORKER_ENABLED"] = "false"
production_host = os.getenv("VERCEL_PROJECT_PRODUCTION_URL")
if production_host:
    os.environ.setdefault("PUBLIC_BASE_URL", f"https://{production_host}")

def create_app() -> FastAPI:
    # Never create an ephemeral database or expose demo credentials on a public deployment.
    if not (os.environ.get("DATABASE_URL") or os.environ.get("SUPABASE_DATABASE_URL")) or not os.environ.get("SECRET_KEY"):
        setup_app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

        @setup_app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
        async def setup_required(path: str):
            return JSONResponse(
                {"detail": "CyberShield backend setup required. Connect a persistent PostgreSQL database and configure the owner credentials in Vercel."},
                status_code=503,
                headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
            )
        return setup_app

    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))
    from app.main import app as backend_app
    return backend_app

app = create_app()
