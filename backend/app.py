"""FastAPI Application entry point for Email Threat Detection Platform.

Configured with:
- Strict 127.0.0.1 / localhost bindings when unauthenticated
- Explicit CORS allowlist
- Structured request logging (IDs and hashes only, no email content or secrets)
- Automatic retention purge on startup
"""
from contextlib import asynccontextmanager
import logging
import os
import time
from dotenv import load_dotenv

load_dotenv(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".env")))

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.routes import router
from core.auth import auth_manager
from core.geoip import geoip_manager
from core.retention import run_retention_purge

# Configure structured logging: IDs and hashes only, NEVER email body content or secrets
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [%(name)s] %(message)s",
)
logger = logging.getLogger("email_threat_platform")


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Initialize offline GeoIP databases
    geoip_manager.load_databases()
    # Run automatic retention purge on startup
    purged = run_retention_purge()
    if purged > 0:
        logger.info(f"Startup maintenance: purged {purged} expired investigation(s).")
    yield


app = FastAPI(
    title="Email Threat Detection Platform",
    description="Multi-agent email threat detection with typed decisions, deterministic parsing, and consensus engine.",
    version="1.0.0",
    lifespan=lifespan,
)

# Explicit CORS: allow only local development origins
ALLOWED_ORIGINS = [
    "http://127.0.0.1:5173",
    "http://localhost:5173",
    "http://127.0.0.1:8000",
    "http://localhost:8000",
    "http://127.0.0.1:3000",
    "http://localhost:3000",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)


@app.middleware("http")
async def enforce_host_and_logging(request: Request, call_next):
    """Enforce localhost restriction when unauthenticated, and log requests safely."""
    client_host = request.client.host if request.client else "unknown"

    # If authentication is disabled, enforce 127.0.0.1 / localhost only
    if not auth_manager.is_auth_enabled():
        allowed_local = {"127.0.0.1", "localhost", "::1", "testclient"}
        if client_host not in allowed_local:
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={
                    "detail": "External access rejected: APP_PASSWORD is not configured. Access is strictly limited to 127.0.0.1."
                },
            )

    start_time = time.time()
    path = request.url.path
    method = request.method

    response = await call_next(request)
    duration_ms = (time.time() - start_time) * 1000

    # Log only method, path, status, and duration (never headers or body)
    logger.info(
        f"HTTP {method} {path} status={response.status_code} "
        f"duration={duration_ms:.1f}ms client={client_host}"
    )
    return response


app.include_router(router, prefix="/api")

# Serve frontend build if present
frontend_dist = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "frontend", "dist"))
if os.path.isdir(frontend_dist):
    from fastapi.staticfiles import StaticFiles
    from fastapi.responses import FileResponse

    assets_dir = os.path.join(frontend_dist, "assets")
    if os.path.isdir(assets_dir):
        app.mount("/assets", StaticFiles(directory=assets_dir), name="assets")

    @app.get("/{full_path:path}")
    async def serve_frontend(full_path: str):
        if full_path.startswith("api"):
            return JSONResponse(status_code=404, content={"detail": "Not found"})
        target_file = os.path.join(frontend_dist, full_path)
        if os.path.isfile(target_file):
            return FileResponse(target_file)
        return FileResponse(os.path.join(frontend_dist, "index.html"))
else:
    @app.get("/")
    async def root():
        return {
            "service": "Email Threat Detection Platform",
            "status": "operational",
            "binding": "127.0.0.1",
            "docs_url": "/docs",
        }
