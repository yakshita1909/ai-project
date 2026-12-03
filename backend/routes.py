"""FastAPI routes for the Email Threat Detection Platform.

Provides endpoints for:
- Health and readiness inspection (/health, /ready)
- Single-user authentication and session management (/auth/login, /auth/logout, /auth/status)
- Local blocklist management (/blocklist/import, /blocklist/status, /blocklist)
- Retention and purging (/retention/purge, /retention/status)
- Synchronous and asynchronous investigation (/investigate, /investigate/file, /submit, /progress)
- Cryptographically verified investigation retrieval, audit listing, JSON export, and deletion
- Related investigations and cross-investigation correlation (/investigations/{id}/related)
- Case management, analyst notes, and campaign confirmation (/cases/...)
- Synthetic test samples and documented consensus decision table
"""
import asyncio
from datetime import datetime, timezone
import json
import logging
import os
import tempfile
from typing import Any, Dict, List, Optional
import uuid

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    File,
    Form,
    HTTPException,
    Request,
    Response,
    UploadFile,
    status,
)
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from consensus.decision_table import DECISION_TABLE
from consensus.engine import ThreatInvestigationEngine
from core.audit import audit_store
from core.auth import auth_manager
from core.blocklist import blocklist_manager
from core.geoip import geoip_manager
from core.models import (
    AvailabilityStatus,
    CalibrationStatus,
    ConsensusVerdict,
    Verdict,
)
from core.parser import EmailParser
from core.retention import get_retention_status, run_retention_purge
from core.state import InvestigationState
from agents.laya_agent import PINNED_CHECKPOINT, PINNED_REVISION, is_laya_model_cached

logger = logging.getLogger("email_threat_platform.routes")
router = APIRouter()

# Runtime engine explicitly removes test-subnet table from runtime parsing
runtime_parser = EmailParser(enable_test_subnets=False)
engine = ThreatInvestigationEngine(parser=runtime_parser)

# Async job progress store
ASYNC_PROGRESS: Dict[str, Dict[str, Any]] = {}

SAMPLES_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "samples"))
MAX_EMAIL_TEXT_BYTES = 10 * 1024 * 1024  # 10 MB


# =====================================================================
# Authentication Dependency
# =====================================================================

async def require_auth(request: Request) -> bool:
    """Protect routes when APP_PASSWORD is configured."""
    if not auth_manager.is_auth_enabled():
        return True

    # 1. Check Authorization Bearer header
    auth_header = request.headers.get("Authorization", "")
    token = None
    if auth_header.startswith("Bearer "):
        token = auth_header[7:].strip()
    # 2. Check HttpOnly cookie
    elif "session_token" in request.cookies:
        token = request.cookies.get("session_token")

    if not auth_manager.validate_session(token):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Please log in with the access password.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return True


# =====================================================================
# Request / Response Schemas
# =====================================================================

class LoginRequest(BaseModel):
    password: str = Field(..., min_length=1)


class LoginResponse(BaseModel):
    token: str
    authenticated: bool
    message: str


class AuthStatusResponse(BaseModel):
    auth_enabled: bool
    authenticated: bool
    notice: Optional[str] = None


class InvestigateTextRequest(BaseModel):
    raw_email: str = Field(..., min_length=10, max_length=MAX_EMAIL_TEXT_BYTES, description="Raw RFC 5322/2822 email text")
    source_label: str = Field(default="text_input")
    redact_gemini: bool = Field(default=True)


class CreateCaseRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=200)
    investigation_ids: List[str] = Field(default_factory=list)
    suggested_campaign_name: Optional[str] = None


class UpdateCaseStatusRequest(BaseModel):
    status: str = Field(..., pattern="^(open|investigating|closed)$")


class AttachInvestigationRequest(BaseModel):
    investigation_id: str


class AddCaseNoteRequest(BaseModel):
    analyst_id: str = Field(default="analyst")
    note_text: str = Field(..., min_length=1, max_length=2000)


class ConfirmCampaignRequest(BaseModel):
    campaign_name: str = Field(..., min_length=1, max_length=100)


class EnrichDomainsRequest(BaseModel):
    confirm_disclosure: bool = Field(default=False)


class AgentStatusInfo(BaseModel):
    agent_id: str
    name: str
    availability: AvailabilityStatus
    availability_reason: Optional[str]
    calibration_status: CalibrationStatus
    details: Dict[str, Any]


class HealthResponse(BaseModel):
    status: str
    agents: List[AgentStatusInfo]
    system_info: Dict[str, Any]


# =====================================================================
# 1. Authentication Endpoints
# =====================================================================

@router.post("/auth/login", response_model=LoginResponse)
async def login(payload: LoginRequest, request: Request, response: Response):
    """Log in using single-user application access password."""
    client_ip = request.client.host if request.client else "unknown"
    success, err_msg = auth_manager.verify_password(payload.password, client_ip)
    if not success:
        status_code = status.HTTP_429_TOO_MANY_REQUESTS if "wait" in (err_msg or "").lower() else status.HTTP_401_UNAUTHORIZED
        raise HTTPException(
            status_code=status_code,
            detail=err_msg or "Invalid access password.",
        )
    token = auth_manager.create_session(client_ip)
    # Set HttpOnly session cookie
    response.set_cookie(
        key="session_token",
        value=token,
        httponly=True,
        samesite="lax",
        secure=False,  # Local development
        max_age=86400 * 7,
    )
    return LoginResponse(
        token=token,
        authenticated=True,
        message="Authentication successful.",
    )


@router.post("/auth/logout")
async def logout(request: Request, response: Response):
    """Log out and revoke active session."""
    auth_header = request.headers.get("Authorization", "")
    token = None
    if auth_header.startswith("Bearer "):
        token = auth_header[7:].strip()
    elif "session_token" in request.cookies:
        token = request.cookies.get("session_token")

    if token:
        auth_manager.revoke_session(token)
    response.delete_cookie("session_token")
    return {"status": "logged_out", "message": "Session terminated."}


@router.get("/auth/status", response_model=AuthStatusResponse)
async def auth_status(request: Request):
    """Check current authentication configuration and session state."""
    auth_enabled = auth_manager.is_auth_enabled()
    token = None
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header[7:].strip()
    elif "session_token" in request.cookies:
        token = request.cookies.get("session_token")

    authenticated = auth_manager.validate_session(token) if auth_enabled else True
    notice = None
    if not auth_enabled:
        notice = "No authentication configured (running in local development mode on 127.0.0.1)"

    return AuthStatusResponse(
        auth_enabled=auth_enabled,
        authenticated=authenticated,
        notice=notice,
    )


# =====================================================================
# 2. Health & System Status Endpoints
# =====================================================================

@router.get("/health", response_model=HealthResponse)
async def health_check():
    """Public health and agent status check (available without authentication)."""
    agents_status = []

    # Agent 1 (ML)
    ml_agent = next((a for a in engine.agents if a.agent_id == "ml"), None)
    if ml_agent:
        avail, reason = ml_agent.check_availability()
        ml_cal = getattr(ml_agent, "calibration_status", CalibrationStatus.DEMO_ONLY)
        ml_name = getattr(ml_agent, "display_label", "Agent 1: Lightweight ML Baseline (Naive Bayes + TF-IDF)")
        ml_details: Dict[str, Any] = {
            "model": "scikit-learn TF-IDF + MultinomialNB",
            "status": ml_cal.value,
            "is_custom_trained": bool(getattr(ml_agent, "is_custom_trained", False)),
            "use_calibrated": bool(getattr(ml_agent, "use_calibrated", False)),
        }
        if getattr(ml_agent, "trained_run_id", None):
            ml_details["trained_run_id"] = ml_agent.trained_run_id
        if getattr(ml_agent, "calibration_scope", None):
            ml_details["calibration_scope"] = ml_agent.calibration_scope
        agents_status.append(AgentStatusInfo(
            agent_id="ml",
            name=ml_name,
            availability=avail,
            availability_reason=reason,
            calibration_status=ml_cal,
            details=ml_details,
        ))

    # Agent 2 (Gemini)
    gemini_agent = next((a for a in engine.agents if a.agent_id == "gemini"), None)
    if gemini_agent:
        avail, reason = gemini_agent.check_availability()
        agents_status.append(AgentStatusInfo(
            agent_id="gemini",
            name="Agent 2: Gemini Cloud LLM (Privacy-Gated Reasoning)",
            availability=avail,
            availability_reason=reason,
            calibration_status=CalibrationStatus.UNVALIDATED,
            details={"redaction": True, "api_model": getattr(gemini_agent, "model_name", "gemini-3.5-flash-lite")},
        ))

    # Agent 3 (Laya)
    laya_agent = next((a for a in engine.agents if a.agent_id == "laya"), None)
    if laya_agent:
        avail, reason = laya_agent.check_availability()
        is_ft = bool(getattr(laya_agent, "is_fine_tuned", False))
        laya_cal = getattr(laya_agent, "calibration_status", CalibrationStatus.UNVALIDATED)
        laya_label = (
            getattr(laya_agent, "display_label", f"Fine-tuned from {PINNED_CHECKPOINT}")
            if is_ft
            else "Agent 3: Laya System 1 Local Typed-Decisions"
        )
        laya_details: Dict[str, Any] = {
            "checkpoint": getattr(laya_agent, "display_label", PINNED_CHECKPOINT) if is_ft else PINNED_CHECKPOINT,
            "base_checkpoint": PINNED_CHECKPOINT,
            "revision": PINNED_REVISION,
            "is_fine_tuned": is_ft,
            "use_calibrated": bool(getattr(laya_agent, "use_calibrated", False)),
            "device": getattr(laya_agent, "device", "cpu"),
            "weights_cached": is_laya_model_cached(),
            "note": (
                f"Fine-tuned from {PINNED_CHECKPOINT} (run {getattr(laya_agent, 'trained_run_id', 'unknown')}); not the official checkpoint."
                if is_ft
                else "Local System 1 typed-decision inference (CPU fallback). Calibration UNVALIDATED for email."
            ),
        }
        if is_ft and getattr(laya_agent, "trained_run_id", None):
            laya_details["trained_run_id"] = laya_agent.trained_run_id
        if getattr(laya_agent, "calibration_scope", None):
            laya_details["calibration_scope"] = laya_agent.calibration_scope
        agents_status.append(AgentStatusInfo(
            agent_id="laya",
            name=laya_label,
            availability=avail,
            availability_reason=reason,
            calibration_status=laya_cal,
            details=laya_details,
        ))

    return HealthResponse(
        status="ok",
        agents=agents_status,
        system_info={
            "platform": "Email Threat Detection Platform",
            "version": "1.0.0",
            "runtime": "FastAPI / Uvicorn",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "auth_enabled": auth_manager.is_auth_enabled(),
        },
    )


@router.get("/ready", dependencies=[Depends(require_auth)])
async def readiness_check():
    """Readiness probe checking database and local weights availability."""
    laya_cached = is_laya_model_cached()
    laya_agent = next((a for a in engine.agents if a.agent_id == "laya"), None)
    laya_avail = laya_agent.check_availability()[0] == AvailabilityStatus.AVAILABLE if laya_agent else False

    gemini_agent = next((a for a in engine.agents if a.agent_id == "gemini"), None)
    if gemini_agent:
        gemini_status, gemini_reason = gemini_agent.check_availability()
        gemini_avail = gemini_status == AvailabilityStatus.AVAILABLE
    else:
        gemini_avail, gemini_reason = False, "Gemini agent not registered."

    is_ready = True  # ML baseline is loaded in memory
    return {
        "ready": is_ready,
        "agents": {
            "ml": {"ready": True, "cached": True},
            "gemini": {
                "ready": gemini_avail,
                "enabled": gemini_avail,
                "error": gemini_reason,
            },
            "laya": {"ready": laya_avail, "cached": laya_cached},
        },
        "storage": "sqlite_durable",
        "geoip": geoip_manager.get_info_summary(),
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/geoip/status", dependencies=[Depends(require_auth)])
async def get_geoip_status():
    """Get offline GeoIP database configuration, build dates, and age warnings."""
    return geoip_manager.get_info_summary()


# =====================================================================
# 3. Local Blocklist Endpoints (Protected)
# =====================================================================

@router.post("/blocklist/import", dependencies=[Depends(require_auth)])
async def import_blocklist_file(file: UploadFile = File(...)):
    """Import an offline CSV or text file containing threat IPs and domains."""
    if not (file.filename.endswith(".csv") or file.filename.endswith(".txt")):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid blocklist file. Only .csv or .txt files are accepted.",
        )
    content_bytes = await file.read()
    try:
        content_str = content_bytes.decode("utf-8")
    except UnicodeDecodeError:
        content_str = content_bytes.decode("latin-1", errors="replace")

    try:
        result = blocklist_manager.import_content(content_str, file.filename)
        return result
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@router.get("/blocklist/status", dependencies=[Depends(require_auth)])
async def get_blocklist_status():
    """Get status of locally imported blocklist."""
    return blocklist_manager.get_status()


@router.delete("/blocklist", dependencies=[Depends(require_auth)])
async def clear_local_blocklist():
    """Clear all loaded local blocklist indicators."""
    blocklist_manager.clear()
    return {"status": "cleared", "message": "Local blocklist indicators cleared successfully."}


# =====================================================================
# 4. Retention & Purge Endpoints (Protected)
# =====================================================================

@router.get("/retention/status", dependencies=[Depends(require_auth)])
async def get_retention_policy_status():
    """Get current retention policy and tombstone record count."""
    return get_retention_status()


@router.post("/retention/purge", dependencies=[Depends(require_auth)])
async def trigger_retention_purge(retention_days: Optional[int] = None):
    """Manually trigger retention purge of investigations older than retention_days."""
    purged = run_retention_purge(retention_days)
    return {
        "status": "completed",
        "purged_count": purged,
        "message": f"Successfully purged {purged} expired investigation(s) and recorded tombstones.",
    }


# =====================================================================
# 5. Investigation Execution Endpoints (Protected)
# =====================================================================

@router.post("/investigate", response_model=InvestigationState, dependencies=[Depends(require_auth)])
async def investigate_raw_text(payload: InvestigateTextRequest):
    """Run full threat analysis pipeline on raw email text synchronously."""
    try:
        state = await engine.run_investigation(payload.raw_email, source=payload.source_label)
        audit_store.store(state)
        return state
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"Investigation failed: {e}")


@router.post("/investigate/file", response_model=InvestigationState, dependencies=[Depends(require_auth)])
async def investigate_file_upload(file: UploadFile = File(...)):
    """Run full threat analysis on uploaded .eml or .txt email file."""
    if not (file.filename.endswith(".eml") or file.filename.endswith(".txt") or file.filename.endswith(".msg")):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid file type. Only .eml, .txt, and .msg files are accepted.",
        )
    try:
        content = await file.read()
        state = await engine.run_investigation(content, source=f"upload:{file.filename}")
        audit_store.store(state)
        return state
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"Investigation failed: {e}")


async def _run_async_investigation_task(task_id: str, raw_email: str, source: str):
    """Worker task executing async investigation and updating progress."""
    try:
        ASYNC_PROGRESS[task_id] = {
            "status": "processing",
            "progress_pct": 20,
            "stage": "Parsing email headers, attachments, URLs, and authentication",
        }
        await asyncio.sleep(0.05)

        ASYNC_PROGRESS[task_id] = {
            "status": "processing",
            "progress_pct": 50,
            "stage": "Executing Round 1 multi-agent analysis",
        }
        state = await engine.run_investigation(raw_email, source=source)
        audit_store.store(state)

        ASYNC_PROGRESS[task_id] = {
            "status": "completed",
            "progress_pct": 100,
            "stage": "Consensus resolved and state cryptographically hashed",
            "investigation_id": state.investigation_id,
            "final_verdict": state.final_result.final_verdict.value if state.final_result else None,
            "confidence": state.final_result.confidence if state.final_result else None,
        }
    except Exception as e:
        ASYNC_PROGRESS[task_id] = {
            "status": "failed",
            "progress_pct": 100,
            "stage": "Error during analysis",
            "error": str(e),
        }


@router.post("/submit", dependencies=[Depends(require_auth)])
async def submit_investigation_async(payload: InvestigateTextRequest, background_tasks: BackgroundTasks):
    """Submit an email investigation asynchronously for polling."""
    task_id = f"TASK-{uuid.uuid4().hex[:12]}"
    ASYNC_PROGRESS[task_id] = {
        "status": "queued",
        "progress_pct": 0,
        "stage": "Task queued for processing",
        "submitted_at": datetime.now(timezone.utc).isoformat(),
    }
    background_tasks.add_task(_run_async_investigation_task, task_id, payload.raw_email, payload.source_label)
    return {
        "task_id": task_id,
        "status": "queued",
        "message": "Investigation job submitted successfully.",
    }


@router.get("/progress/{task_id}", dependencies=[Depends(require_auth)])
async def get_investigation_progress(task_id: str):
    """Poll execution progress of an asynchronously submitted investigation."""
    info = ASYNC_PROGRESS.get(task_id)
    if not info:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Task ID not found")
    return info


# =====================================================================
# 6. Investigation Retrieval, Export, Deletion, & Correlation (Protected)
# =====================================================================

@router.get("/investigations", dependencies=[Depends(require_auth)])
async def list_investigations():
    """List all recorded investigations with summary metrics and masked sender from durable SQLite store."""
    return audit_store.list_all()


@router.get("/investigations/{investigation_id}", response_model=InvestigationState, dependencies=[Depends(require_auth)])
async def get_investigation(investigation_id: str):
    """Retrieve an existing investigation and verify its cryptographic integrity."""
    state = audit_store.get(investigation_id)
    if not state:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")
    if not state.verify_integrity():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Investigation state integrity check FAILED: Hash mismatch detected.",
        )
    return state


@router.get("/investigations/{investigation_id}/related", dependencies=[Depends(require_auth)])
async def get_related_investigations(investigation_id: str):
    """Retrieve related investigations sharing technical infrastructure or delivery indicators."""
    state = audit_store.get(investigation_id)
    if not state:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")
    from core.correlation import correlation_engine
    return correlation_engine.correlate(investigation_id)


@router.get("/investigations/{investigation_id}/relay-trace", dependencies=[Depends(require_auth)])
async def get_investigation_relay_trace(investigation_id: str):
    """Retrieve structured relay hop trace with timing, flags, and earliest reliable public IP."""
    state = audit_store.get(investigation_id)
    if not state:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")
    from core.relay import parse_received_hops
    received_hdrs = []
    for ev in state.evidence:
        if ev.category.value == "RECEIVED_CHAIN" and ev.raw_data and "raw_headers" in ev.raw_data:
            received_hdrs = ev.raw_data["raw_headers"]
            break
    # If not explicitly captured in evidence, extract from parsed_metadata or raw
    if not received_hdrs:
        # Fallback to evidence candidate IPs
        for ev in state.evidence:
            if ev.category.value == "RECEIVED_CHAIN" and ev.raw_data and "candidate_public_ips" in ev.raw_data:
                received_hdrs = [f"from unknown [{ip}] by mx.local; {state.receipt_time_utc}" for ip in ev.raw_data["candidate_public_ips"]]
                break
    return parse_received_hops(received_hdrs)


@router.get("/investigations/{investigation_id}/export", dependencies=[Depends(require_auth)])
async def export_investigation_json(investigation_id: str):
    """Export complete investigation state as structured JSON with audit metadata."""
    try:
        json_content = audit_store.export_json(investigation_id)
        return Response(
            content=json_content,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="investigation_{investigation_id}.json"'},
        )
    except KeyError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")


@router.delete("/investigations/{investigation_id}", dependencies=[Depends(require_auth)])
async def delete_investigation(investigation_id: str):
    """User-initiated deletion of an investigation with permanent tombstone audit log in SQLite."""
    success = audit_store.delete(investigation_id, reason="User initiated deletion via API")
    if not success:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")

    return {
        "status": "deleted",
        "investigation_id": investigation_id,
        "message": "Investigation successfully removed from active store. Permanent tombstone recorded in SQLite.",
    }


# =====================================================================
# 7. Case Management & Campaign Tracking Endpoints (Protected)
# =====================================================================

@router.post("/cases", status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_auth)])
async def create_new_case(payload: CreateCaseRequest):
    """Create an incident case with optional initial investigations."""
    from core.correlation import case_service
    case = case_service.create_case(
        title=payload.title,
        investigation_ids=payload.investigation_ids,
        suggested_campaign_name=payload.suggested_campaign_name,
    )
    return case


@router.get("/cases", dependencies=[Depends(require_auth)])
async def list_all_cases(status_filter: Optional[str] = None):
    """List all incident cases with status filter."""
    from core.correlation import case_service
    return case_service.list_cases(status=status_filter)


@router.get("/cases/{case_id}", dependencies=[Depends(require_auth)])
async def get_case_detail(case_id: str):
    """Get case details, notes, attached investigations, and shared infrastructure summary."""
    from core.correlation import case_service
    case = case_service.get_case(case_id)
    if not case:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found")
    return case


@router.patch("/cases/{case_id}/status", dependencies=[Depends(require_auth)])
async def update_case_status_endpoint(case_id: str, payload: UpdateCaseStatusRequest):
    """Update case status (open | investigating | closed)."""
    from core.correlation import case_service
    success = case_service.update_status(case_id, payload.status)
    if not success:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found")
    return {"status": "updated", "case_id": case_id, "new_status": payload.status}


@router.post("/cases/{case_id}/investigations", dependencies=[Depends(require_auth)])
async def attach_investigation_to_case_endpoint(case_id: str, payload: AttachInvestigationRequest):
    """Attach an investigation to a case."""
    from core.correlation import case_service
    case = case_service.get_case(case_id)
    if not case:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found")
    case_service.attach_investigation(case_id, payload.investigation_id)
    return {"status": "attached", "case_id": case_id, "investigation_id": payload.investigation_id}


@router.delete("/cases/{case_id}/investigations/{investigation_id}", dependencies=[Depends(require_auth)])
async def detach_investigation_from_case_endpoint(case_id: str, investigation_id: str):
    """Detach an investigation from a case."""
    from core.correlation import case_service
    case = case_service.get_case(case_id)
    if not case:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found")
    case_service.detach_investigation(case_id, investigation_id)
    return {"status": "detached", "case_id": case_id, "investigation_id": investigation_id}


@router.post("/cases/{case_id}/notes", dependencies=[Depends(require_auth)])
async def add_case_note_endpoint(case_id: str, payload: AddCaseNoteRequest):
    """Append an analyst note with UTC timestamp."""
    from core.correlation import case_service
    case = case_service.get_case(case_id)
    if not case:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found")
    note = case_service.add_note(case_id, payload.analyst_id, payload.note_text)
    return note


@router.post("/cases/{case_id}/confirm-campaign", dependencies=[Depends(require_auth)])
async def confirm_case_campaign_endpoint(case_id: str, payload: ConfirmCampaignRequest):
    """Confirm a suggested campaign link."""
    from core.correlation import case_service
    case = case_service.get_case(case_id)
    if not case:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found")
    case_service.confirm_campaign(case_id, payload.campaign_name)
    return {"status": "confirmed", "case_id": case_id, "campaign_name": payload.campaign_name}


@router.get("/cases/{case_id}/export", dependencies=[Depends(require_auth)])
async def export_case_json_endpoint(case_id: str):
    """Export complete case structure as JSON."""
    from core.correlation import case_service
    case = case_service.export_case_json(case_id)
    if not case:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found")
    return Response(
        content=json.dumps(case, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="case_{case_id}.json"'},
    )


# =====================================================================
# 8. Domain Intelligence Enrichment (OFF by default)
# =====================================================================

@router.get("/domain-intel/status", dependencies=[Depends(require_auth)])
async def get_domain_intel_status():
    """Get domain intelligence configuration and disclosure status."""
    from core.domain_intel import domain_intel_service
    return domain_intel_service.get_status()


@router.post("/investigations/{investigation_id}/enrich-domains", dependencies=[Depends(require_auth)])
async def enrich_investigation_domains_endpoint(investigation_id: str, payload: EnrichDomainsRequest):
    """Run manual domain enrichment on candidate domains after disclosure confirmation."""
    import uuid
    import re
    from core.domain_intel import is_domain_intel_enabled, domain_intel_service, DISCLOSURE_TEXT

    request_id = f"REQ-{uuid.uuid4().hex[:8].upper()}"
    route_name = f"/api/investigations/{investigation_id}/enrich-domains"

    if not is_domain_intel_enabled():
        logger.warning(
            f"Domain enrichment rejected: request_id={request_id} route={route_name} investigation_id={investigation_id} reason=FEATURE_DISABLED"
        )
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content={
                "detail": "Domain intelligence is disabled (ENABLE_DOMAIN_INTEL=false). It is disabled by default to prevent active DNS queries from reaching attacker-controlled authoritative nameservers.",
                "error_code": "DOMAIN_INTEL_DISABLED",
                "request_id": request_id,
            },
        )
    if not payload.confirm_disclosure:
        logger.warning(
            f"Domain enrichment rejected: request_id={request_id} route={route_name} investigation_id={investigation_id} reason=DISCLOSURE_NOT_CONFIRMED"
        )
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={
                "detail": f"Explicit disclosure confirmation required: {DISCLOSURE_TEXT}",
                "error_code": "DISCLOSURE_REQUIRED",
                "request_id": request_id,
            },
        )

    state = audit_store.get(investigation_id)
    if not state:
        logger.warning(
            f"Domain enrichment failed: request_id={request_id} route={route_name} investigation_id={investigation_id} reason=NOT_FOUND"
        )
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={
                "detail": "Investigation not found.",
                "error_code": "INVESTIGATION_NOT_FOUND",
                "request_id": request_id,
            },
        )

    try:
        # Extract candidate domains from state metadata and evidence safely
        meta = getattr(state, "parsed_metadata", None) or {}
        domains = set()
        from_addr = meta.get("from", "")
        if "@" in from_addr:
            domains.add(from_addr.split("@")[-1].strip().lower())
        for k in ("return_path", "reply_to"):
            addr = meta.get(k, "")
            if "@" in addr:
                domains.add(addr.split("@")[-1].strip().lower())

        for ev in state.evidence:
            raw = ev.raw_data or {}
            cat = ev.category.value if hasattr(ev.category, "value") else str(ev.category)
            if cat == "URL_ANALYSIS" and "url" in raw:
                m = re.search(r"https?://([^/:\s]+)", raw["url"])
                if m:
                    domains.add(m.group(1).strip().lower())
            elif cat == "HEADER_MISMATCH":
                for key in ("from", "reply_to"):
                    if key in raw and "@" in raw[key]:
                        domains.add(raw[key].split("@")[-1].strip().lower())
                for key in ("from_domain", "return_path_domain"):
                    if key in raw and raw[key]:
                        domains.add(raw[key].strip().lower())
            elif cat == "BEC_IMPERSONATION" and "sender_domain" in raw:
                if raw["sender_domain"]:
                    domains.add(raw["sender_domain"].strip().lower())
            elif cat == "AUTH_RESULTS" and "raw_auth_headers" in raw:
                for h in raw["raw_auth_headers"]:
                    for match in re.finditer(r"(?:header\.from|header\.i=@?|smtp\.mailfrom=[^@]+@)([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})", h):
                        domains.add(match.group(1).strip().lower())

        domain_list = sorted(list(domains))
        logger.info(
            f"Domain enrichment started: request_id={request_id} route={route_name} investigation_id={investigation_id} domains_count={len(domain_list)}"
        )

        # Compute safe non-colliding EV-DOM-xxx starting index
        max_dom_idx = 0
        for ev in state.evidence:
            m_dom = re.match(r"^EV-DOM-(\d+)$", ev.evidence_id)
            if m_dom:
                max_dom_idx = max(max_dom_idx, int(m_dom.group(1)))
        start_idx = max(len(state.evidence) + 1, max_dom_idx + 1)

        summary, new_evidence = await domain_intel_service.enrich_investigation_domains_with_summary(
            domains=domain_list,
            investigation_id=investigation_id,
            start_ev_index=start_idx,
            request_id=request_id,
        )

        if new_evidence:
            state.add_evidence(new_evidence)
            audit_store.store(state, action="INVESTIGATION_DOMAIN_ENRICHED")

        logger.info(
            f"Domain enrichment completed: request_id={request_id} route={route_name} investigation_id={investigation_id} state={summary.state.value} evidence_count={len(new_evidence)}"
        )

        return {
            "status": summary.state.value,
            "state": summary.state.value,
            "request_id": request_id,
            "investigation_id": investigation_id,
            "enriched_evidence_count": len(new_evidence),
            "results": [r.model_dump() for r in summary.results],
            "new_evidence": new_evidence,
            "state_hash": state.state_hash,
        }

    except Exception as e:
        logger.error(
            f"Domain enrichment error: request_id={request_id} route={route_name} investigation_id={investigation_id} exc={type(e).__name__}"
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "detail": "Domain enrichment encountered an internal server error. Please check system logs with the request ID.",
                "error_code": "DOMAIN_ENRICHMENT_ERROR",
                "request_id": request_id,
            },
        )


# =====================================================================
# 9. In-App Alert Center & Webhook Endpoints (Protected)
# =====================================================================

@router.get("/alerts", dependencies=[Depends(require_auth)])
async def list_in_app_alerts(acknowledged: Optional[bool] = None):
    """List persistent in-app threat alerts."""
    from core.alerts import alert_service
    return alert_service.list_alerts(acknowledged=acknowledged)


@router.post("/alerts/{alert_id}/acknowledge", dependencies=[Depends(require_auth)])
async def acknowledge_in_app_alert(alert_id: str):
    """Mark an alert as acknowledged by analyst."""
    from core.alerts import alert_service
    success = alert_service.acknowledge_alert(alert_id)
    if not success:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    return {"status": "acknowledged", "alert_id": alert_id}


@router.get("/alerts/status", dependencies=[Depends(require_auth)])
async def get_alerts_and_webhook_status():
    """Get status of alert center and outbound webhook."""
    from core.alerts import is_webhook_enabled, get_webhook_url
    return {
        "alert_center": "active",
        "storage": "sqlite_persisted",
        "webhook_enabled": is_webhook_enabled(),
        "webhook_configured": bool(get_webhook_url()),
        "notice": (
            "Outbound webhook is DISABLED by default (ENABLE_WEBHOOK=false). "
            "When enabled, it transmits ONLY investigation ID, verdict, partial flag, and time. "
            "It NEVER transmits email content, headers, subject, body, or sender addresses."
        ),
    }


# =====================================================================
# 10. Samples & Decision Table Endpoints (Protected)
# =====================================================================

@router.get("/samples", dependencies=[Depends(require_auth)])
async def list_sample_emails():
    """List available synthetic test sample emails."""
    samples = []
    if os.path.isdir(SAMPLES_DIR):
        for fn in sorted(os.listdir(SAMPLES_DIR)):
            if fn.endswith(".eml"):
                label = fn.replace("sample_", "").replace(".eml", "").upper()
                samples.append({
                    "id": fn,
                    "filename": fn,
                    "category": label,
                })
    return samples


@router.get("/samples/{sample_id}", dependencies=[Depends(require_auth)])
async def get_sample_content(sample_id: str):
    """Load text content of a synthetic sample email for quick testing."""
    safe_name = os.path.basename(sample_id)
    target_path = os.path.join(SAMPLES_DIR, safe_name)
    if not os.path.exists(target_path):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sample not found")

    with open(target_path, "r", encoding="utf-8", errors="replace") as f:
        content = f.read()

    return {
        "id": safe_name,
        "content": content,
    }


@router.get("/decision-table", dependencies=[Depends(require_auth)])
async def get_decision_table():
    """Get the full documented consensus decision table rules."""
    rules_data = []
    for r in DECISION_TABLE:
        rules_data.append({
            "rule_id": r.rule_id,
            "name": r.name,
            "description": r.description,
            "outcome": r.outcome.value,
            "confidence": r.confidence,
            "partial": r.partial,
        })
    return rules_data


# =====================================================================
# 11. Offline Baseline Evaluation Status (Read-Only from Stored Runs)
# =====================================================================

EVAL_RUNS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "eval", "runs"))


def _summarize_agent_for_status(agent_section: Dict[str, Any]) -> Dict[str, Any]:
    st = agent_section.get("status", "UNKNOWN")
    if st != "EVALUATED":
        return {
            "status": st,
            "reason": agent_section.get("availability_reason") or agent_section.get("reason") or "Not evaluated",
            "calibration_status": agent_section.get("calibration_status", "UNVALIDATED"),
        }
    m = agent_section["metrics"]
    ci = m.get("bootstrap_ci_95", {})
    return {
        "status": st,
        "calibration_status": agent_section.get("calibration_status", "UNVALIDATED"),
        "total_examples": m.get("total_examples", 0),
        "answered": m.get("coverage", {}).get("answered", 0),
        "abstained": m.get("coverage", {}).get("abstained", 0),
        "accuracy": ci.get("accuracy"),
        "macro_f1": ci.get("macro_f1"),
        "binary_f1": ci.get("binary_f1"),
        "phishing_fn_rate": ci.get("phishing_fn_rate_missed_as_legitimate"),
        "legitimate_fp_rate": ci.get("legitimate_fp_rate"),
        "latency": m.get("latency"),
        "laya_chunking": m.get("laya_chunking"),
    }


@router.get("/evaluation/baseline", dependencies=[Depends(require_auth)])
async def get_baseline_evaluation_status():
    """Return latest stored offline baseline evaluation summary, or Not evaluated if none exist.

    Strictly reads immutable run JSON files. Never fabricates metrics.
    """
    from eval.runner import get_latest_stored_run

    latest = get_latest_stored_run(EVAL_RUNS_DIR)
    if not latest:
        return {
            "evaluated": False,
            "latest_run": None,
            "caveat": (
                "Not evaluated. No stored offline baseline evaluation run was found. "
                "Metrics are only shown after an offline evaluation run is recorded."
            ),
        }

    datasets_summary = [
        {
            "name": d.get("name"),
            "source_name": d.get("source_name"),
            "kept_rows": d.get("kept_rows", 0),
            "year": d.get("year"),
            "synthetic": bool(d.get("synthetic", False)),
        }
        for d in latest.get("datasets", [])
    ]

    return {
        "evaluated": True,
        "latest_run": {
            "run_id": latest.get("run_id"),
            "created_at_utc": latest.get("created_at_utc"),
            "test_count": latest.get("split", {}).get("test_count", 0),
            "split_hash": (latest.get("split", {}).get("split_hash") or "")[:12],
            "datasets": datasets_summary,
            "limited": bool(latest.get("limitations", {}).get("limited", False)),
            "limited_reasons": latest.get("limitations", {}).get("reasons", []),
            "label_mismatches_count": len(latest.get("label_mismatches", [])),
            "agents": {
                "ml": _summarize_agent_for_status(latest.get("agents", {}).get("ml", {})),
                "laya": _summarize_agent_for_status(latest.get("agents", {}).get("laya", {})),
            },
        },
        "caveat": (
            "Offline held-out evaluation of Agent 1 (ML) and Agent 3 (Laya) separately. "
            "Scores reflect only the evaluated dataset version and model revision; confidence scores remain uncalibrated."
        ),
    }
