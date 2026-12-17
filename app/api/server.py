import os
import json
import asyncio
import logging
from pathlib import Path
from typing import Optional, Dict, Any, List
from fastapi import FastAPI, HTTPException, BackgroundTasks, WebSocket, Header, Query, Depends, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse, FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.models.target import Target
from app.models.session import AuditSession
from app.models.config import AuditConfig, TargetComplexity, AuditStatus
from app.agent.controller import AgentController
from app.evidence.store import EvidenceStore
from app.api.events import EVENT_MANAGER, AuditEventType, AuditEvent
from app.api.manager import AUDIT_MANAGER
from app.security import (
    SlidingWindowRateLimiter,
    is_loopback_host,
    safe_error_detail,
    validate_safe_identifier,
    validate_target_url,
    validate_user_id,
    verify_api_key_if_configured,
)

logger = logging.getLogger("stressx.api.server")

MAX_REQUEST_BODY_BYTES = 2 * 1024 * 1024  # 2 MB cap on API JSON payloads
_RATE_LIMITER = SlidingWindowRateLimiter()
_CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com data:; "
    "img-src 'self' data: blob:; "
    "connect-src 'self' ws: wss:; "
    "frame-ancestors 'none'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)

# Disable Swagger/OpenAPI introspection automatically when STRESSX_AUTH_TOKEN auth is active unless opted in
_auth_enabled = bool(os.environ.get("STRESSX_AUTH_TOKEN", "").strip())
_expose_docs = os.environ.get("STRESSX_EXPOSE_DOCS", "0" if _auth_enabled else "1") == "1"

api_app = FastAPI(
    title="StressX Autonomous AI Security Audit Engine",
    description="Creator-style autonomous security audit and resilience testing dashboard and control plane.",
    version="0.2.0",
    docs_url="/docs" if _expose_docs else None,
    redoc_url="/redoc" if _expose_docs else None,
    openapi_url="/openapi.json" if _expose_docs else None,
)

# Explicit origin allowlist only (never wildcard '*')
_allowed_origins = [
    o.strip() for o in os.environ.get("STRESSX_ALLOWED_ORIGINS", "").split(",") if o.strip() and o.strip() != "*"
]
if _allowed_origins:
    api_app.add_middleware(
        CORSMiddleware,
        allow_origins=_allowed_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "X-User-ID", "X-API-Key", "Authorization"],
    )


@api_app.middleware("http")
async def security_hardening_middleware(request: Request, call_next):
    """Applies body size limits, API rate limiting, and strict security response headers."""
    path = request.url.path

    # 1. Payload size cap on API endpoints
    if path.startswith("/api/"):
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > MAX_REQUEST_BODY_BYTES:
                    return JSONResponse(status_code=413, content={"detail": "Request payload too large."})
            except ValueError:
                return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length header."})

        # 2. Sliding-window rate limiting (skip if explicitly disabled)
        if os.environ.get("STRESSX_RATE_LIMIT_ENABLED", "1") != "0":
            client_ip = request.client.host if request.client else "unknown"
            user_hdr = (request.headers.get("x-user-id") or "")[:32]
            is_heavy_mutation = request.method == "POST" and (
                path == "/api/audits"
                or path == "/api/projects/analyze"
                or path.endswith(("/start", "/rerun", "/replay-attack"))
                or path == "/api/sessions"
            )
            rpm_general = int(os.environ.get("STRESSX_RATE_LIMIT_RPM", "180"))
            rpm_mutation = int(os.environ.get("STRESSX_MUTATION_RATE_LIMIT_RPM", "30"))
            bucket_key = f"{client_ip}:{user_hdr}:{'mut' if is_heavy_mutation else 'gen'}"
            limit = rpm_mutation if is_heavy_mutation else rpm_general
            allowed, retry_after = _RATE_LIMITER.allow(bucket_key, limit=limit, window_seconds=60.0)
            if not allowed:
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Too many requests. Please slow down and try again."},
                    headers={"Retry-After": str(retry_after)},
                )

    response = await call_next(request)

    # 3. Hardened HTTP Security Headers
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
    response.headers.setdefault("Content-Security-Policy", _CSP_POLICY)
    if path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


STATIC_DIR = Path(__file__).parent.parent / "static"
STATIC_DIR.mkdir(parents=True, exist_ok=True)
ASSETS_DIR = STATIC_DIR / "assets"
ASSETS_DIR.mkdir(parents=True, exist_ok=True)

# Mount production compiled React static assets
api_app.mount("/assets", StaticFiles(directory=str(ASSETS_DIR)), name="assets")


# Request / Response Schemas with strict field bounds
class AnalyzeProjectRequest(BaseModel):
    project_path: str = Field(..., min_length=1, max_length=512)


class CreateAuditRequest(BaseModel):
    project_path: Optional[str] = Field(None, max_length=512)
    target_url: Optional[str] = Field(None, max_length=2048)
    selected_steps: Optional[int] = Field(None, ge=5, le=50)
    name: Optional[str] = Field(None, max_length=120)
    audit_name: Optional[str] = Field(None, max_length=120)


class RerunAuditRequest(BaseModel):
    selected_steps: Optional[int] = Field(None, ge=5, le=50)
    audit_name: Optional[str] = Field(None, max_length=120)


class ReplayAttackRequest(BaseModel):
    step: Optional[int] = Field(None, ge=1, le=500)
    tool: Optional[str] = Field(None, max_length=64)
    arguments: Optional[Dict[str, Any]] = None


async def require_api_access(
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    authorization: Optional[str] = Header(None, alias="Authorization"),
) -> None:
    """Enforces STRESSX_API_KEY authentication when configured on the deployment."""
    try:
        verify_api_key_if_configured(x_api_key=x_api_key, authorization=authorization)
    except PermissionError as pe:
        raise HTTPException(status_code=401, detail=str(pe))


async def get_current_user_id(
    _auth: None = Depends(require_api_access),
    x_user_id: Optional[str] = Header(None, alias="X-User-ID"),
    user_id: Optional[str] = Query(None, max_length=64),
) -> str:
    """Validates and extracts workspace identity from X-User-ID header or ?user_id= query param."""
    try:
        return validate_user_id(x_user_id or user_id)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))


def _require_valid_id(value: str, label: str = "audit_id") -> str:
    try:
        return validate_safe_identifier(value, label=label)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))


class StartAuditRequest(BaseModel):
    base_url: str = Field(..., min_length=1, max_length=2048)
    allowed_hosts: Optional[list[str]] = Field(None, max_length=10)
    allowed_ports: Optional[list[int]] = Field(None, max_length=10)
    name: Optional[str] = Field("Target Application", max_length=120)
    max_steps: int = Field(25, ge=5, le=50)


class AuditSessionResponse(BaseModel):
    session_id: str
    status: str
    target_url: str
    step_count: int
    max_steps: int
    findings_count: int
    start_time: str
    end_time: Optional[str] = None


# Dashboard Web App Entrypoint
@api_app.get("/")
async def get_index():
    index_file = STATIC_DIR / "index.html"
    if index_file.exists():
        return FileResponse(index_file)
    return {"message": "StressX Autonomous Security Testing Dashboard API"}


# Modern Audit Control & Complexity Endpoints
@api_app.post("/api/projects/analyze")
async def analyze_project(req: AnalyzeProjectRequest, _user_id: str = Depends(get_current_user_id)):
    """Inspects a local codebase, identifies architectural components, and computes deterministic complexity."""
    try:
        return AUDIT_MANAGER.analyze_project(req.project_path)
    except FileNotFoundError as fnf:
        raise HTTPException(status_code=404, detail=str(fnf))
    except PermissionError as pe:
        raise HTTPException(status_code=403, detail=str(pe))
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as e:
        raise HTTPException(status_code=400, detail=safe_error_detail("Project analysis failed", e))


@api_app.post("/api/audits", response_model=AuditConfig)
async def create_audit(req: CreateAuditRequest, user_id: str = Depends(get_current_user_id)):
    """Registers an audit session with calculated complexity and recommended/selected step budget."""
    try:
        return AUDIT_MANAGER.create_audit(
            project_path=req.project_path,
            target_url=req.target_url,
            selected_steps=req.selected_steps,
            name=req.name,
            audit_name=req.audit_name,
            user_id=user_id
        )
    except FileNotFoundError as fnf:
        raise HTTPException(status_code=404, detail=str(fnf))
    except PermissionError as pe:
        raise HTTPException(status_code=403, detail=str(pe))
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as e:
        raise HTTPException(status_code=400, detail=safe_error_detail("Failed to create audit", e))


@api_app.post("/api/audits/{audit_id}/start", response_model=AuditConfig)
async def start_audit(audit_id: str, user_id: str = Depends(get_current_user_id)):
    """Deploys the target inside an isolated sandbox and launches autonomous attack testing."""
    audit_id = _require_valid_id(audit_id, "audit_id")
    try:
        return await AUDIT_MANAGER.start_audit(audit_id, user_id=user_id)
    except KeyError:
        raise HTTPException(status_code=404, detail="Audit not found")
    except PermissionError as pe:
        raise HTTPException(status_code=403, detail=str(pe))
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as e:
        raise HTTPException(status_code=500, detail=safe_error_detail("Failed to launch audit", e))


@api_app.post("/api/audits/{audit_id}/stop")
async def stop_audit(audit_id: str, user_id: str = Depends(get_current_user_id)):
    """Signals active controller to stop gracefully, preserving evidence, partial report, and teardown."""
    audit_id = _require_valid_id(audit_id, "audit_id")
    try:
        success = await AUDIT_MANAGER.stop_audit(audit_id, user_id=user_id)
        if not success:
            raise HTTPException(status_code=404, detail="Active audit not found or already stopped")
        return {"status": "STOPPING", "audit_id": audit_id, "message": "Graceful stop requested."}
    except PermissionError as pe:
        raise HTTPException(status_code=403, detail=str(pe))


@api_app.post("/api/audits/{audit_id}/rerun", response_model=AuditConfig)
async def rerun_audit(
    audit_id: str,
    req: Optional[RerunAuditRequest] = None,
    user_id: str = Depends(get_current_user_id),
):
    """Creates and immediately starts a fresh audit with the same configuration as an existing audit."""
    audit_id = _require_valid_id(audit_id, "audit_id")
    try:
        return await AUDIT_MANAGER.rerun_audit(
            audit_id=audit_id,
            user_id=user_id,
            selected_steps=req.selected_steps if req else None,
            audit_name=req.audit_name if req else None,
        )
    except KeyError:
        raise HTTPException(status_code=404, detail="Audit not found")
    except PermissionError as pe:
        raise HTTPException(status_code=403, detail=str(pe))
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as e:
        raise HTTPException(status_code=500, detail=safe_error_detail("Failed to re-run audit", e))


@api_app.post("/api/audits/{audit_id}/replay-attack")
async def replay_attack(
    audit_id: str,
    req: ReplayAttackRequest,
    user_id: str = Depends(get_current_user_id),
):
    """Re-executes a single recorded attack step or custom probe against the audit target."""
    audit_id = _require_valid_id(audit_id, "audit_id")
    try:
        return await AUDIT_MANAGER.replay_attack(
            audit_id=audit_id,
            step=req.step,
            tool=req.tool,
            arguments=req.arguments,
            user_id=user_id,
        )
    except KeyError as ke:
        raise HTTPException(status_code=404, detail=str(ke))
    except PermissionError as pe:
        raise HTTPException(status_code=403, detail=str(pe))
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as e:
        raise HTTPException(status_code=500, detail=safe_error_detail("Failed to replay attack", e))


@api_app.get("/api/audits/{audit_id}", response_model=AuditConfig)
async def get_audit(audit_id: str, user_id: str = Depends(get_current_user_id)):
    """Returns configuration and current status of an audit."""
    audit_id = _require_valid_id(audit_id, "audit_id")
    try:
        config = AUDIT_MANAGER.get_audit(audit_id, user_id=user_id)
        if not config:
            raise HTTPException(status_code=404, detail="Audit not found")
        return config
    except PermissionError as pe:
        raise HTTPException(status_code=403, detail=str(pe))


@api_app.get("/api/audits/{audit_id}/events")
async def stream_audit_events(audit_id: str, user_id: str = Depends(get_current_user_id)):
    """Server-Sent Events (SSE) stream for real-time live dashboard monitoring with history replay."""
    audit_id = _require_valid_id(audit_id, "audit_id")
    try:
        config = AUDIT_MANAGER.get_audit(audit_id, user_id=user_id)
        if not config:
            raise HTTPException(status_code=404, detail="Audit not found")
    except PermissionError as pe:
        raise HTTPException(status_code=403, detail=str(pe))

    async def event_generator():
        try:
            async for event in EVENT_MANAGER.subscribe(audit_id):
                yield f"data: {event.model_dump_json()}\n\n"
        except asyncio.CancelledError:
            pass

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no"
        }
    )


@api_app.websocket("/ws/audits/{audit_id}")
async def websocket_audit_events(
    websocket: WebSocket,
    audit_id: str,
    user_id: Optional[str] = Query(None),
    api_key: Optional[str] = Query(None),
):
    """WebSocket stream for low-latency live audit events."""
    try:
        audit_id = validate_safe_identifier(audit_id, "audit_id")
        clean_uid = validate_user_id(user_id or websocket.headers.get("x-user-id"))
        verify_api_key_if_configured(
            x_api_key=websocket.headers.get("x-api-key") or api_key,
            authorization=websocket.headers.get("authorization"),
        )
        config = AUDIT_MANAGER.get_audit(audit_id, user_id=clean_uid)
        if not config:
            await websocket.close(code=4004)
            return
    except ValueError:
        await websocket.close(code=4000)
        return
    except PermissionError:
        await websocket.close(code=4003)
        return

    await websocket.accept()
    try:
        async for event in EVENT_MANAGER.subscribe(audit_id):
            await websocket.send_text(event.model_dump_json())
    except asyncio.CancelledError:
        pass
    except Exception:
        pass


@api_app.get("/api/audits/{audit_id}/surface")
async def get_audit_surface(audit_id: str, user_id: str = Depends(get_current_user_id)):
    """Returns categorized attack surfaces: discovered, testing, tested, invalid, blocked."""
    audit_id = _require_valid_id(audit_id, "audit_id")
    try:
        return AUDIT_MANAGER.get_surface(audit_id, user_id=user_id)
    except PermissionError as pe:
        raise HTTPException(status_code=403, detail=str(pe))


@api_app.get("/api/audits/{audit_id}/activity")
async def get_audit_activity(audit_id: str, user_id: str = Depends(get_current_user_id)):
    """Returns real-time AI reasoning, current tool, hypothesis, and next decision."""
    audit_id = _require_valid_id(audit_id, "audit_id")
    try:
        return AUDIT_MANAGER.get_activity(audit_id, user_id=user_id)
    except PermissionError as pe:
        raise HTTPException(status_code=403, detail=str(pe))


@api_app.get("/api/audits/{audit_id}/findings")
async def get_audit_findings(audit_id: str, user_id: str = Depends(get_current_user_id)):
    """Returns confirmed findings with full empirical evidence items and reproduction steps."""
    audit_id = _require_valid_id(audit_id, "audit_id")
    try:
        findings = AUDIT_MANAGER.get_findings(audit_id, user_id=user_id)
        return {"audit_id": audit_id, "total": len(findings), "findings": findings}
    except PermissionError as pe:
        raise HTTPException(status_code=403, detail=str(pe))


@api_app.get("/api/reports")
async def list_reports(user_id: str = Depends(get_current_user_id)):
    """Lists historical audit reports found in the audit_reports/ directory for current user."""
    return AUDIT_MANAGER.list_reports(user_id=user_id)


@api_app.get("/api/reports/{audit_id}")
async def get_report_details(audit_id: str, user_id: str = Depends(get_current_user_id)):
    """Returns complete audit dossier for report viewer: markdown, metrics, findings, actions, evidence."""
    audit_id = _require_valid_id(audit_id, "audit_id")
    try:
        return AUDIT_MANAGER.get_report_details(audit_id, user_id=user_id)
    except PermissionError as pe:
        raise HTTPException(status_code=403, detail=str(pe))
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Audit report not found")


@api_app.get("/api/stats")
async def get_stats(user_id: str = Depends(get_current_user_id)):
    """Returns global metrics for the dashboard overview cards scoped to current user."""
    return AUDIT_MANAGER.get_global_stats(user_id=user_id)


# Legacy API Compatibility Endpoints (Now strictly tenant-isolated and SSRF-validated)
@api_app.post("/api/sessions", response_model=AuditSessionResponse)
async def legacy_create_session(
    req: StartAuditRequest,
    background_tasks: BackgroundTasks,
    user_id: str = Depends(get_current_user_id),
):
    from urllib.parse import urlparse
    try:
        validated_url = validate_target_url(req.base_url, resolve_dns=True)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))

    parsed = urlparse(validated_url)
    base_host = (parsed.hostname or "").lower()
    # Reject arbitrary unauthorized internal hosts passed via allowed_hosts
    safe_hosts: list[str] = [base_host] if base_host else []
    for h in (req.allowed_hosts or []):
        hl = str(h).strip().lower()
        if hl and (hl == base_host or (is_loopback_host(base_host) and is_loopback_host(hl))):
            safe_hosts.append(hl)

    safe_ports = [p for p in (req.allowed_ports or []) if isinstance(p, int) and 1 <= p <= 65535]
    target = Target(
        base_url=validated_url,
        allowed_hosts=safe_hosts,
        allowed_ports=safe_ports,
        name=req.name or "Target"
    )
    controller = AgentController(target=target, max_steps=req.max_steps)
    session = controller.session
    session.user_id = user_id
    AUDIT_MANAGER.controllers[session.id] = controller

    background_tasks.add_task(controller.run_audit)

    return AuditSessionResponse(
        session_id=session.id,
        status=session.status.value,
        target_url=target.base_url,
        step_count=session.step_count,
        max_steps=session.max_steps,
        findings_count=len(session.findings),
        start_time=session.start_time
    )


def _get_owned_legacy_controller(session_id: str, user_id: str) -> AgentController:
    session_id = _require_valid_id(session_id, "session_id")
    controller = AUDIT_MANAGER.controllers.get(session_id)
    if not controller:
        raise HTTPException(status_code=404, detail="Audit session not found")
    if getattr(controller.session, "user_id", "default") != user_id:
        raise HTTPException(status_code=403, detail="Access denied: Session belongs to another user.")
    return controller


@api_app.get("/api/sessions/{session_id}", response_model=AuditSessionResponse)
async def legacy_get_session(session_id: str, user_id: str = Depends(get_current_user_id)):
    controller = _get_owned_legacy_controller(session_id, user_id)
    session = controller.session
    return AuditSessionResponse(
        session_id=session.id,
        status=session.status.value,
        target_url=session.target.base_url,
        step_count=session.step_count,
        max_steps=session.max_steps,
        findings_count=len(session.findings),
        start_time=session.start_time,
        end_time=session.end_time
    )


@api_app.get("/api/sessions/{session_id}/findings")
async def legacy_get_findings(session_id: str, user_id: str = Depends(get_current_user_id)):
    controller = _get_owned_legacy_controller(session_id, user_id)
    return {
        "session_id": session_id,
        "total_findings": len(controller.session.findings),
        "findings": [f.model_dump() for f in controller.session.findings]
    }


@api_app.get("/api/sessions/{session_id}/trace")
async def legacy_get_trace(session_id: str, user_id: str = Depends(get_current_user_id)):
    controller = _get_owned_legacy_controller(session_id, user_id)
    session = controller.session
    return {
        "session_id": session.id,
        "step_count": session.step_count,
        "status": session.status.value,
        "attempts": [a.model_dump() for a in session.attack_attempts],
        "observations": [o.model_dump() for o in session.observations],
        "hypotheses": [h.model_dump() for h in session.hypotheses]
    }


# React SPA Catch-All Route (Fallback for Client-Side Routing)
@api_app.get("/{full_path:path}")
async def serve_spa_fallback(full_path: str):
    """Serves the canonical React index.html for client-side routing, while preserving 404s for API/asset misses."""
    if full_path.startswith("api/") or full_path.startswith("assets/") or full_path.startswith("ws/"):
        raise HTTPException(status_code=404, detail="Endpoint not found")
    index_file = STATIC_DIR / "index.html"
    if index_file.exists():
        return FileResponse(index_file)
    return {"message": "StressX Autonomous Security Testing Dashboard API"}
