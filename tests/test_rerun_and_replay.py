import json
from pathlib import Path
from unittest.mock import AsyncMock, patch
import pytest
from fastapi.testclient import TestClient

from app.api.manager import AuditManager, AUDIT_MANAGER
from app.api.server import api_app
from app.models.config import AuditConfig, AuditStatus
from app.models.observation import Observation


@pytest.mark.asyncio
async def test_rerun_audit_from_memory_and_persisted_report(tmp_path: Path):
    """Verifies rerun_audit clones config from memory or persisted report.json and starts a fresh audit."""
    mgr = AuditManager(reports_dir=str(tmp_path))
    orig = mgr.create_audit(
        target_url="https://example.com/api",
        selected_steps=25,
        name="Example API",
        audit_name="Example API Audit",
        user_id="user_a",
    )

    with patch.object(mgr, "start_audit", new=AsyncMock(side_effect=lambda aid, user_id=None: mgr.audits[aid])):
        rerun_cfg = await mgr.rerun_audit(orig.audit_id, user_id="user_a")
        assert rerun_cfg.audit_id != orig.audit_id
        assert rerun_cfg.target_url == "https://example.com/api"
        assert rerun_cfg.selected_steps == 25
        assert rerun_cfg.audit_name == "Example API Audit"
        assert rerun_cfg.user_id == "user_a"

        # Tenant isolation check
        with pytest.raises(PermissionError):
            await mgr.rerun_audit(orig.audit_id, user_id="user_b")

    # Simulate server restart: remove from memory, write report.json on disk
    del mgr.audits[orig.audit_id]
    rep_dir = tmp_path / orig.audit_id
    rep_dir.mkdir(parents=True, exist_ok=True)
    with open(rep_dir / "report.json", "w", encoding="utf-8") as f:
        json.dump(
            {
                "audit_id": orig.audit_id,
                "user_id": "user_a",
                "audit_name": "Persisted Audit",
                "target_name": "Example API",
                "target_url": "https://example.com/api",
                "target_type": "LIVE_URL",
                "selected_steps": 30,
                "target": {"base_url": "https://example.com/api", "name": "Example API", "is_sandboxed": False},
            },
            f,
        )

    with patch.object(mgr, "start_audit", new=AsyncMock(side_effect=lambda aid, user_id=None: mgr.audits[aid])):
        disk_rerun = await mgr.rerun_audit(orig.audit_id, user_id="user_a")
        assert disk_rerun.target_url == "https://example.com/api"
        assert disk_rerun.selected_steps == 30
        assert disk_rerun.audit_name == "Persisted Audit"


@pytest.mark.asyncio
async def test_replay_attack_from_actions_log_and_api_endpoints(tmp_path: Path):
    """Verifies replay_attack executes recorded step arguments and HTTP API endpoints enforce isolation."""
    rep_dir = tmp_path / "audit_rep123"
    rep_dir.mkdir(parents=True, exist_ok=True)
    with open(rep_dir / "report.json", "w", encoding="utf-8") as f:
        json.dump(
            {
                "audit_id": "audit_rep123",
                "user_id": "alice",
                "audit_name": "Alice Live Audit",
                "target_name": "Live App",
                "target_url": "https://target.example.com",
                "target_type": "LIVE_URL",
                "selected_steps": 18,
                "target": {"base_url": "https://target.example.com", "name": "Live App", "is_sandboxed": False},
            },
            f,
        )
    with open(rep_dir / "actions.jsonl", "w", encoding="utf-8") as f:
        f.write(json.dumps({
            "audit_id": "audit_rep123",
            "step": 3,
            "tool": "audit_access_control",
            "intent": "Check BOLA",
            "target": "/api/orders/{id}",
            "method": "GET",
            "arguments": {"endpoint": "/api/orders/{id}", "method": "GET", "resource_id": "42"},
            "outcome": "SUCCESS",
            "summary": "Unauth 200",
        }) + "\n")

    mgr = AuditManager(reports_dir=str(tmp_path))
    fake_obs = Observation(
        step=1,
        tool="audit_access_control",
        target="/api/orders/{id}",
        summary="Access control audit on GET /api/orders/42: Unauthenticated status=200",
        key_insights=["UNAUTHENTICATED SENSITIVE ENDPOINT"],
        raw_data={"status_code": 200},
    )

    with patch("app.tools.registry.ToolRegistry.execute_tool", new=AsyncMock(return_value=fake_obs)) as mock_exec:
        res = await mgr.replay_attack("audit_rep123", step=3, user_id="alice")
        assert res["tool"] == "audit_access_control"
        assert res["arguments"] == {"endpoint": "/api/orders/{id}", "method": "GET", "resource_id": "42"}
        assert res["status_code"] == 200
        assert mock_exec.await_count == 1

        # Tenant isolation check
        with pytest.raises(PermissionError):
            await mgr.replay_attack("audit_rep123", step=3, user_id="bob")


def test_api_rerun_and_replay_routes(tmp_path: Path, monkeypatch):
    """Tests FastAPI /api/audits/{id}/rerun and /api/audits/{id}/replay-attack endpoints."""
    client = TestClient(api_app)
    orig_cfg = AuditConfig(
        audit_id="audit_api99",
        user_id="usr_test",
        audit_name="API Rerun Test",
        target_name="Target",
        target_url="https://api.example.com",
        target_type="LIVE_URL",
        selected_steps=15,
        max_steps=15,
        status=AuditStatus.COMPLETED,
    )
    new_cfg = AuditConfig(
        audit_id="audit_new00",
        user_id="usr_test",
        audit_name="API Rerun Test",
        target_name="Target",
        target_url="https://api.example.com",
        target_type="LIVE_URL",
        selected_steps=15,
        max_steps=15,
        status=AuditStatus.INITIALIZING,
    )

    with patch.object(AUDIT_MANAGER, "rerun_audit", new=AsyncMock(return_value=new_cfg)):
        resp = client.post("/api/audits/audit_api99/rerun", headers={"X-User-ID": "usr_test"}, json={})
        assert resp.status_code == 200
        assert resp.json()["audit_id"] == "audit_new00"

    replay_payload = {
        "audit_id": "audit_api99",
        "step": 2,
        "tool": "send_http_request",
        "arguments": {"method": "GET", "path": "/api/health"},
        "target": "https://api.example.com/api/health",
        "summary": "HTTP GET /api/health -> 200",
        "status_code": 200,
        "key_insights": ["OK"],
        "raw_data": {"status_code": 200},
    }
    with patch.object(AUDIT_MANAGER, "replay_attack", new=AsyncMock(return_value=replay_payload)):
        resp2 = client.post(
            "/api/audits/audit_api99/replay-attack",
            headers={"X-User-ID": "usr_test"},
            json={"step": 2},
        )
        assert resp2.status_code == 200
        assert resp2.json()["status_code"] == 200
    assert orig_cfg.audit_id == "audit_api99"
