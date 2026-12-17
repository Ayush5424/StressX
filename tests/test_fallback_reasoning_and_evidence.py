import json
import pytest
import httpx

from app.models.target import Target
from app.models.session import AuditSession, AuditPhase, SessionStatus
from app.models.observation import Observation
from app.models.finding import FindingCategory, FindingType, Severity, Confidence, FindingStatus
from app.models.decision import AgentDecision
from app.models.adapter import AutonomousSecurityReasoningEngine, CloudAPIModel
from app.agent.controller import AgentController
from app.tools.record_evidence import RecordEvidenceTool


@pytest.mark.asyncio
async def test_fallback_engine_uses_correct_tool_params_and_records_real_findings():
    """Verifies fallback engine uses 'endpoint'/'parameter_name' and records real tool findings instead of fake placeholders."""
    target = Target(base_url="http://127.0.0.1:8088")
    model = AutonomousSecurityReasoningEngine()
    controller = AgentController(target=target, model=model, max_steps=16)

    executed_calls: list[tuple[str, dict]] = []

    async def mock_execute(tool_name, session, arguments):
        executed_calls.append((tool_name, dict(arguments)))
        if tool_name == "discover_http_surface":
            session.context_data["discovered_endpoints"] = [
                "/",
                "/api/orders/{id}",
                "/api/search",
                "/api/webhook",
            ]
            session.context_data["endpoint_methods"] = {
                "/": "GET",
                "/api/orders/{id}": "GET",
                "/api/search": "GET",
                "/api/webhook": "POST",
            }
            session.context_data["interesting_parameters"] = ["id", "q", "webhook_url"]
            return Observation(
                step=session.step_count,
                tool=tool_name,
                target=session.target.base_url,
                summary="Discovered 4 endpoints.",
                key_insights=["OpenAPI routes extracted"],
                raw_data={"endpoints": session.context_data["discovered_endpoints"]},
            )

        if tool_name == "audit_frontend_assets":
            return Observation(
                step=session.step_count,
                tool=tool_name,
                target=arguments.get("path", "/"),
                summary="Scanned 2 assets; no secrets found.",
                key_insights=["Clean frontend bundles"],
                raw_data={"path": "/", "findings_suggested": []},
            )

        if tool_name == "scan_sensitive_data":
            ep = arguments.get("endpoint")
            assert ep is not None, "scan_sensitive_data must receive 'endpoint' argument, not 'path'"
            if arguments.get("probe_debug_paths"):
                return Observation(
                    step=session.step_count,
                    tool=tool_name,
                    target=ep,
                    summary="Sensitive data scan found leaked AWS key on /.env.",
                    key_insights=["EXPOSURE DETECTED on /.env: AWS Access Key ID"],
                    raw_data={
                        "endpoint": ep,
                        "paths_scanned": {"/.env": {"status_code": 200, "findings_count": 1}},
                        "findings_suggested": [
                            {
                                "title": "Sensitive Data Exposure: AWS Access Key ID on /.env",
                                "category": FindingCategory.INFORMATION_DISCLOSURE,
                                "finding_type": FindingType.SECURITY_VULNERABILITY,
                                "severity": Severity.CRITICAL,
                                "confidence": Confidence.HIGH,
                                "endpoint": "/.env",
                                "description": "Environment file /.env exposes AWS Access Key ID without authentication.",
                                "impact": "Unrestricted AWS infrastructure compromise.",
                                "remediation": "Block public access to /.env files and rotate exposed IAM keys.",
                                "causal_chain": ["GET /.env returned HTTP 200 with AKIA*** secret"],
                            }
                        ],
                        "causal_chain": ["GET /.env returned HTTP 200 with AKIA*** secret"],
                    },
                )
            return Observation(
                step=session.step_count,
                tool=tool_name,
                target=ep,
                summary=f"No secrets leaked on {ep}.",
                key_insights=[],
                raw_data={"endpoint": ep, "findings_suggested": []},
            )

        if tool_name == "audit_access_control":
            ep = arguments.get("endpoint")
            assert ep is not None and ep != "/", "audit_access_control must target specific discovered endpoint"
            return Observation(
                step=session.step_count,
                tool=tool_name,
                target=ep,
                summary=f"Access control enforced on {ep}.",
                key_insights=["401 required"],
                raw_data={"endpoint": ep, "findings_suggested": []},
            )

        if tool_name == "audit_jwt_session":
            ep = arguments.get("endpoint")
            assert ep is not None, "audit_jwt_session must receive 'endpoint'"
            return Observation(
                step=session.step_count,
                tool=tool_name,
                target=ep,
                summary=f"JWT and CORS check clean on {ep}.",
                key_insights=[],
                raw_data={"endpoint": ep, "findings_suggested": []},
            )

        if tool_name == "probe_ssrf":
            ep = arguments.get("endpoint")
            param = arguments.get("parameter_name")
            assert ep is not None, "probe_ssrf must receive 'endpoint'"
            assert param is not None, "probe_ssrf must receive 'parameter_name'"
            return Observation(
                step=session.step_count,
                tool=tool_name,
                target=ep,
                summary=f"SSRF probe clean on {ep} ({param}).",
                key_insights=[],
                raw_data={"endpoint": ep, "param_name": param, "findings_suggested": []},
            )

        if tool_name == "test_input_boundaries":
            ep = arguments.get("endpoint")
            assert ep is not None, "test_input_boundaries must receive 'endpoint'"
            return Observation(
                step=session.step_count,
                tool=tool_name,
                target=ep,
                summary=f"Boundary fuzzing safe on {ep}.",
                key_insights=[],
                raw_data={"endpoint": ep, "findings_suggested": []},
            )

        if tool_name == "record_evidence":
            tool = RecordEvidenceTool()
            return await tool.execute(session, **arguments)

        return Observation(
            step=session.step_count,
            tool=tool_name,
            target=arguments.get("path") or arguments.get("endpoint") or "/",
            summary=f"Executed {tool_name}",
            key_insights=[],
            raw_data={"status_code": 200},
        )

    controller.tools.execute_tool = mock_execute
    session = await controller.run_audit()

    assert session.status == SessionStatus.COMPLETED
    # Step 2 should NOT re-run discover_http_surface
    assert [c[0] for c in executed_calls].count("discover_http_surface") == 1
    assert session.repeated_actions_prevented == 0

    # Real finding from scan_sensitive_data must be recorded and confirmed
    assert len(session.findings) == 1
    finding = session.findings[0]
    assert finding.title == "Sensitive Data Exposure: AWS Access Key ID on /.env"
    assert finding.severity == Severity.CRITICAL
    assert finding.status == FindingStatus.CONFIRMED
    assert len(finding.evidence) == 1


@pytest.mark.asyncio
async def test_fallback_engine_does_not_fabricate_low_finding_when_target_is_clean():
    """Verifies fallback engine concludes cleanly without fabricating a generic LOW finding on secure targets."""
    target = Target(base_url="http://127.0.0.1:8088")
    model = AutonomousSecurityReasoningEngine()
    controller = AgentController(target=target, model=model, max_steps=18)

    async def mock_execute(tool_name, session, arguments):
        if tool_name == "discover_http_surface":
            session.context_data["discovered_endpoints"] = ["/", "/api/items"]
            session.context_data["endpoint_methods"] = {"/": "GET", "/api/items": "GET"}
            return Observation(
                step=session.step_count,
                tool=tool_name,
                target=session.target.base_url,
                summary="Discovered 2 endpoints.",
                raw_data={"endpoints": ["/", "/api/items"]},
            )
        if tool_name == "record_evidence":
            return await RecordEvidenceTool().execute(session, **arguments)
        return Observation(
            step=session.step_count,
            tool=tool_name,
            target=arguments.get("endpoint") or arguments.get("path") or "/",
            summary=f"{tool_name} verified safe behavior.",
            raw_data={"status_code": 200, "findings_suggested": [], "rate_limit_detected": True},
        )

    controller.tools.execute_tool = mock_execute
    session = await controller.run_audit()

    assert session.status == SessionStatus.COMPLETED
    assert len(session.findings) == 0


@pytest.mark.asyncio
async def test_record_evidence_accepts_all_security_audit_tools():
    """Verifies RecordEvidenceTool accepts findings_suggested from jwt, ssrf, graphql, and frontend tools."""
    for tool_name, endpoint in [
        ("audit_jwt_session", "/api/profile"),
        ("probe_ssrf", "/api/fetch"),
        ("audit_graphql_websocket", "/graphql"),
        ("audit_frontend_assets", "/"),
    ]:
        session = AuditSession(target=Target(base_url="http://127.0.0.1:8088"))
        session.add_observation(Observation(
            step=1,
            tool=tool_name,
            target=endpoint,
            summary=f"{tool_name} confirmed vulnerability on {endpoint}",
            raw_data={
                "endpoint": endpoint,
                "findings_suggested": [{"title": f"Verified {tool_name} issue"}],
                "causal_chain": [f"Executed {tool_name} on {endpoint}"],
            },
        ))
        obs = await RecordEvidenceTool().execute(
            session=session,
            title=f"Verified {tool_name} issue on {endpoint}",
            category="API_SECURITY",
            severity="HIGH",
            confidence="HIGH",
            endpoint=endpoint,
            description="Empirical vulnerability verified by specialized engine.",
            impact="Unauthorized access or sensitive exposure.",
            remediation="Apply targeted security control on the affected endpoint.",
        )
        assert "Confirmed and recorded finding" in obs.summary
        assert len(session.findings) == 1
        assert session.findings[0].status == FindingStatus.CONFIRMED


def test_cloud_api_model_retries_and_response_format_fallback():
    """Verifies CloudAPIModel handles 503 retry and 400 response_format rejection gracefully."""
    calls = []

    def mock_handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content.decode("utf-8"))
        calls.append(payload)
        if len(calls) == 1:
            return httpx.Response(400, json={"error": "response_format not supported"})
        if len(calls) == 2:
            return httpx.Response(503, json={"error": "service unavailable"})
        return httpx.Response(200, json={
            "choices": [{
                "message": {
                    "content": "```json\n" + json.dumps({
                        "reasoning_summary": "Auditing orders endpoint for BOLA.",
                        "next_action": "Run audit_access_control on /api/orders/{id}",
                        "tool": "audit_access_control",
                        "arguments": {"endpoint": "/api/orders/{id}", "method": "GET"},
                    }) + "\n```"
                }
            }]
        })

    model = CloudAPIModel(api_key="sk-test", model_name="custom-model", base_url="https://api.example.com/v1")
    model.client = httpx.Client(base_url="https://api.example.com/v1", transport=httpx.MockTransport(mock_handler))

    decision = model.generate_structured("Audit state", AgentDecision)
    assert len(calls) == 3
    assert "response_format" in calls[0]
    assert "response_format" not in calls[1]
    assert decision.tool == "audit_access_control"
    assert decision.arguments["endpoint"] == "/api/orders/{id}"


def test_standalone_reason_next_action_uses_valid_parameter_names():
    """Verifies standalone generate_structured uses 'endpoint' instead of broken 'path' on specialized tools."""
    engine = AutonomousSecurityReasoningEngine()
    prompt = """
AUDIT SESSION STATE:
- Step: 2 / 20
- Discovered Endpoints & Methods (2):
  POST /api/orders, GET /api/search
CURRENT ACTIVE HYPOTHESIS:
None active.
"""
    d1 = engine.generate_structured(prompt, AgentDecision)
    assert d1.tool == "audit_access_control"
    assert d1.arguments.get("endpoint") == "/api/orders"
    assert d1.arguments.get("method") == "POST"
    assert "path" not in d1.arguments

    d2 = engine.generate_structured(prompt, AgentDecision)
    assert d2.tool == "scan_sensitive_data"
    assert d2.arguments.get("endpoint") == "/api/orders"
    assert d2.arguments.get("probe_debug_paths") is True
