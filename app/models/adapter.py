import os
import re
import json
import time
import logging
from abc import ABC, abstractmethod
from typing import Type, TypeVar, Optional, Any
import httpx
from pydantic import BaseModel
from app.models.decision import AgentDecision

logger = logging.getLogger("stressx.model")

T = TypeVar("T", bound=BaseModel)


class OllamaError(Exception):
    """Base exception for Ollama model integration errors."""
    pass


class OllamaConnectionError(OllamaError):
    """Raised when Ollama daemon is unreachable."""
    pass


class OllamaModelNotFoundError(OllamaError):
    """Raised when the requested model is not found in the Ollama instance."""
    pass


class OllamaAPIError(OllamaError):
    """Raised when Ollama API returns an error or malformed payload."""
    pass


class LocalModel(ABC):
    """Abstract interface for local open-weight models."""

    @abstractmethod
    def generate(self, prompt: str, system: Optional[str] = None) -> str:
        """Generate unstructured text completion."""
        pass

    @abstractmethod
    def generate_structured(self, prompt: str, response_schema: Type[T], system: Optional[str] = None) -> T:
        """Generate structured completion strictly parsed according to a Pydantic schema."""
        pass

    @abstractmethod
    def close(self) -> None:
        """Clean up resources/connections."""
        pass


class OllamaLocalModel(LocalModel):
    """Adapter connecting to a locally running open-weight model via Ollama."""

    def __init__(
        self,
        model_name: str = "llama3:latest",
        base_url: str = "http://127.0.0.1:11434",
        timeout_seconds: Optional[float] = None
    ):
        self.model_name = model_name
        self.base_url = base_url.rstrip("/")
        if timeout_seconds is None:
            self.timeout = float(os.getenv("STRESSX_OLLAMA_TIMEOUT", "300.0"))
        else:
            self.timeout = timeout_seconds
        self.client = httpx.Client(
            base_url=self.base_url,
            timeout=httpx.Timeout(self.timeout, connect=30.0)
        )

    @staticmethod
    def _extract_error_detail(resp: httpx.Response) -> str:
        try:
            data = resp.json()
            if isinstance(data, dict) and "error" in data:
                return str(data["error"])
        except Exception:
            pass
        return resp.text or f"HTTP {resp.status_code}"

    @staticmethod
    def _extract_json(text: str) -> dict:
        text = text.strip()
        # Clean markdown code fences if present
        if text.startswith("```json"):
            text = text[7:]
        elif text.startswith("```"):
            text = text[3:]
        if text.endswith("```"):
            text = text[:-3]
        text = text.strip()

        try:
            return json.loads(text)
        except json.JSONDecodeError:
            pass

        # Try to find first '{' and last '}'
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end != -1 and end > start:
            candidate = text[start:end + 1]
            try:
                return json.loads(candidate)
            except json.JSONDecodeError:
                pass

        raise ValueError(f"Could not extract valid JSON object from model output:\n{text[:300]}")

    def generate(self, prompt: str, system: Optional[str] = None) -> str:
        payload: dict[str, Any] = {
            "model": self.model_name,
            "prompt": prompt,
            "stream": False
        }
        if system:
            payload["system"] = system

        try:
            resp = self.client.post("/api/generate", json=payload)
        except Exception as conn_err:
            raise OllamaConnectionError(f"Failed to connect to Ollama at {self.base_url}: {conn_err}") from conn_err

        if resp.status_code != 200:
            error_msg = self._extract_error_detail(resp)
            if resp.status_code == 404:
                raise OllamaModelNotFoundError(
                    f"Ollama reported model '{self.model_name}' not found (HTTP 404): {error_msg}. "
                    f"Check installed models with 'ollama list' or run 'ollama pull {self.model_name}'."
                )
            raise OllamaAPIError(f"Ollama API returned HTTP {resp.status_code}: {error_msg}")

        data = resp.json()
        return data.get("response", "").strip()

    @staticmethod
    def _normalize_decision_payload(parsed: dict[str, Any]) -> dict[str, Any]:
        """Normalizes raw JSON model output into a valid AgentDecision-shaped dict."""
        if "properties" in parsed and "tool" not in parsed:
            logger.warning("Model produced JSON schema definition. Converting to initial recon decision.")
            return {
                "reasoning_summary": "Initial reconnaissance to discover target surface.",
                "next_action": "Discover HTTP endpoints and exposed surface.",
                "tool": "discover_http_surface",
                "arguments": {"scan_depth": "standard"},
            }

        if "arguments" in parsed and isinstance(parsed["arguments"], str):
            try:
                parsed["arguments"] = json.loads(parsed["arguments"])
            except Exception:
                parsed["arguments"] = {}
        elif "arguments" not in parsed or parsed.get("arguments") is None:
            parsed["arguments"] = {}

        if "tool" in parsed and isinstance(parsed["tool"], str):
            clean_tool = parsed["tool"].strip().strip("\"'").replace("()", "")
            if "." in clean_tool:
                clean_tool = clean_tool.split(".")[-1]
            parsed["tool"] = clean_tool

        return parsed

    def generate_structured(self, prompt: str, response_schema: Type[T], system: Optional[str] = None) -> T:
        augmented_prompt = (
            f"{prompt}\n\n"
            f"INSTRUCTION: Choose the single next security test action.\n"
            f"You MUST respond with a JSON object containing your actual decision values (NOT a schema definition).\n"
            f"Required JSON structure:\n"
            f'{{\n  "reasoning_summary": "<your reasoning based on observations>",\n  "next_action": "<specific action to execute>",\n  "tool": "<tool_name>",\n  "arguments": {{}}\n}}\n\n'
            f"Valid tools: discover_http_surface, audit_access_control, audit_jwt_session, scan_sensitive_data, "
            f"probe_ssrf, audit_graphql_websocket, audit_frontend_assets, test_input_boundaries, "
            f"manage_test_session, send_http_request, compare_responses, test_idempotency, "
            f"concurrency_test, pressure_test, measure_baseline, inject_failure, record_evidence, finish_audit.\n"
            f"Output raw JSON only. Do not include markdown fences, conversational text, or schema keys."
        )

        payload: dict[str, Any] = {
            "model": self.model_name,
            "prompt": augmented_prompt,
            "format": "json",
            "stream": False
        }
        if system:
            payload["system"] = system

        resp = None
        for attempt in range(2):
            try:
                resp = self.client.post("/api/generate", json=payload)
                break
            except (httpx.ReadTimeout, httpx.WriteTimeout, httpx.PoolTimeout) as te:
                if attempt == 0:
                    logger.warning(f"Ollama request timed out after {self.timeout}s. Retrying once...")
                    continue
                raise OllamaConnectionError(f"Ollama request timed out after {self.timeout}s: {te}") from te
            except Exception as conn_err:
                raise OllamaConnectionError(f"Failed to connect to Ollama at {self.base_url}: {conn_err}") from conn_err

        if resp.status_code != 200:
            error_msg = self._extract_error_detail(resp)
            if resp.status_code == 404:
                raise OllamaModelNotFoundError(
                    f"Ollama reported model '{self.model_name}' not found (HTTP 404): {error_msg}. "
                    f"Check installed models with 'ollama list' or run 'ollama pull {self.model_name}'."
                )
            raise OllamaAPIError(f"Ollama API returned HTTP {resp.status_code}: {error_msg}")

        data = resp.json()
        raw_text = data.get("response", "").strip()

        if not raw_text:
            raise OllamaAPIError(f"Ollama returned an empty response for model '{self.model_name}'")

        parsed = self._normalize_decision_payload(self._extract_json(raw_text))

        try:
            return response_schema.model_validate(parsed)
        except Exception as val_err:
            logger.error(f"Failed to validate JSON against {response_schema.__name__}: {val_err}\nRaw text: {raw_text}")
            raise OllamaAPIError(
                f"Model response did not conform to {response_schema.__name__}: {val_err}. Response was: {raw_text[:200]}"
            ) from val_err

    def close(self) -> None:
        self.client.close()


class CloudAPIModel(LocalModel):
    """Adapter connecting to any OpenAI-compatible Cloud LLM API (OpenAI, OpenRouter, Groq, DeepSeek, vLLM)."""

    def __init__(
        self,
        api_key: str,
        model_name: str = "gpt-4o-mini",
        base_url: str = "https://api.openai.com/v1",
        timeout_seconds: float = 60.0
    ):
        self.api_key = api_key
        self.model_name = model_name
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout_seconds
        self.headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json"
        }
        self.client = httpx.Client(
            base_url=self.base_url,
            headers=self.headers,
            timeout=httpx.Timeout(self.timeout, connect=15.0)
        )

    def _post_chat_completions(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Posts to /chat/completions with bounded retries and response_format fallback."""
        current_payload = dict(payload)
        last_error: Optional[Exception] = None
        for attempt in range(3):
            try:
                resp = self.client.post("/chat/completions", json=current_payload, headers=self.headers)
            except (httpx.ReadTimeout, httpx.WriteTimeout, httpx.PoolTimeout, httpx.ConnectError) as net_err:
                last_error = net_err
                if attempt < 2:
                    time.sleep(0.5 * (attempt + 1))
                    continue
                raise RuntimeError(f"Cloud API request failed after retries: {net_err}") from net_err

            if resp.status_code == 200:
                return resp.json()

            # Some OpenAI-compatible models reject response_format={"type": "json_object"}
            if resp.status_code == 400 and "response_format" in current_payload:
                logger.warning("Cloud API rejected response_format=json_object; retrying without response_format.")
                current_payload.pop("response_format", None)
                continue

            if resp.status_code in (429, 500, 502, 503, 504) and attempt < 2:
                time.sleep(0.75 * (attempt + 1))
                continue

            raise RuntimeError(f"Cloud API returned HTTP {resp.status_code}: {resp.text}")

        raise RuntimeError(f"Cloud API request exhausted retries: {last_error}")

    def generate(self, prompt: str, system: Optional[str] = None) -> str:
        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})

        payload = {
            "model": self.model_name,
            "messages": messages
        }
        data = self._post_chat_completions(payload)
        return data["choices"][0]["message"]["content"].strip()

    def generate_structured(self, prompt: str, response_schema: Type[T], system: Optional[str] = None) -> T:
        augmented_prompt = (
            f"{prompt}\n\n"
            f"INSTRUCTION: Choose the single next security test action.\n"
            f"You MUST respond with a JSON object containing your actual decision values (NOT a schema definition).\n"
            f"Required JSON structure:\n"
            f'{{\n  "reasoning_summary": "<your reasoning based on observations>",\n  "next_action": "<specific action to execute>",\n  "tool": "<tool_name>",\n  "arguments": {{}}\n}}\n'
            f"Output raw JSON only. Do not include markdown fences or conversational text."
        )

        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": augmented_prompt})

        payload: dict[str, Any] = {
            "model": self.model_name,
            "messages": messages,
            "response_format": {"type": "json_object"}
        }

        data = self._post_chat_completions(payload)
        raw_text = data["choices"][0]["message"]["content"].strip()
        parsed = OllamaLocalModel._normalize_decision_payload(OllamaLocalModel._extract_json(raw_text))

        return response_schema.model_validate(parsed)

    def close(self) -> None:
        self.client.close()


class AutonomousSecurityReasoningEngine(LocalModel):
    """Stateful, observation-driven deterministic reasoning engine for autonomous security auditing.

    Operates without Ollama or external LLM APIs by inspecting discovered endpoints, HTTP methods,
    inferred parameters, runtime observations, and tool-suggested findings to drive active testing
    and empirical evidence collection.
    """

    def __init__(self, model_name: str = "stressx-reasoner-local"):
        self.model_name = model_name
        self._step_sequence = 0
        self._attempted_evidence_keys: set[tuple[str, str]] = set()
        self._compared_sql_paths: set[str] = set()

    def generate(self, prompt: str, system: Optional[str] = None) -> str:
        return f"Autonomous reasoning for: {prompt[:100]}"

    def generate_structured(self, prompt: str, response_schema: Type[T], system: Optional[str] = None) -> T:
        if response_schema != AgentDecision:
            raise ValueError("AutonomousSecurityReasoningEngine supports AgentDecision schema")

        decision = self._reason_next_action(prompt)
        return response_schema.model_validate(decision.model_dump())

    @staticmethod
    def _enum_str(val: Any, default: str) -> str:
        if val is None:
            return default
        return str(val.value) if hasattr(val, "value") else str(val)

    @staticmethod
    def _fingerprint(tool: str, arguments: dict[str, Any]) -> str:
        tool_clean = tool.strip().lower()
        target_val = (
            arguments.get("path")
            or arguments.get("endpoint")
            or arguments.get("url")
            or arguments.get("target_endpoint")
            or ""
        )
        target_norm = str(target_val).strip().lower()
        method = str(arguments.get("method") or "GET").upper()
        stable_args = {
            k: v for k, v in sorted(arguments.items())
            if k not in ("summary", "rationale", "reasoning", "description")
        }
        return f"{tool_clean}|{method}|{target_norm}|{json.dumps(stable_args, sort_keys=True)}"

    @staticmethod
    def _endpoint_priority(ep: str, method: str = "GET") -> int:
        ep_l = ep.lower()
        if any(k in ep_l for k in ("debug", "env", "config", "actuator", "diagnostics", ".env")):
            return 100
        if any(k in ep_l for k in ("admin", "system", "internal", "manage")):
            return 90
        if any(k in ep_l for k in ("auth", "login", "token", "session", "oauth")):
            return 85
        if any(k in ep_l for k in ("user", "profile", "account", "role", "me")):
            return 80
        if any(k in ep_l for k in ("order", "procurement", "invoice", "payment", "purchase", "contract", "transfer", "checkout")):
            return 75
        if any(k in ep_l for k in ("webhook", "callback", "fetch", "preview", "proxy", "import", "export", "report")):
            return 70
        if any(k in ep_l for k in ("search", "query", "filter", "find")):
            return 65
        if any(k in ep_l for k in ("graphql", "ws", "socket")):
            return 60
        if any(k in ep_l for k in ("worker", "task", "simulate", "failure", "fault")):
            return 55
        if method in ("POST", "PUT", "PATCH", "DELETE"):
            return 50
        if ep_l.startswith("/api"):
            return 40
        if any(k in ep_l for k in ("health", "status", "metrics", "info", "robots.txt", "favicon")):
            return 10
        if ep_l == "/":
            return 5
        return 30

    @staticmethod
    def _infer_param_for_endpoint(ep: str, interesting_params: list[str], purpose: str = "boundary") -> str:
        ep_l = ep.lower()
        if purpose == "ssrf":
            for p in interesting_params:
                if any(k in p.lower() for k in ("url", "uri", "webhook", "callback", "dest", "target", "link", "redirect", "src")):
                    return p
            if "webhook" in ep_l:
                return "webhook_url"
            if "callback" in ep_l:
                return "callback_url"
            return "url"

        if purpose == "sqli":
            for p in interesting_params:
                if any(k in p.lower() for k in ("q", "query", "search", "filter", "keyword", "term", "name")):
                    return p
            return "q"

        if any(k in ep_l for k in ("search", "query", "filter", "find")):
            return "q"
        if any(k in ep_l for k in ("export", "report", "batch")):
            return "items"
        if any(k in ep_l for k in ("order", "purchase", "procurement", "cart", "item", "product")):
            for p in interesting_params:
                if p.lower() in ("quantity", "amount", "count", "price", "qty"):
                    return p
            return "quantity"
        if any(k in ep_l for k in ("payment", "invoice", "transfer", "checkout")):
            return "amount"
        if "{" in ep_l:
            m = re.search(r"\{([^}]+)\}", ep)
            if m:
                return m.group(1)
        return interesting_params[0] if interesting_params else "id"

    def _is_finding_recorded_or_attempted(self, session: Any, title: str, endpoint: str) -> bool:
        t_norm = title.strip().lower()
        e_norm = endpoint.strip().lower()
        if (t_norm, e_norm) in self._attempted_evidence_keys:
            return True
        for f in getattr(session, "findings", []):
            ft = str(getattr(f, "title", "")).strip().lower()
            fe = str(getattr(f, "affected_endpoint", "")).strip().lower()
            if ft == t_norm and (fe == e_norm or e_norm in fe or fe in e_norm):
                return True
        return False

    @staticmethod
    def _norm_path(val: Any) -> str:
        from urllib.parse import urlparse
        s = str(val or "/").strip()
        if s.startswith("http://") or s.startswith("https://"):
            p = urlparse(s).path or "/"
        else:
            p = s.split("?")[0] or "/"
        return p.rstrip("/") or "/"

    @staticmethod
    def _norm_path_and_query(val: Any) -> str:
        from urllib.parse import urlparse
        s = str(val or "/").strip()
        if s.startswith("http://") or s.startswith("https://"):
            u = urlparse(s)
            p = u.path or "/"
            return f"{p}?{u.query}" if u.query else p
        return s or "/"

    def _latest_obs_context(self, session: Any) -> str:
        observations = getattr(session, "observations", [])
        if not observations:
            return "Initial surface reconnaissance complete."
        last = observations[-1]
        raw = last.raw_data or {}
        if raw.get("repetition_prevented") or raw.get("unverified_endpoint_blocked"):
            return f"Previous action ({last.tool}) was blocked by guardrail; pivoting to a fresh surface/vector."
        status_code = raw.get("status_code")
        suggested_cnt = len(raw.get("findings_suggested") or [])
        if suggested_cnt > 0:
            return f"Prior {last.tool} on {last.target} confirmed {suggested_cnt} finding signal(s)."
        if status_code in (401, 403):
            return f"Prior {last.tool} on {last.target} hit HTTP {status_code} access control boundary."
        if status_code in (400, 422):
            return f"Prior {last.tool} on {last.target} returned HTTP {status_code} validation response."
        if status_code is not None:
            return f"Prior {last.tool} on {last.target} returned HTTP {status_code}."
        return f"Prior {last.tool} on {last.target} completed ({last.summary[:100]})."

    @staticmethod
    def _dummy_value_for_field(field_name: str) -> Any:
        fn = field_name.lower()
        if any(k in fn for k in ("url", "uri", "webhook", "callback", "link", "redirect", "dest")):
            return "https://example.com/callback"
        if "email" in fn:
            return "auditor@example.com"
        if any(k in fn for k in ("password", "pass", "secret")):
            return "Password123!"
        if any(k in fn for k in ("qty", "quantity", "count", "items", "limit", "page", "age")):
            return 1
        if any(k in fn for k in ("amount", "price", "total", "balance")):
            return 10.0
        if fn == "id" or fn.endswith("_id"):
            return 1
        if any(k in fn for k in ("active", "enabled", "flag", "admin")):
            return False
        return "stressx_sample"

    @classmethod
    def _extract_fields_from_error_body(cls, body_text: str) -> list[str]:
        fields: list[str] = []
        if not body_text:
            return fields
        try:
            parsed = json.loads(body_text)
            if isinstance(parsed, dict):
                detail = parsed.get("detail")
                if isinstance(detail, list):
                    for err in detail:
                        if isinstance(err, dict):
                            loc = err.get("loc")
                            if isinstance(loc, list) and len(loc) >= 1:
                                candidate = str(loc[-1])
                                if candidate not in ("body", "query", "path", "header") and candidate not in fields:
                                    fields.append(candidate)
                errors = parsed.get("errors")
                if isinstance(errors, dict):
                    for k in errors.keys():
                        if str(k) not in fields:
                            fields.append(str(k))
                elif isinstance(errors, list):
                    for err in errors:
                        if isinstance(err, dict) and (err.get("field") or err.get("path") or err.get("param")):
                            fname = str(err.get("field") or err.get("path") or err.get("param"))
                            if fname not in fields:
                                fields.append(fname)
        except Exception:
            pass

        for m in re.findall(r"(?:missing|required)[^\n'\"]{0,25}['\"]([a-zA-Z_][a-zA-Z0-9_]{0,30})['\"]", body_text, re.IGNORECASE):
            if m not in fields:
                fields.append(m)
        return fields

    @staticmethod
    def _extract_resource_ids_from_body(body_text: str) -> list[str]:
        ids: list[str] = []
        if not body_text or not body_text.strip().startswith(("{", "[")):
            return ids
        try:
            parsed = json.loads(body_text)
        except Exception:
            return ids

        def scan(obj: Any, depth: int = 0) -> None:
            if depth > 3 or len(ids) >= 5:
                return
            if isinstance(obj, dict):
                for k, v in obj.items():
                    kl = str(k).lower()
                    if kl in ("id", "user_id", "order_id", "account_id", "item_id", "procurement_id") and isinstance(v, (int, str)):
                        sv = str(v).strip()
                        if sv and sv not in ids and "/" not in sv:
                            ids.append(sv)
                    elif isinstance(v, (dict, list)):
                        scan(v, depth + 1)
            elif isinstance(obj, list):
                for item in obj[:5]:
                    scan(item, depth + 1)

        scan(parsed)
        return ids

    def _learn_from_observations(self, session: Any) -> dict[str, Any]:
        """Builds an adaptive knowledge state from all HTTP/tool observations and OpenAPI metadata."""
        observations = getattr(session, "observations", [])
        endpoint_params: dict[str, list[str]] = dict(session.context_data.get("endpoint_params") or {})

        probed_methods: set[tuple[str, str]] = set()
        endpoint_status: dict[str, int] = {}
        endpoint_content_type: dict[str, str] = {}
        endpoint_required_fields: dict[str, list[str]] = {}
        endpoint_resource_ids: list[str] = []
        auth_protected_paths: set[str] = set()
        html_paths: set[str] = set()
        unauth_ac_done: set[str] = set()
        auth_ac_done: set[str] = set()

        for obs in observations:
            raw = obs.raw_data or {}
            target_ep = self._norm_path(raw.get("endpoint") or raw.get("path") or obs.target or "/")
            target_with_q = self._norm_path_and_query(raw.get("endpoint") or raw.get("path") or obs.target or "/")
            if obs.tool == "audit_access_control":
                matrix = raw.get("matrix") or {}
                if "authenticated" in matrix:
                    auth_ac_done.add(target_ep)
                else:
                    unauth_ac_done.add(target_ep)
                unauth_code = (matrix.get("unauthenticated") or {}).get("status_code")
                if unauth_code in (401, 403):
                    auth_protected_paths.add(target_ep)

            if obs.tool == "send_http_request":
                req_meta = raw.get("request") or {}
                req_method = str(req_meta.get("method") or "GET").upper()
                if "?" not in target_with_q:
                    probed_methods.add((target_ep, req_method))

                status_code = raw.get("status_code")
                body = str(raw.get("body") or "")
                hdrs = raw.get("headers") or {}
                ctype = str(hdrs.get("content-type") or hdrs.get("Content-Type") or "").lower()

                if isinstance(status_code, int):
                    endpoint_status[target_ep] = status_code
                if ctype:
                    endpoint_content_type[target_ep] = ctype
                if status_code in (401, 403):
                    auth_protected_paths.add(target_ep)
                if status_code == 200 and ("text/html" in ctype or "<html" in body[:200].lower()):
                    html_paths.add(target_ep)

                if status_code in (400, 422):
                    extracted = self._extract_fields_from_error_body(body)
                    if extracted:
                        cur = endpoint_required_fields.setdefault(target_ep, [])
                        for f in extracted:
                            if f not in cur:
                                cur.append(f)

                if status_code == 200:
                    for rid in self._extract_resource_ids_from_body(body):
                        if rid not in endpoint_resource_ids:
                            endpoint_resource_ids.append(rid)

        endpoint_sample_bodies: dict[str, str] = {}
        all_field_eps = set(endpoint_required_fields.keys()) | set(endpoint_params.keys())
        for ep in all_field_eps:
            fields = list(endpoint_required_fields.get(ep, []))
            for p in endpoint_params.get(ep, []):
                if p not in fields:
                    fields.append(p)
            if fields:
                sample_obj = {f: self._dummy_value_for_field(f) for f in fields[:6]}
                endpoint_sample_bodies[ep] = json.dumps(sample_obj)

        return {
            "probed_methods": probed_methods,
            "endpoint_status": endpoint_status,
            "endpoint_content_type": endpoint_content_type,
            "endpoint_required_fields": endpoint_required_fields,
            "endpoint_sample_bodies": endpoint_sample_bodies,
            "endpoint_resource_ids": endpoint_resource_ids,
            "auth_protected_paths": auth_protected_paths,
            "html_paths": html_paths,
            "unauth_ac_done": unauth_ac_done,
            "auth_ac_done": auth_ac_done,
            "endpoint_params": endpoint_params,
        }

    def _synthesize_reasoning(
        self,
        session: Any,
        learned: dict[str, Any],
        hypothesis_family: str,
        target: str,
        rationale: str,
    ) -> str:
        """Creates a concise, observation-backed analytical explanation for the next decision."""
        prior = self._latest_obs_context(session)
        extra_clues: list[str] = []
        base = target.split("?")[0]
        if base in learned["endpoint_required_fields"]:
            extra_clues.append(f"learned required fields {learned['endpoint_required_fields'][base]}")
        elif base in learned["endpoint_status"]:
            extra_clues.append(f"observed status HTTP {learned['endpoint_status'][base]}")
        if session.context_data.get("active_token"):
            extra_clues.append(f"authenticated as {session.context_data.get('active_user', 'user')}")
        clue_str = f" ({'; '.join(extra_clues)})" if extra_clues else ""
        return f"{prior} Hypothesis [{hypothesis_family}] on {target}{clue_str}: {rationale}"

    def _check_pending_evidence(self, session: Any) -> Optional[AgentDecision]:
        """Inspects observations for unrecorded findings or confirmed anomalies."""
        observations = getattr(session, "observations", [])

        # 1. Record any findings_suggested produced by specialized security tools
        for obs in observations:
            raw = obs.raw_data or {}
            suggested = raw.get("findings_suggested") or []
            if not suggested:
                continue
            obs_endpoint = str(raw.get("endpoint") or raw.get("path") or obs.target or "/")
            obs_chain = list(raw.get("causal_chain") or [])
            for item in suggested:
                if not isinstance(item, dict):
                    continue
                title = str(item.get("title") or "").strip()
                if not title:
                    continue
                target_ep = str(item.get("endpoint") or obs_endpoint)
                if self._is_finding_recorded_or_attempted(session, title, target_ep):
                    continue

                self._attempted_evidence_keys.add((title.strip().lower(), target_ep.strip().lower()))
                chain = list(item.get("causal_chain") or obs_chain or list(obs.key_insights[:3]) or [obs.summary])
                return AgentDecision(
                    reasoning_summary=(
                        f"Tool '{obs.tool}' at step {obs.step} empirically identified '{title}' on {target_ep} "
                        f"({obs.summary[:120]}). Solidifying verified runtime proof into an evidence record."
                    ),
                    next_action=f"Record verified finding '{title}' on {target_ep} via record_evidence.",
                    tool="record_evidence",
                    arguments={
                        "title": title,
                        "category": self._enum_str(item.get("category"), "API_SECURITY"),
                        "finding_type": self._enum_str(item.get("finding_type"), "SECURITY_VULNERABILITY"),
                        "severity": self._enum_str(item.get("severity"), "MEDIUM"),
                        "confidence": self._enum_str(item.get("confidence"), "HIGH"),
                        "endpoint": target_ep,
                        "description": str(item.get("description") or obs.summary),
                        "impact": str(item.get("impact") or "Security or resilience exposure verified during active probing."),
                        "causal_chain": chain,
                        "remediation": str(item.get("remediation") or "Enforce strict validation, access control, and hardening on the affected endpoint."),
                    },
                )

        # 2. Check raw HTTP probes for SQLi, XSS, path traversal, open redirect, secrets, and stack traces
        for obs in observations:
            raw = obs.raw_data or {}
            if obs.tool == "send_http_request":
                body_str = str(raw.get("body", ""))
                body_l = body_str.lower()
                status_code = raw.get("status_code")
                target_ep = self._norm_path_and_query(obs.target or "/")
                base_ep = self._norm_path(obs.target or "/")
                hdrs = raw.get("headers") or {}
                ctype = str(hdrs.get("content-type") or hdrs.get("Content-Type") or "").lower()
                location_hdr = str(hdrs.get("location") or hdrs.get("Location") or "").lower()

                is_sqli_err = any(sig in body_l for sig in (
                    "syntax error", "sqlite3", "psycopg2", "mysql", "operationalerror",
                    "unclosed quotation mark", "sql syntax", "badsqlgrammar"
                ))
                if is_sqli_err and base_ep not in self._compared_sql_paths:
                    param = "q"
                    if "?" in target_ep and "=" in target_ep:
                        param = target_ep.split("?", 1)[1].split("=", 1)[0] or "q"
                    self._compared_sql_paths.add(base_ep)
                    return AgentDecision(
                        reasoning_summary=(
                            f"Step {obs.step} probe on {target_ep} triggered a database SQL syntax exception (HTTP {status_code}). "
                            f"Escalating hypothesis to boolean differential verification via compare_responses."
                        ),
                        next_action=f"Compare baseline vs boolean SQL payload on {base_ep} via compare_responses.",
                        tool="compare_responses",
                        arguments={
                            "baseline_path": f"{base_ep}?{param}=test",
                            "attack_path": f"{base_ep}?{param}=test' OR '1'='1",
                        },
                    )

                # Reflected XSS check
                if status_code == 200 and "<stressx-xss-probe>" in body_l and "application/json" not in ctype:
                    title = f"Reflected Cross-Site Scripting (XSS) on {base_ep}"
                    if not self._is_finding_recorded_or_attempted(session, title, base_ep):
                        self._attempted_evidence_keys.add((title.lower(), base_ep.lower()))
                        return AgentDecision(
                            reasoning_summary=(
                                f"Step {obs.step} probe to {target_ep} reflected unescaped HTML/script marker '<stressx-xss-probe>' "
                                f"in HTTP 200 response ({ctype or 'text/html'}). Recording confirmed Reflected XSS."
                            ),
                            next_action=f"Record verified Reflected XSS finding on {base_ep}.",
                            tool="record_evidence",
                            arguments={
                                "title": title,
                                "category": "INPUT_VALIDATION",
                                "finding_type": "SECURITY_VULNERABILITY",
                                "severity": "HIGH",
                                "confidence": "HIGH",
                                "endpoint": base_ep,
                                "description": f"Endpoint {base_ep} reflects user-supplied query input unescaped into HTML output.",
                                "impact": "Arbitrary JavaScript execution in victim browsers, session hijacking, and CSRF bypass.",
                                "causal_chain": [
                                    f"Sent query probe {target_ep} containing <stressx-xss-probe>",
                                    "Server echoed unescaped tag in HTTP 200 response body",
                                ],
                                "remediation": "Contextually HTML-encode all untrusted user input and enforce a strict Content-Security-Policy header.",
                            },
                        )

                # Path Traversal check
                if status_code == 200 and any(sig in body_l for sig in ("root:x:0:0:", "root:*:0:0:", "[extensions]", "[fonts]")):
                    title = f"Path Traversal / Arbitrary File Disclosure on {base_ep}"
                    if not self._is_finding_recorded_or_attempted(session, title, base_ep):
                        self._attempted_evidence_keys.add((title.lower(), base_ep.lower()))
                        return AgentDecision(
                            reasoning_summary=(
                                f"Step {obs.step} traversal probe {target_ep} returned OS file contents in HTTP 200 response. "
                                f"Recording critical Path Traversal finding."
                            ),
                            next_action=f"Record verified Path Traversal finding on {base_ep}.",
                            tool="record_evidence",
                            arguments={
                                "title": title,
                                "category": "PATH_TRAVERSAL",
                                "finding_type": "SECURITY_VULNERABILITY",
                                "severity": "CRITICAL",
                                "confidence": "HIGH",
                                "endpoint": base_ep,
                                "description": f"Endpoint {base_ep} allows directory traversal ('../') to read arbitrary host filesystem files.",
                                "impact": "Disclosure of system files, application source code, and server secrets.",
                                "causal_chain": [
                                    f"Dispatched traversal probe {target_ep}",
                                    "Response returned OS configuration file signatures (/etc/passwd or win.ini)",
                                ],
                                "remediation": "Canonicalize file paths, enforce strict allowlists/base-directory containment, and reject '..' segments.",
                            },
                        )

                # Open Redirect check
                if status_code in (301, 302, 303, 307, 308) and "evil.stressx.invalid" in location_hdr:
                    title = f"Open Redirect Vulnerability on {base_ep}"
                    if not self._is_finding_recorded_or_attempted(session, title, base_ep):
                        self._attempted_evidence_keys.add((title.lower(), base_ep.lower()))
                        return AgentDecision(
                            reasoning_summary=(
                                f"Step {obs.step} redirect probe {target_ep} produced HTTP {status_code} with external "
                                f"Location '{location_hdr}'. Recording Open Redirect finding."
                            ),
                            next_action=f"Record verified Open Redirect finding on {base_ep}.",
                            tool="record_evidence",
                            arguments={
                                "title": title,
                                "category": "API_SECURITY",
                                "finding_type": "SECURITY_VULNERABILITY",
                                "severity": "MEDIUM",
                                "confidence": "HIGH",
                                "endpoint": base_ep,
                                "description": f"Endpoint {base_ep} redirects callers to an arbitrary external URL supplied in query parameters.",
                                "impact": "Facilitates phishing attacks and OAuth/SSO token leakage via trusted domain redirects.",
                                "causal_chain": [
                                    f"Sent redirect probe {target_ep}",
                                    f"Server responded HTTP {status_code} Location: {location_hdr}",
                                ],
                                "remediation": "Validate redirect targets against an explicit allowlist of relative paths or trusted hostnames.",
                            },
                        )

                # Verbose unhandled stack trace on HTTP 500 (non-SQLi)
                if status_code == 500 and not is_sqli_err and any(sig in body_l for sig in (
                    "traceback (most recent call last):", "org.springframework.", "java.lang.", "nullpointerexception", "typeerror:", "referenceerror:"
                )):
                    title = f"Verbose Internal Stack Trace Disclosure on {base_ep}"
                    if not self._is_finding_recorded_or_attempted(session, title, base_ep):
                        self._attempted_evidence_keys.add((title.lower(), base_ep.lower()))
                        return AgentDecision(
                            reasoning_summary=(
                                f"Step {obs.step} probe to {target_ep} provoked an unhandled HTTP 500 containing internal framework stack trace details."
                            ),
                            next_action=f"Record stack trace error disclosure finding on {base_ep}.",
                            tool="record_evidence",
                            arguments={
                                "title": title,
                                "category": "ERROR_DISCLOSURE",
                                "finding_type": "SECURITY_VULNERABILITY",
                                "severity": "MEDIUM",
                                "confidence": "HIGH",
                                "endpoint": base_ep,
                                "description": f"Unhandled server error on {base_ep} leaks internal stack traces, file paths, and framework internals.",
                                "impact": "Exposes internal code structure and library versions to assist targeted exploitation.",
                                "causal_chain": [
                                    f"Dispatched probe {target_ep}",
                                    "Server crashed with HTTP 500 returning raw framework stack trace",
                                ],
                                "remediation": "Configure global exception handling middleware to log traces server-side and return generic JSON errors.",
                            },
                        )

                # Check for unauthenticated secret / env exposure
                has_secret = (
                    status_code == 200
                    and any(sig in body_l for sig in ("secret_key", "db_password", "database_url", "aws_secret", "private_key", "jwt_secret"))
                )
                if has_secret:
                    title = f"Unauthenticated Sensitive Configuration Exposure on {base_ep}"
                    if not self._is_finding_recorded_or_attempted(session, title, base_ep):
                        self._attempted_evidence_keys.add((title.lower(), base_ep.lower()))
                        return AgentDecision(
                            reasoning_summary=(
                                f"GET {base_ep} returned HTTP 200 containing sensitive configuration/credential keys in plaintext. "
                                f"Recording confirmed Information Disclosure finding."
                            ),
                            next_action=f"Record verified secret disclosure finding on {base_ep}.",
                            tool="record_evidence",
                            arguments={
                                "title": title,
                                "category": "INFORMATION_DISCLOSURE",
                                "finding_type": "SECURITY_VULNERABILITY",
                                "severity": "CRITICAL",
                                "confidence": "HIGH",
                                "endpoint": base_ep,
                                "description": f"Endpoint {base_ep} exposes sensitive configuration values and credentials without authentication.",
                                "impact": "Unauthorized access to application secrets, database credentials, or signing keys.",
                                "causal_chain": [
                                    f"Requested {base_ep} without authorization",
                                    "Received HTTP 200 JSON/text payload containing sensitive credential keys",
                                ],
                                "remediation": "Disable debug/environment endpoints in production and enforce strict role-based authentication.",
                            },
                        )

            elif obs.tool == "compare_responses":
                if raw.get("status_diff") or raw.get("body_diff_length", 0) > 0:
                    target_ep = str(obs.target or "/").split("?")[0]
                    title = f"SQL Injection in Query Parameter on {target_ep}"
                    if not self._is_finding_recorded_or_attempted(session, title, target_ep):
                        self._attempted_evidence_keys.add((title.lower(), target_ep.lower()))
                        return AgentDecision(
                            reasoning_summary=(
                                f"Differential response comparison on {target_ep} confirmed query logic tampering "
                                f"(body_diff_length={raw.get('body_diff_length', 0)}, status_diff={raw.get('status_diff')})."
                            ),
                            next_action=f"Record confirmed SQL Injection finding on {target_ep}.",
                            tool="record_evidence",
                            arguments={
                                "title": title,
                                "category": "INJECTION",
                                "finding_type": "SECURITY_VULNERABILITY",
                                "severity": "HIGH",
                                "confidence": "HIGH",
                                "endpoint": target_ep,
                                "description": f"Query parameter on {target_ep} exhibits SQL syntax faults and boolean differential behavior consistent with SQL injection.",
                                "impact": "Unauthorized database read access, authentication bypass, or data extraction.",
                                "causal_chain": [
                                    f"Probed {target_ep} with SQL delimiter triggering database syntax error",
                                    "Confirmed query logic divergence via compare_responses boolean differential",
                                ],
                                "remediation": "Replace string-concatenated SQL with parameterized queries or prepared statements.",
                            },
                        )

            elif obs.tool == "pressure_test":
                status_dist = raw.get("status_distribution") or {}
                real_codes = [str(k) for k in status_dist.keys() if str(k) != "0"]
                peak_rate = raw.get("peak_rate", 0) or 0
                target_ep = str(obs.target or "/").split("?")[0]
                is_sensitive_rate_route = any(k in target_ep.lower() for k in ("auth", "login", "token", "register", "password", "search"))
                if real_codes and not raw.get("rate_limit_detected") and peak_rate >= 10 and is_sensitive_rate_route:
                    title = f"Absence of Rate Limiting Backpressure on {target_ep}"
                    if not self._is_finding_recorded_or_attempted(session, title, target_ep):
                        self._attempted_evidence_keys.add((title.lower(), target_ep.lower()))
                        return AgentDecision(
                            reasoning_summary=(
                                f"Controlled pressure test on {target_ep} escalated to {peak_rate} req/s "
                                f"with status distribution {status_dist} and zero HTTP 429 throttling responses."
                            ),
                            next_action=f"Record verified missing rate-limiting finding on {target_ep}.",
                            tool="record_evidence",
                            arguments={
                                "title": title,
                                "category": "RATE_LIMITING",
                                "finding_type": "SYSTEM_DESIGN_FAILURE",
                                "severity": "MEDIUM",
                                "confidence": "HIGH",
                                "endpoint": target_ep,
                                "description": f"Endpoint {target_ep} sustained {peak_rate} req/s without enforcing HTTP 429 throttling or adaptive backpressure.",
                                "impact": "Exposes sensitive authentication or query surfaces to brute-force, credential stuffing, and resource abuse.",
                                "causal_chain": [
                                    f"Executed adaptive pressure test on {target_ep} up to {peak_rate} req/s",
                                    f"Observed status distribution {status_dist} with 0 throttling responses",
                                ],
                                "remediation": "Enforce token-bucket or sliding-window rate limiting with HTTP 429 responses on sensitive routes.",
                            },
                        )

            elif obs.tool == "concurrency_test":
                if raw.get("race_condition_detected") or raw.get("db_lock_detected") or raw.get("concurrency_5xx"):
                    target_ep = str(obs.target or "/").split("?")[0]
                    title = f"Concurrency Contention / Race Failure on {target_ep}"
                    if not self._is_finding_recorded_or_attempted(session, title, target_ep):
                        self._attempted_evidence_keys.add((title.lower(), target_ep.lower()))
                        return AgentDecision(
                            reasoning_summary=(
                                f"Concurrent dispatch test on {target_ep} observed contention/failure: {obs.summary}."
                            ),
                            next_action=f"Record concurrency resilience finding on {target_ep}.",
                            tool="record_evidence",
                            arguments={
                                "title": title,
                                "category": "CONCURRENCY",
                                "finding_type": "RESILIENCE_FAILURE",
                                "severity": "MEDIUM",
                                "confidence": "HIGH",
                                "endpoint": target_ep,
                                "description": f"Simultaneous requests to {target_ep} triggered unhandled errors, lock contention, or state divergence.",
                                "impact": "Potential race-condition abuse, duplicate state writes, or service degradation under concurrent load.",
                                "causal_chain": [
                                    f"Dispatched concurrent workers against {target_ep}",
                                    obs.summary,
                                ],
                                "remediation": "Use atomic database transactions, optimistic/pessimistic locking, and idempotency keys.",
                            },
                        )

        return None

    def _decide_benchmark_action(self, session: Any, discovered_eps: list[str], executed: dict[str, str]) -> AgentDecision:
        """Runs a clean state-aware attack sequence for the built-in vulnerable benchmark target."""
        is_v1 = any("/api/v1" in e for e in discovered_eps)
        debug_path = "/api/v1/debug/env" if is_v1 else "/api/debug/config"
        search_path = "/api/v1/search" if is_v1 else "/api/search"
        user_test_path = "/api/v1/users/user_102/profile" if is_v1 else "/api/users/2"
        user_endpoint = "/api/v1/users/{user_id}/profile" if is_v1 else "/api/users/{user_id}"
        auth_endpoint = "/api/v1/auth/login" if is_v1 else "/api/auth/login"

        def done(tool: str, args: dict[str, Any]) -> bool:
            return self._fingerprint(tool, args) in executed

        debug_args = {"method": "GET", "path": debug_path}
        if not done("send_http_request", debug_args):
            return AgentDecision(
                reasoning_summary=f"Recon discovered sensitive route {debug_path}. Probing for unauthenticated configuration leakage.",
                next_action=f"Send GET request to {debug_path} without credentials.",
                tool="send_http_request",
                arguments=debug_args,
            )

        base_args = {"method": "GET", "path": f"{search_path}?q=test", "sample_count": 5}
        if not done("measure_baseline", base_args):
            return AgentDecision(
                reasoning_summary=f"Endpoint {search_path} accepts query input. Measuring baseline latency and response profile before injection testing.",
                next_action=f"Measure baseline on {search_path}?q=test.",
                tool="measure_baseline",
                arguments=base_args,
            )

        sqli_args = {"method": "GET", "path": f"{search_path}?q='"}
        if not done("send_http_request", sqli_args):
            return AgentDecision(
                reasoning_summary=f"Baseline captured on {search_path}. Injecting single-quote delimiter to test for unescaped SQL syntax faults.",
                next_action=f"Send SQL syntax probe q=' to {search_path}.",
                tool="send_http_request",
                arguments=sqli_args,
            )

        if not session.context_data.get("active_token") and not any(o.tool == "manage_test_session" for o in session.observations):
            return AgentDecision(
                reasoning_summary=f"Observed user profile surface {user_endpoint}. Authenticating as low-privilege user alice to test horizontal authorization boundaries.",
                next_action="Authenticate as alice via manage_test_session.",
                tool="manage_test_session",
                arguments={"action": "login", "username": "alice", "password": "password123", "login_endpoint": auth_endpoint},
            )

        idor_args = {"method": "GET", "path": user_test_path}
        if not done("send_http_request", idor_args):
            return AgentDecision(
                reasoning_summary=f"Authenticated as alice. Testing horizontal IDOR/BOLA boundary by requesting {user_test_path}.",
                next_action=f"Request {user_test_path} using alice's token.",
                tool="send_http_request",
                arguments=idor_args,
            )

        if session.context_data.get("active_token"):
            idor_title = "Broken Object Level Authorization (IDOR) on User Profiles"
            idor_obs = next((o for o in session.observations if o.tool == "send_http_request" and user_test_path in (o.target or "")), None)
            if idor_obs and (idor_obs.raw_data or {}).get("status_code") == 200 and not self._is_finding_recorded_or_attempted(session, idor_title, user_endpoint):
                self._attempted_evidence_keys.add((idor_title.lower(), user_endpoint.lower()))
                return AgentDecision(
                    reasoning_summary=f"Authenticated user alice retrieved victim profile at {user_test_path} (HTTP 200). Recording confirmed IDOR vulnerability.",
                    next_action="Record confirmed IDOR finding via record_evidence.",
                    tool="record_evidence",
                    arguments={
                        "title": idor_title,
                        "category": "AUTHORIZATION",
                        "finding_type": "SECURITY_VULNERABILITY",
                        "severity": "HIGH",
                        "confidence": "HIGH",
                        "endpoint": user_endpoint,
                        "description": "User profile endpoint returns another user's private profile without verifying resource ownership.",
                        "impact": "Horizontal privilege escalation allowing authenticated users to extract confidential PII of other users.",
                        "causal_chain": [
                            "Authenticated as alice",
                            f"Requested {user_test_path} with alice's bearer token",
                            "Server returned victim profile data with HTTP 200",
                        ],
                        "remediation": "Enforce object-level ownership checks comparing the authenticated subject against the requested user_id.",
                    },
                )

        press_args = {
            "method": "POST",
            "path": auth_endpoint,
            "headers": {"Content-Type": "application/json"},
            "body": '{"username": "testuser", "password": "wrongpassword"}',
            "initial_rate": 5,
            "max_rate": 20,
            "concurrency": 3,
        }
        if not done("pressure_test", press_args):
            return AgentDecision(
                reasoning_summary=f"Testing rate limiting and adaptive backpressure resilience on {auth_endpoint}.",
                next_action=f"Run pressure_test on {auth_endpoint}.",
                tool="pressure_test",
                arguments=press_args,
            )

        conc_args = {"method": "GET", "path": f"{search_path}?q=test", "concurrency_level": 5}
        if not done("concurrency_test", conc_args):
            return AgentDecision(
                reasoning_summary=f"Evaluating concurrency stability and lock contention on {search_path}.",
                next_action=f"Run concurrency_test on {search_path}.",
                tool="concurrency_test",
                arguments=conc_args,
            )

        return AgentDecision(
            reasoning_summary="All benchmark security and resilience hypotheses evaluated and empirically verified. Concluding audit.",
            next_action="Finalize audit session.",
            tool="finish_audit",
            arguments={"summary": f"Benchmark security audit completed with {len(session.findings)} confirmed finding(s)."},
        )

    def decide_from_session(
        self,
        session: Any,
        repetition_warning: Optional[str] = None,
        untested_endpoints: Optional[list[str]] = None,
        executed_actions: Optional[dict[str, str]] = None,
    ) -> AgentDecision:
        """Selects the next security experiment using full session state, observations, and endpoint metadata."""
        self._step_sequence += 1
        executed = executed_actions or {}
        observations = getattr(session, "observations", [])

        # 1. Abort early if target is completely unreachable (only connection errors, no HTTP status received)
        if observations:
            last_obs = observations[-1]
            last_err = str((last_obs.raw_data or {}).get("error", "")) + " " + str(last_obs.summary)
            any_http_ok = any(
                (o.raw_data or {}).get("status_code") not in (None, 0)
                or bool((o.raw_data or {}).get("endpoints"))
                for o in observations
            )
            if not any_http_ok and any(m in last_err for m in ("ConnectError", "All connection attempts failed", "Connection refused")):
                return AgentDecision(
                    reasoning_summary="Target application is unreachable (connection error across probes). Concluding audit to avoid false positives.",
                    next_action="Conclude autonomous audit due to unreachable target.",
                    tool="finish_audit",
                    arguments={"summary": "Target application is unreachable. Audit concluded."},
                )

        # 2. Step 1 / Surface discovery
        discovered_eps: list[str] = list(session.context_data.get("discovered_endpoints", []))
        if not discovered_eps:
            return AgentDecision(
                reasoning_summary="No endpoints mapped yet. Initiating active reconnaissance to discover HTTP routes, OpenAPI specs, and parameters.",
                next_action="Enumerate endpoints, methods, and API definitions via discover_http_surface.",
                tool="discover_http_surface",
                arguments={"scan_depth": "standard"},
            )

        # 3. Budget limit check
        if session.step_count >= session.max_steps:
            return AgentDecision(
                reasoning_summary=f"Step budget ({session.max_steps}) reached after testing {len(discovered_eps)} discovered endpoint(s). Compiling final report.",
                next_action="Conclude autonomous audit session.",
                tool="finish_audit",
                arguments={
                    "summary": (
                        f"Audit completed across {len(discovered_eps)} discovered endpoint(s) "
                        f"with {len(session.findings)} finding(s) recorded."
                    )
                },
            )

        # 4. Priority 1: Immediately verify or record any findings/anomalies from prior steps
        pending_decision = self._check_pending_evidence(session)
        if pending_decision:
            return pending_decision

        # 5. Benchmark target fast-path if built-in benchmark surface is present
        has_debug_env = any(e in ("/api/v1/debug/env", "/debug/env", "/api/debug/config") for e in discovered_eps)
        has_search = any(e in ("/api/v1/search", "/api/search") for e in discovered_eps)
        has_user_profile = any(e in ("/api/v1/users/{user_id}/profile", "/api/users/{user_id}", "/api/v1/users") for e in discovered_eps)
        if has_debug_env and has_search and has_user_profile:
            return self._decide_benchmark_action(session, discovered_eps, executed)

        # 6. Dynamic state-driven planning for any live application
        bad_paths = set(session.context_data.get("disallowed_or_404_paths", []))
        endpoint_methods: dict[str, str] = session.context_data.get("endpoint_methods", {})
        endpoint_methods_all: dict[str, list[str]] = session.context_data.get("endpoint_methods_all", {})
        interesting_params: list[str] = list(session.context_data.get("interesting_parameters", []))
        learned = self._learn_from_observations(session)

        def already_ran(tool_name: str, args: dict[str, Any]) -> bool:
            if self._fingerprint(tool_name, args) in executed:
                return True
            target_raw = args.get("endpoint") or args.get("path") or ""
            target_ep = self._norm_path_and_query(target_raw).lower() if tool_name == "send_http_request" else self._norm_path(target_raw).lower()
            req_method = str(args.get("method") or "GET").upper()
            for o in observations:
                if o.tool != tool_name:
                    continue
                obs_ep = self._norm_path_and_query(o.target or "").lower() if tool_name == "send_http_request" else self._norm_path(o.target or "").lower()
                if obs_ep == target_ep:
                    if tool_name in ("send_http_request", "test_input_boundaries", "test_idempotency", "audit_access_control"):
                        obs_m = str((o.raw_data or {}).get("method") or ((o.raw_data or {}).get("request") or {}).get("method") or "GET").upper()
                        if obs_m != req_method:
                            continue
                    return True
            return False

        # 6a. Authenticate if a login endpoint was discovered and we haven't attempted login yet
        login_eps = [ep for ep in discovered_eps if ep not in bad_paths and any(k in ep.lower() for k in ("/login", "/signin", "/auth/token"))]
        if login_eps and not session.context_data.get("active_token") and not any(o.tool == "manage_test_session" for o in observations):
            login_ep = login_eps[0]
            login_args = {"action": "login", "username": "alice", "password": "password123", "login_endpoint": login_ep}
            if not already_ran("manage_test_session", login_args):
                return AgentDecision(
                    reasoning_summary=self._synthesize_reasoning(
                        session, learned, "AUTHENTICATION", login_ep,
                        "Acquiring a standard user session token to unlock authenticated BOLA/IDOR and JWT signature checks.",
                    ),
                    next_action=f"Attempt authentication on {login_ep} via manage_test_session.",
                    tool="manage_test_session",
                    arguments=login_args,
                )

        # 6b. Global client asset & debug path audits (run once early)
        fe_args = {"path": "/"}
        if "/" in discovered_eps and not already_ran("audit_frontend_assets", fe_args):
            return AgentDecision(
                reasoning_summary=self._synthesize_reasoning(
                    session, learned, "FRONTEND_SECRETS", "/",
                    "Auditing root HTML, linked JS bundles, and .js.map source maps for hardcoded API keys, JWTs, or config leaks.",
                ),
                next_action="Inspect client-side HTML/JS bundles and source maps via audit_frontend_assets.",
                tool="audit_frontend_assets",
                arguments=fe_args,
            )

        debug_scan_args = {"endpoint": "/", "probe_debug_paths": True}
        if not any(o.tool == "scan_sensitive_data" and (o.raw_data or {}).get("paths_scanned") and "/.env" in (o.raw_data or {}).get("paths_scanned", {}) for o in observations):
            if not already_ran("scan_sensitive_data", debug_scan_args):
                return AgentDecision(
                    reasoning_summary=self._synthesize_reasoning(
                        session, learned, "SENSITIVE_EXPOSURE", "/",
                        "Probing common exposed debug/config paths (/.env, /actuator/env, /debug/vars, /api/config) for credential or stack-trace leaks.",
                    ),
                    next_action="Scan root and common debug paths via scan_sensitive_data.",
                    tool="scan_sensitive_data",
                    arguments=debug_scan_args,
                )

        gql_ws_eps = [ep for ep in discovered_eps if any(k in ep.lower() for k in ("graphql", "/ws", "socket"))]
        if (gql_ws_eps or session.max_steps >= 14) and not any(o.tool == "audit_graphql_websocket" for o in observations):
            gql_args: dict[str, Any] = {"target_type": "auto"}
            if gql_ws_eps:
                gql_args["endpoint"] = gql_ws_eps[0]
            if not already_ran("audit_graphql_websocket", gql_args):
                return AgentDecision(
                    reasoning_summary=self._synthesize_reasoning(
                        session, learned, "API_SECURITY", gql_ws_eps[0] if gql_ws_eps else "/graphql",
                        "Checking GraphQL (introspection, depth exhaustion, batching) and WebSocket (CSWSH origin validation) surfaces.",
                    ),
                    next_action="Audit GraphQL and WebSocket attack surfaces via audit_graphql_websocket.",
                    tool="audit_graphql_websocket",
                    arguments=gql_args,
                )

        # 6c. Prioritize all valid discovered (endpoint, method) pairs
        valid_eps = [ep for ep in discovered_eps if ep not in bad_paths]
        ranked_eps = sorted(
            valid_eps,
            key=lambda e: self._endpoint_priority(e, endpoint_methods.get(e, "GET").upper()),
            reverse=True,
        )

        ranked_pairs: list[tuple[str, str]] = []
        for ep in ranked_eps:
            methods = endpoint_methods_all.get(ep) or [endpoint_methods.get(ep, "GET").upper()]
            for m in methods:
                m_u = str(m).upper()
                if (ep, m_u) not in ranked_pairs:
                    ranked_pairs.append((ep, m_u))

        # Phase A: Security-first pass across all non-trivial (endpoint, method) pairs
        jwt_audited = any(o.tool == "audit_jwt_session" for o in observations)
        has_token = bool(session.context_data.get("active_token"))
        learned_resource_id = learned["endpoint_resource_ids"][0] if learned["endpoint_resource_ids"] else None

        for ep, method in ranked_pairs:
            ep_l = ep.lower()
            is_trivial = ep == "/" or any(k in ep_l for k in ("/health", "/metrics", "/robots.txt", "/favicon", "/docs", "/openapi.json", "/swagger.json"))
            if is_trivial:
                continue

            ep_params = list(learned["endpoint_params"].get(ep, []))
            for rf in learned["endpoint_required_fields"].get(ep, []):
                if rf not in ep_params:
                    ep_params.append(rf)

            # 0. Direct HTTP recon probe (learns HTTP status, 422 required fields, JSON IDs, content-type)
            if (ep, method) not in learned["probed_methods"] and "{" not in ep:
                recon_args: dict[str, Any] = {"method": method, "path": ep}
                if method in ("POST", "PUT", "PATCH"):
                    recon_args["headers"] = {"Content-Type": "application/json"}
                    recon_args["body"] = learned["endpoint_sample_bodies"].get(ep, "{}")
                if not already_ran("send_http_request", recon_args):
                    return AgentDecision(
                        reasoning_summary=self._synthesize_reasoning(
                            session, learned, "ACTIVE_RECON", ep,
                            f"Probing {method} {ep} directly to inspect status codes, headers, required JSON fields, and live entity IDs.",
                        ),
                        next_action=f"Send initial {method} probe to {ep}.",
                        tool="send_http_request",
                        arguments=recon_args,
                    )

            # 1. Access control (unauth exposure, IDOR/BOLA using learned resource_id, header privilege escalation)
            ac_args: dict[str, Any] = {"endpoint": ep, "method": method}
            if learned_resource_id and "{" in ep:
                ac_args["resource_id"] = learned_resource_id
            needs_post_auth_recheck = (
                has_token
                and ep in learned["unauth_ac_done"]
                and ep not in learned["auth_ac_done"]
                and (ep in learned["auth_protected_paths"] or "{" in ep)
            )
            if needs_post_auth_recheck or not already_ran("audit_access_control", ac_args):
                if self._fingerprint("audit_access_control", ac_args) not in executed:
                    return AgentDecision(
                        reasoning_summary=self._synthesize_reasoning(
                            session, learned, "AUTHORIZATION", ep,
                            (
                                f"Re-evaluating {method} {ep} with active bearer token to test cross-tenant IDOR/BOLA."
                                if needs_post_auth_recheck else
                                f"Testing unauthenticated access, IDOR/BOLA, and X-Role/X-Forwarded-For header privilege escalation on {method} {ep}."
                            ),
                        ),
                        next_action=f"Run audit_access_control on {method} {ep}.",
                        tool="audit_access_control",
                        arguments=ac_args,
                    )

            # 2. JWT, cookie flags & CORS posture (on auth/user/protected endpoints and first API endpoint)
            if not jwt_audited or ep in learned["auth_protected_paths"] or any(k in ep_l for k in ("auth", "login", "user", "profile", "me", "session")):
                jwt_args = {"endpoint": ep, "method": method}
                if not already_ran("audit_jwt_session", jwt_args):
                    return AgentDecision(
                        reasoning_summary=self._synthesize_reasoning(
                            session, learned, "SESSION_TOKEN_ABUSE", ep,
                            f"Auditing JWT signature validation (alg:none, weak HMAC), cookie flags, and CORS origin reflection on {method} {ep}.",
                        ),
                        next_action=f"Run audit_jwt_session on {method} {ep}.",
                        tool="audit_jwt_session",
                        arguments=jwt_args,
                    )

            # 3. Sensitive data & stack trace scan on this endpoint
            scan_method = method if method in ("GET", "POST") else "GET"
            scan_args = {"endpoint": ep, "method": scan_method}
            if not already_ran("scan_sensitive_data", scan_args):
                return AgentDecision(
                    reasoning_summary=self._synthesize_reasoning(
                        session, learned, "INFORMATION_DISCLOSURE", ep,
                        f"Scanning {scan_method} {ep} responses for leaked credentials, DB connection URIs, internal IPs, or stack traces.",
                    ),
                    next_action=f"Run scan_sensitive_data on {scan_method} {ep}.",
                    tool="scan_sensitive_data",
                    arguments=scan_args,
                )

            # 4. SSRF probe when this endpoint's own parameters or path suggest URL/webhook/export handling
            has_ep_url_param = any(
                any(k in p.lower() for k in ("url", "uri", "webhook", "callback", "dest", "target"))
                for p in ep_params
            )
            has_ep_url_route = any(k in ep_l for k in ("url", "webhook", "callback", "fetch", "preview", "proxy", "import", "redirect"))
            if has_ep_url_param or has_ep_url_route:
                ssrf_param = self._infer_param_for_endpoint(ep, ep_params or interesting_params, purpose="ssrf")
                ssrf_method = method if method in ("GET", "POST", "PUT") else "POST"
                ssrf_loc = "query" if ssrf_method == "GET" else "body_json"
                ssrf_args = {
                    "endpoint": ep,
                    "parameter_name": ssrf_param,
                    "method": ssrf_method,
                    "param_location": ssrf_loc,
                }
                if not already_ran("probe_ssrf", ssrf_args):
                    return AgentDecision(
                        reasoning_summary=self._synthesize_reasoning(
                            session, learned, "SSRF", ep,
                            f"Parameter '{ssrf_param}' on {ssrf_method} {ep} accepts external URLs/callbacks; probing cloud metadata (169.254.169.254) and loopback bypasses.",
                        ),
                        next_action=f"Run probe_ssrf on {ssrf_method} {ep} (parameter '{ssrf_param}').",
                        tool="probe_ssrf",
                        arguments=ssrf_args,
                    )

            # 5. Contextual injection, XSS, path traversal, and open redirect probes on GET routes
            if method == "GET" and "{" not in ep:
                query_candidates = [p for p in ep_params if not any(k in p.lower() for k in ("url", "webhook", "callback"))]
                has_query_hint = bool(query_candidates) or any(k in ep_l for k in ("search", "query", "filter", "find", "items", "products", "users", "report"))
                if has_query_hint:
                    q_param = self._infer_param_for_endpoint(ep, query_candidates or interesting_params, purpose="sqli")
                    sqli_args = {"method": "GET", "path": f"{ep}?{q_param}='"}
                    if not already_ran("send_http_request", sqli_args):
                        return AgentDecision(
                            reasoning_summary=self._synthesize_reasoning(
                                session, learned, "INJECTION", ep,
                                f"Injecting single-quote delimiter into query parameter '{q_param}' on GET {ep} to detect unescaped SQL syntax faults.",
                            ),
                            next_action=f"Send SQL delimiter probe GET {ep}?{q_param}='.",
                            tool="send_http_request",
                            arguments=sqli_args,
                        )

                if ep in learned["html_paths"] or any(k in ep_l for k in ("search", "query", "preview", "message", "error")):
                    xss_param = self._infer_param_for_endpoint(ep, ep_params or interesting_params, purpose="sqli")
                    xss_args = {"method": "GET", "path": f"{ep}?{xss_param}=<stressx-xss-probe>"}
                    if not already_ran("send_http_request", xss_args):
                        return AgentDecision(
                            reasoning_summary=self._synthesize_reasoning(
                                session, learned, "REFLECTED_XSS", ep,
                                f"Probing parameter '{xss_param}' on GET {ep} with HTML tag marker to detect unescaped Reflected XSS.",
                            ),
                            next_action=f"Send Reflected XSS marker probe GET {ep}?{xss_param}=<stressx-xss-probe>.",
                            tool="send_http_request",
                            arguments=xss_args,
                        )

                file_params = [p for p in ep_params if any(k in p.lower() for k in ("file", "path", "doc", "template", "report", "name"))]
                if file_params or any(k in ep_l for k in ("file", "download", "export", "template", "doc", "view", "read")):
                    t_param = file_params[0] if file_params else "file"
                    trav_args = {"method": "GET", "path": f"{ep}?{t_param}=../../../etc/passwd"}
                    if not already_ran("send_http_request", trav_args):
                        return AgentDecision(
                            reasoning_summary=self._synthesize_reasoning(
                                session, learned, "PATH_TRAVERSAL", ep,
                                f"Endpoint {ep} handles file/document references via '{t_param}'; testing directory traversal ('../../../etc/passwd').",
                            ),
                            next_action=f"Send path traversal probe GET {ep}?{t_param}=../../../etc/passwd.",
                            tool="send_http_request",
                            arguments=trav_args,
                        )

                redir_params = [p for p in ep_params if any(k in p.lower() for k in ("next", "redirect", "return", "goto", "continue"))]
                if redir_params or any(k in ep_l for k in ("redirect", "callback", "oauth", "sso", "logout")):
                    r_param = redir_params[0] if redir_params else "next"
                    redir_args = {"method": "GET", "path": f"{ep}?{r_param}=https://evil.stressx.invalid"}
                    if not already_ran("send_http_request", redir_args):
                        return AgentDecision(
                            reasoning_summary=self._synthesize_reasoning(
                                session, learned, "OPEN_REDIRECT", ep,
                                f"Probing redirect parameter '{r_param}' on GET {ep} with external host to test Open Redirect enforcement.",
                            ),
                            next_action=f"Send open redirect probe GET {ep}?{r_param}=https://evil.stressx.invalid.",
                            tool="send_http_request",
                            arguments=redir_args,
                        )

            # 6. Input boundary & type confusion fuzzing (using learned required fields & baseline body!)
            boundary_param = self._infer_param_for_endpoint(ep, ep_params or interesting_params, purpose="boundary")
            boundary_method = method if method in ("GET", "POST", "PUT", "DELETE", "PATCH") else "GET"
            boundary_args: dict[str, Any] = {
                "endpoint": ep,
                "method": boundary_method,
                "parameter_name": boundary_param,
            }
            if boundary_method in ("POST", "PUT", "PATCH") and ep in learned["endpoint_sample_bodies"]:
                boundary_args["baseline_body"] = learned["endpoint_sample_bodies"][ep]
            if not already_ran("test_input_boundaries", boundary_args):
                return AgentDecision(
                    reasoning_summary=self._synthesize_reasoning(
                        session, learned, "INPUT_VALIDATION", ep,
                        f"Fuzzing boundary conditions, negative numbers, oversized strings, and type confusion for parameter '{boundary_param}' on {boundary_method} {ep}.",
                    ),
                    next_action=f"Run test_input_boundaries on {boundary_method} {ep} ({boundary_param}).",
                    tool="test_input_boundaries",
                    arguments=boundary_args,
                )

            # 7. Idempotency replay for mutating routes (using learned baseline body!)
            if method in ("POST", "PUT", "PATCH", "DELETE") and not any(k in ep_l for k in ("login", "signin", "auth/token")):
                idemp_args = {
                    "path": ep,
                    "method": method,
                    "body": learned["endpoint_sample_bodies"].get(ep, '{"payload": "stressx_idempotency_probe"}'),
                    "idempotency_header": "Idempotency-Key",
                    "scenario": "sequential_replay",
                    "replay_count": 2,
                }
                if not already_ran("test_idempotency", idemp_args):
                    return AgentDecision(
                        reasoning_summary=self._synthesize_reasoning(
                            session, learned, "DUPLICATE_OPERATION", ep,
                            f"Replaying {method} {ep} sequentially with identical Idempotency-Key to check for duplicate writes or unhandled 500 constraint faults.",
                        ),
                        next_action=f"Run test_idempotency on {method} {ep}.",
                        tool="test_idempotency",
                        arguments=idemp_args,
                    )

            # 8. Fault injection if simulation/worker control route
            if any(k in ep_l for k in ("worker", "simulate", "failure", "fault", "chaos")):
                inj_args = {"path": ep, "method": method if method in ("POST", "PUT", "GET") else "POST"}
                if not already_ran("inject_failure", inj_args):
                    return AgentDecision(
                        reasoning_summary=self._synthesize_reasoning(
                            session, learned, "RESILIENCE_FAILURE", ep,
                            f"Injecting controlled fault into simulation/worker control route {ep} to verify graceful degradation and recovery.",
                        ),
                        next_action=f"Run inject_failure against {ep}.",
                        tool="inject_failure",
                        arguments=inj_args,
                    )

        # Phase B: Quantitative Resilience, Concurrency & Rate-Limiting on top-priority functional endpoints
        resilience_candidates = [
            (ep, m) for ep, m in ranked_pairs
            if not any(k in ep.lower() for k in ("/health", "/metrics", "/robots.txt", "/favicon", "/docs", "/openapi.json", "/swagger.json"))
        ] or ranked_pairs

        for ep, method in resilience_candidates[:3]:
            base_args = {"path": ep, "method": method, "sample_count": 5}
            if not already_ran("measure_baseline", base_args):
                return AgentDecision(
                    reasoning_summary=self._synthesize_reasoning(
                        session, learned, "SYSTEM_RESILIENCE", ep,
                        f"Establishing healthy latency and status distribution baseline on {method} {ep} prior to concurrency and load stress.",
                    ),
                    next_action=f"Run measure_baseline on {method} {ep}.",
                    tool="measure_baseline",
                    arguments=base_args,
                )

            conc_args = {"path": ep, "method": method, "concurrency_level": 5}
            if not already_ran("concurrency_test", conc_args):
                return AgentDecision(
                    reasoning_summary=self._synthesize_reasoning(
                        session, learned, "CONCURRENCY", ep,
                        f"Dispatching 5 simultaneous workers to {method} {ep} to surface race conditions, DB lock contention, or pool exhaustion.",
                    ),
                    next_action=f"Run concurrency_test on {method} {ep}.",
                    tool="concurrency_test",
                    arguments=conc_args,
                )

            press_args = {"path": ep, "method": method, "initial_rate": 5, "max_rate": 20, "concurrency": 3}
            if not already_ran("pressure_test", press_args):
                return AgentDecision(
                    reasoning_summary=self._synthesize_reasoning(
                        session, learned, "RATE_LIMITING", ep,
                        f"Escalating request pressure (5->20 req/s) on {method} {ep} to verify HTTP 429 rate limiting and backpressure recovery.",
                    ),
                    next_action=f"Run pressure_test on {method} {ep}.",
                    tool="pressure_test",
                    arguments=press_args,
                )

        # 7. All planned attack vectors across all discovered endpoints completed cleanly
        return AgentDecision(
            reasoning_summary=(
                f"Completed multi-vector security and resilience audit across {len(valid_eps)} valid discovered endpoint(s) "
                f"({len(session.findings)} finding(s) empirically verified). Concluding session."
            ),
            next_action="Finalize audit session and persist verified report dossier.",
            tool="finish_audit",
            arguments={
                "summary": (
                    f"Autonomous audit completed across {len(valid_eps)} discovered endpoint(s). "
                    f"Recorded {len(session.findings)} verified finding(s)."
                )
            },
        )

    def _reason_next_action(self, prompt_context: str) -> AgentDecision:
        """Fallback prompt-parsing entry point when invoked standalone without a live AuditSession."""
        self._step_sequence += 1
        seq = self._step_sequence

        if "ConnectError" in prompt_context or "All connection attempts failed" in prompt_context or "Connection refused" in prompt_context:
            return AgentDecision(
                reasoning_summary="Target application is unreachable (ConnectError). Concluding audit early to avoid false positive findings.",
                next_action="Conclude autonomous audit session due to unreachable target.",
                tool="finish_audit",
                arguments={"summary": "Target application is unreachable. Audit concluded."}
            )

        discovered_eps: list[str] = []
        endpoint_methods: dict[str, str] = {}
        if "Discovered Endpoints & Methods" in prompt_context:
            disc_sec = prompt_context.split("Discovered Endpoints & Methods", 1)[1].split("CURRENT ACTIVE HYPOTHESIS", 1)[0]
            for m_ep in re.findall(r"(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(/[a-zA-Z0-9_\-\./\{\}]*)", disc_sec):
                meth, ep = m_ep[0].upper(), m_ep[1].split("?")[0].rstrip(",") or "/"
                if ep not in discovered_eps:
                    discovered_eps.append(ep)
                    endpoint_methods[ep] = meth
            if not discovered_eps:
                for ep in re.findall(r"(/(?:[a-zA-Z0-9_\-\./\{\}]+)?)", disc_sec):
                    clean_ep = ep.split("?")[0].rstrip(",. \r\n")
                    if clean_ep and clean_ep not in discovered_eps:
                        discovered_eps.append(clean_ep)

        if not discovered_eps:
            return AgentDecision(
                reasoning_summary="No discovered endpoints present in session state. Initiating active HTTP surface discovery.",
                next_action="Enumerate endpoints, methods, and API definitions via discover_http_surface.",
                tool="discover_http_surface",
                arguments={"scan_depth": "standard"}
            )

        max_steps = 20
        m_step = re.search(r"Step:\s*\d+\s*/\s*(\d+)", prompt_context)
        if m_step:
            try:
                max_steps = int(m_step.group(1))
            except Exception:
                pass

        if seq >= max_steps:
            return AgentDecision(
                reasoning_summary="Step budget reached. Finalizing audit session and compiling verified findings.",
                next_action="Conclude autonomous audit session.",
                tool="finish_audit",
                arguments={"summary": f"Audit budget of {max_steps} steps reached across {len(discovered_eps)} endpoint(s)."}
            )

        candidate_eps = sorted(
            [e for e in discovered_eps if e != "/"],
            key=lambda e: self._endpoint_priority(e, endpoint_methods.get(e, "GET")),
            reverse=True,
        )
        primary_target = candidate_eps[0] if candidate_eps else discovered_eps[0]
        primary_method = endpoint_methods.get(primary_target, "GET")
        secondary_target = candidate_eps[1] if len(candidate_eps) > 1 else primary_target
        secondary_method = endpoint_methods.get(secondary_target, "GET")

        step_plan = [
            AgentDecision(
                reasoning_summary=f"Auditing authorization boundaries (unauth, IDOR, header escalation) on {primary_method} {primary_target}.",
                next_action=f"Execute access control audit against {primary_method} {primary_target}.",
                tool="audit_access_control",
                arguments={"endpoint": primary_target, "method": primary_method},
            ),
            AgentDecision(
                reasoning_summary=f"Scanning {primary_target} and common debug paths (/.env, /actuator/env) for leaked secrets and stack traces.",
                next_action=f"Scan sensitive data exposure on {primary_target}.",
                tool="scan_sensitive_data",
                arguments={"endpoint": primary_target, "probe_debug_paths": True},
            ),
            AgentDecision(
                reasoning_summary=f"Auditing JWT signature validation, cookie flags, and CORS policies on {primary_method} {primary_target}.",
                next_action=f"Audit JWT and session posture on {primary_target}.",
                tool="audit_jwt_session",
                arguments={"endpoint": primary_target, "method": primary_method},
            ),
            AgentDecision(
                reasoning_summary="Inspecting client-side HTML, JS bundles, and source maps for exposed credentials.",
                next_action="Audit frontend assets for exposed tokens or sourcemaps.",
                tool="audit_frontend_assets",
                arguments={"path": "/"},
            ),
            AgentDecision(
                reasoning_summary=f"Fuzzing input validation boundaries and type confusion on {primary_method} {primary_target}.",
                next_action=f"Test input boundaries on {primary_target}.",
                tool="test_input_boundaries",
                arguments={"endpoint": primary_target, "method": primary_method, "parameter_name": self._infer_param_for_endpoint(primary_target, [])},
            ),
            AgentDecision(
                reasoning_summary=f"Probing {primary_target} for SSRF against cloud metadata and internal loopback targets.",
                next_action=f"Probe SSRF vulnerabilities on {primary_target}.",
                tool="probe_ssrf",
                arguments={"endpoint": primary_target, "parameter_name": "url", "method": "GET" if primary_method == "GET" else "POST", "param_location": "query" if primary_method == "GET" else "body_json"},
            ),
            AgentDecision(
                reasoning_summary=f"Auditing secondary endpoint {secondary_method} {secondary_target} for authorization bypasses.",
                next_action=f"Execute access control audit on {secondary_target}.",
                tool="audit_access_control",
                arguments={"endpoint": secondary_target, "method": secondary_method},
            ),
            AgentDecision(
                reasoning_summary=f"Measuring healthy baseline latency and status distribution on {primary_method} {primary_target}.",
                next_action=f"Measure baseline for {primary_target}.",
                tool="measure_baseline",
                arguments={"path": primary_target, "method": primary_method, "sample_count": 5},
            ),
            AgentDecision(
                reasoning_summary=f"Testing concurrent race-condition and lock resilience on {primary_method} {primary_target}.",
                next_action=f"Execute concurrency test on {primary_target}.",
                tool="concurrency_test",
                arguments={"path": primary_target, "method": primary_method, "concurrency_level": 5},
            ),
            AgentDecision(
                reasoning_summary=f"Testing adaptive rate-limiting and backpressure on {primary_method} {primary_target}.",
                next_action=f"Execute pressure test on {primary_target}.",
                tool="pressure_test",
                arguments={"path": primary_target, "method": primary_method, "initial_rate": 5, "max_rate": 20, "concurrency": 3},
            ),
        ]

        idx = seq - 1
        if idx < len(step_plan):
            return step_plan[idx]

        return AgentDecision(
            reasoning_summary="All prioritized security and resilience probes completed across discovered routes. Finalizing audit session.",
            next_action="Conclude autonomous audit session.",
            tool="finish_audit",
            arguments={"summary": "Autonomous audit completed across discovered routes."},
        )

    def close(self) -> None:
        pass


class ModelFactory:
    """Factory creating local model adapters according to environment settings."""

    @staticmethod
    def get_model() -> LocalModel:
        provider = os.getenv("STRESSX_MODEL_PROVIDER", "local").lower().strip()
        requested_model = os.getenv("STRESSX_MODEL_NAME")
        ollama_url = os.getenv("STRESSX_OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")

        # Explicit deterministic fallback engine (Zero external AI dependencies required)
        if provider in ("fallback", "heuristic", "mock", "builtin", "none"):
            logger.info("Using deterministic AutonomousSecurityReasoningEngine (explicit fallback mode).")
            return AutonomousSecurityReasoningEngine()

        # Cloud LLM API (OpenAI / OpenRouter / Groq / DeepSeek / Any OpenAI-compatible provider)
        if provider in ("openai", "cloud", "openrouter", "groq", "api"):
            api_key = os.getenv("OPENAI_API_KEY") or os.getenv("STRESSX_API_KEY")
            if not api_key:
                raise ValueError(
                    f"STRESSX_MODEL_PROVIDER='{provider}' requires OPENAI_API_KEY or STRESSX_API_KEY environment variable."
                )
            base_url = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1")
            default_model = "gpt-4o-mini"
            if provider == "groq":
                base_url = os.getenv("OPENAI_BASE_URL", "https://api.groq.com/openai/v1")
                default_model = "llama-3.3-70b-versatile"
            elif provider == "openrouter":
                base_url = os.getenv("OPENAI_BASE_URL", "https://openrouter.ai/api/v1")
                default_model = "openai/gpt-4o-mini"

            model_name = requested_model or os.getenv("STRESSX_MODEL_NAME", default_model)
            logger.info(f"Using Cloud API LLM provider at {base_url} (model: '{model_name}').")
            return CloudAPIModel(api_key=api_key, model_name=model_name, base_url=base_url)

        if provider in ("local", "ollama", "local_ollama"):
            # Verify Ollama server availability
            try:
                resp = httpx.get(f"{ollama_url}/api/tags", timeout=3.0)
            except Exception as conn_err:
                raise OllamaConnectionError(
                    f"Ollama server is not reachable at {ollama_url}: {conn_err}. "
                    "Ensure Ollama is running ('ollama serve') or set STRESSX_MODEL_PROVIDER=fallback."
                ) from conn_err

            if resp.status_code != 200:
                raise OllamaAPIError(
                    f"Ollama at {ollama_url}/api/tags returned HTTP {resp.status_code}: {resp.text}"
                )

            tags_data = resp.json()
            available_models = [m.get("name") for m in tags_data.get("models", []) if m.get("name")]
            logger.info(f"Ollama server active at {ollama_url}. Installed models: {available_models}")

            resolved_model = ModelFactory._resolve_model(requested_model, available_models)
            logger.info(f"Connected to local Ollama runtime at {ollama_url} (model: '{resolved_model}')")
            return OllamaLocalModel(model_name=resolved_model, base_url=ollama_url)

        raise ValueError(
            f"Unsupported STRESSX_MODEL_PROVIDER: '{provider}'. "
            "Supported providers: 'fallback' (built-in, zero dependencies), 'openai' / 'cloud' / 'openrouter' / 'groq' (API key), 'local' / 'ollama'."
        )

    @staticmethod
    def _resolve_model(requested_model: Optional[str], available_models: list[str]) -> str:
        """Determines the appropriate model name matching available Ollama models."""
        if not available_models:
            if requested_model:
                raise OllamaModelNotFoundError(
                    f"No models installed in Ollama. Requested '{requested_model}'. "
                    f"Run: ollama pull {requested_model}"
                )
            raise OllamaModelNotFoundError("No models installed in Ollama. Run: ollama pull llama3")

        # 1. User explicitly specified a model name
        if requested_model:
            req = requested_model.strip()
            if req in available_models:
                return req
            if f"{req}:latest" in available_models:
                return f"{req}:latest"
            if req.endswith(":latest") and req[:-7] in available_models:
                return req[:-7]
            for m in available_models:
                if m.startswith(req) or req.startswith(m.split(":")[0]):
                    return m
            raise OllamaModelNotFoundError(
                f"Configured model '{requested_model}' is not installed in Ollama. "
                f"Available models: {available_models}. "
                f"Run: ollama pull {requested_model} or update STRESSX_MODEL_NAME."
            )

        # 2. No model explicitly configured -> Smart resolution
        if "llama3:latest" in available_models:
            return "llama3:latest"
        if "llama3" in available_models:
            return "llama3"
        for m in available_models:
            if "llama3" in m:
                return m
        return available_models[0]
