import hmac
import ipaddress
import logging
import os
import re
import shutil
import socket
import threading
import time
from collections import deque
from pathlib import Path
from typing import Deque, Dict, Optional
from urllib.parse import urlparse

logger = logging.getLogger("stressx.security")

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_SAFE_USER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,63}$")
_SAFE_ENTRYPOINT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")

_BLOCKED_METADATA_HOSTS = {
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
    "169.254.169.254",
    "100.100.100.200",
    "168.63.129.16",
    "fd00:ec2::254",
}

_APP_ROOT = Path(__file__).resolve().parent.parent

_SENSITIVE_SYSTEM_PATHS = [
    Path("/etc"),
    Path("/proc"),
    Path("/sys"),
    Path("/dev"),
    Path("/boot"),
    Path("/root"),
    Path("/var/run"),
]

if os.name == "nt":
    _windir = os.environ.get("WINDIR") or r"C:\Windows"
    _SENSITIVE_SYSTEM_PATHS.extend([
        Path(_windir),
        Path(r"C:\Program Files"),
        Path(r"C:\Program Files (x86)"),
    ])


def validate_safe_identifier(value: str, label: str = "identifier") -> str:
    """Validates an audit/session/report ID against traversal, separators, and control chars."""
    if not isinstance(value, str) or not value:
        raise ValueError(f"Invalid {label}: value cannot be empty.")
    if "\x00" in value or "/" in value or "\\" in value or ".." in value:
        raise ValueError(f"Invalid {label}: contains forbidden path characters.")
    if not _SAFE_ID_RE.match(value):
        raise ValueError(f"Invalid {label}: must match [A-Za-z0-9][A-Za-z0-9_.-]{{0,63}}.")
    return value


def validate_user_id(raw_uid: Optional[str]) -> str:
    """Validates workspace/user identifier from header or query param, defaulting to 'default'."""
    if raw_uid is None or not raw_uid.strip():
        return "default"
    uid = raw_uid.strip()
    if "\x00" in uid or "/" in uid or "\\" in uid or ".." in uid or any(c.isspace() for c in uid):
        raise ValueError("Invalid user identifier format.")
    if not _SAFE_USER_ID_RE.match(uid):
        raise ValueError("Invalid user identifier format.")
    return uid


def safe_resolve_under(base_dir: Path, child_name: str, label: str = "identifier") -> Path:
    """Resolves child_name safely strictly inside base_dir, rejecting path traversal or escaping symlinks."""
    clean_name = validate_safe_identifier(child_name, label=label)
    base_resolved = base_dir.resolve()
    candidate = (base_resolved / clean_name).resolve()
    if not candidate.is_relative_to(base_resolved) or candidate == base_resolved:
        raise ValueError(f"Path traversal blocked for {label}.")
    return candidate


def allow_private_targets() -> bool:
    """Returns whether private/loopback audit targets are allowed in the current environment."""
    override = os.environ.get("STRESSX_ALLOW_PRIVATE_TARGETS")
    if override == "1":
        return True
    if override == "0" or os.environ.get("STRESSX_BLOCK_PRIVATE_TARGETS") == "1":
        return False
    # In hosted cloud deployments, private/loopback targets pose an SSRF risk to the host/VPC
    hosted_vars = ("RENDER", "RAILWAY_ENVIRONMENT", "FLY_APP_NAME", "DYNO", "K_SERVICE")
    if any(os.environ.get(v) for v in hosted_vars):
        return False
    return True


def should_verify_target_tls() -> bool:
    """Determines whether outbound target HTTP probes enforce TLS certificate validation."""
    return os.environ.get("STRESSX_ALLOW_INSECURE_TARGET_TLS", "0") != "1"


def _unwrap_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address):
    """Extracts IPv4-mapped IPv6 addresses so ::ffff:169.254.169.254 cannot bypass v4 filters."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
        return ip_obj.ipv4_mapped
    return ip_obj


def is_metadata_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Unconditionally identifies cloud instance metadata and link-local addresses."""
    ip_obj = _unwrap_ip(ip_obj)
    if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
        return True
    ip_str = str(ip_obj)
    if ip_str in ("169.254.169.254", "100.100.100.200", "168.63.129.16", "fd00:ec2::254"):
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in ipaddress.IPv4Network("0.0.0.0/8"):
        return True
    return False


def is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, allow_private: bool) -> bool:
    """Checks whether an IP is disallowed based on metadata rules and private-network policy."""
    ip_obj = _unwrap_ip(ip_obj)
    if is_metadata_ip(ip_obj):
        return True
    if allow_private:
        return False
    # Block loopback, RFC1918/ULA private, CGNAT 100.64.0.0/10, and reserved networks
    if ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_reserved:
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in ipaddress.IPv4Network("100.64.0.0/10"):
        return True
    return False


def is_loopback_host(host: Optional[str]) -> bool:
    """Returns True if hostname explicitly names a local loopback host."""
    if not host:
        return False
    norm = host.strip().lower().strip("[]")
    if norm in ("localhost", "127.0.0.1", "::1", "0.0.0.0"):
        return True
    try:
        ip_obj = _unwrap_ip(ipaddress.ip_address(norm))
        return ip_obj.is_loopback or ip_obj.is_unspecified
    except ValueError:
        return False


def validate_target_url(
    raw_url: str,
    resolve_dns: bool = True,
    allow_private: Optional[bool] = None,
) -> str:
    """Validates external/target URL against scheme smuggling, credential userinfo, and SSRF."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError("Target URL must be a non-empty string.")
    url = raw_url.strip()
    if len(url) > 2048 or any(ord(c) < 32 or c.isspace() for c in url):
        raise ValueError("Target URL contains invalid whitespace or exceeds length limit.")

    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Only http:// and https:// target URLs are permitted.")
    if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
        raise ValueError("Embedded credentials in target URL are not permitted.")
    if not parsed.hostname:
        raise ValueError("Target URL must include a valid hostname.")

    host = parsed.hostname.lower().strip("[]")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid port number in target URL.") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("Target URL port must be between 1 and 65535.")

    if host in _BLOCKED_METADATA_HOSTS or host.endswith(".internal") and "metadata" in host:
        raise ValueError(f"Target hostname '{host}' is blocked by SSRF policy.")

    priv_allowed = allow_private_targets() if allow_private is None else allow_private

    # Literal IP check
    try:
        ip_obj = ipaddress.ip_address(host)
        if is_blocked_ip(ip_obj, allow_private=priv_allowed):
            raise ValueError(f"Target IP '{host}' is blocked by SSRF policy.")
        return url.rstrip("/")
    except ValueError as ve:
        if "blocked by SSRF policy" in str(ve):
            raise

    # Block localhost names in strict mode even without DNS lookup
    if not priv_allowed and host in ("localhost", "localhost.localdomain"):
        raise ValueError("Loopback host 'localhost' is blocked by SSRF policy in hosted mode.")

    if resolve_dns:
        try:
            addr_infos = socket.getaddrinfo(host, port or (443 if parsed.scheme.lower() == "https" else 80))
            for info in addr_infos:
                resolved_ip_str = info[4][0].split("%")[0]
                resolved_ip = ipaddress.ip_address(resolved_ip_str)
                if is_blocked_ip(resolved_ip, allow_private=priv_allowed):
                    raise ValueError(
                        f"Target hostname '{host}' resolved to restricted address '{resolved_ip_str}'."
                    )
        except OSError:
            # DNS may be unavailable in offline/sandbox test environments; connection-time checks still guard.
            pass

    return url.rstrip("/")


def validate_project_path(raw_path: str) -> Path:
    """Validates a local project directory path against system/credential/self exposure."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("Project path must be a non-empty string.")
    if "\x00" in raw_path or len(raw_path) > 512:
        raise ValueError("Invalid project path.")

    p = Path(raw_path.strip()).resolve()
    if not p.exists():
        raise FileNotFoundError(f"Target project path does not exist: {raw_path}")
    if not p.is_dir():
        raise ValueError(f"Target project path must be a directory: {raw_path}")

    # Prevent inspecting StressX's own application codebase / .env / reports directory
    if p == _APP_ROOT or _APP_ROOT.is_relative_to(p) or p.is_relative_to(_APP_ROOT):
        # Allow explicit fixture/sample subdirectories only if clearly under sample_projects
        sample_dir = (_APP_ROOT / "sample_projects").resolve()
        if not p.is_relative_to(sample_dir):
            raise PermissionError("Analyzing or mounting the StressX host application directory is not permitted.")

    # Block OS system directories & credential stores
    for forbidden in _SENSITIVE_SYSTEM_PATHS:
        try:
            f_res = forbidden.resolve()
            if p == f_res or p.is_relative_to(f_res):
                raise PermissionError(f"Access to restricted system directory '{p}' is not permitted.")
        except PermissionError:
            raise
        except Exception:
            continue

    home_sensitive = (".ssh", ".aws", ".gnupg", ".kube", ".docker")
    for part in p.parts:
        if part in home_sensitive:
            raise PermissionError("Access to credential directories is not permitted.")

    # Optional strict root allowlist (recommended for multi-tenant server deployments)
    allowed_roots_env = os.environ.get("STRESSX_ALLOWED_PROJECT_ROOTS", "").strip()
    if allowed_roots_env:
        roots = [Path(r.strip()).resolve() for r in allowed_roots_env.split(os.pathsep) if r.strip()]
        if not any(p == root or p.is_relative_to(root) for root in roots):
            raise PermissionError("Target project directory is outside allowed workspace roots.")

    return p


def copytree_safe(src: Path, dst: Path, ignore_names: set[str]) -> None:
    """Copies project directory into scratch workspace while blocking symlinks that escape src."""
    src_resolved = src.resolve()

    def _ignore(folder: str, contents: list[str]) -> set[str]:
        ignored: set[str] = set()
        folder_path = Path(folder)
        for name in contents:
            if name in ignore_names:
                ignored.add(name)
                continue
            item = folder_path / name
            if item.is_symlink():
                try:
                    target = item.resolve()
                    if not target.is_relative_to(src_resolved):
                        logger.warning(f"Skipped escaping symlink in target project: {item} -> {target}")
                        ignored.add(name)
                except Exception:
                    ignored.add(name)
        return ignored

    shutil.copytree(src_resolved, dst, ignore=_ignore, dirs_exist_ok=True)


def validate_safe_entrypoint(hint: Optional[str], default: str = "app.py") -> str:
    """Sanitizes entrypoint hints before interpolating into generated Dockerfiles."""
    if not hint or not isinstance(hint, str):
        return default
    clean = hint.strip().lstrip("./")
    if not clean or ".." in clean or not _SAFE_ENTRYPOINT_RE.match(clean):
        return default
    return clean


def verify_api_key_if_configured(
    x_api_key: Optional[str] = None,
    authorization: Optional[str] = None,
) -> None:
    """Enforces constant-time STRESSX_AUTH_TOKEN verification when configured on the server."""
    expected = os.environ.get("STRESSX_AUTH_TOKEN", "").strip()
    if not expected:
        return

    provided = (x_api_key or "").strip()
    if not provided and authorization and authorization.lower().startswith("bearer "):
        provided = authorization[7:].strip()

    if not provided or not hmac.compare_digest(provided, expected):
        raise PermissionError("Unauthorized: valid X-API-Key or Bearer token required.")


def safe_error_detail(prefix: str, exc: Exception) -> str:
    """Logs detailed exception server-side and returns a clean public error detail string."""
    logger.exception(f"{prefix}: {exc}")
    if isinstance(exc, (ValueError, KeyError, FileNotFoundError)):
        return str(exc)
    return prefix


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter with bounded memory."""

    def __init__(self) -> None:
        self._buckets: Dict[str, Deque[float]] = {}
        self._lock = threading.Lock()
        self._last_prune = time.monotonic()

    def allow(self, key: str, limit: int, window_seconds: float = 60.0) -> tuple[bool, int]:
        """Checks and records a request against key's sliding window. Returns (allowed, retry_after_sec)."""
        if limit <= 0:
            return True, 0

        now = time.monotonic()
        cutoff = now - window_seconds

        with self._lock:
            # Periodic cleanup to prevent unbounded bucket growth under IP scanning
            if now - self._last_prune > 120.0:
                stale_keys = [
                    k for k, q in self._buckets.items()
                    if not q or q[-1] < cutoff
                ]
                for sk in stale_keys:
                    del self._buckets[sk]
                self._last_prune = now

            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = deque()
                self._buckets[key] = bucket

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= limit:
                retry_after = max(1, int(window_seconds - (now - bucket[0])) + 1)
                return False, retry_after

            bucket.append(now)
            return True, 0
