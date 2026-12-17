from typing import Optional
from urllib.parse import urlparse
from pydantic import BaseModel, Field

from app.security import is_loopback_host, is_metadata_ip, validate_target_url
import ipaddress


class TargetBoundaryViolation(Exception):
    """Raised when an operation attempts to target an unauthorized host or resource."""
    pass


class Target(BaseModel):
    """Represents a bounded security assessment target.

    Every attack attempt and tool operation must strictly validate against this target.
    """
    base_url: str = Field(..., description="Root URL of the target application (e.g. http://127.0.0.1:8088)")
    allowed_hosts: list[str] = Field(default_factory=list, description="Explicit list of permitted hosts/IPs")
    allowed_ports: list[int] = Field(default_factory=list, description="Permitted TCP ports")
    name: str = Field(default="Controlled Target", description="Friendly identifier for target")
    isolated_network: str = Field(default="stressx-sandbox-net", description="Docker network name if sandboxed")
    is_sandboxed: bool = Field(default=False, description="Whether target is running inside an isolated Docker container")
    sandbox_deployment_success: bool = Field(default=False, description="Whether Docker sandbox container was successfully deployed")
    sandbox_cleanup_success: bool = Field(default=False, description="Whether Docker sandbox container was cleanly removed")
    is_multi_service: bool = Field(default=False, description="Whether target is part of a multi-service Docker Compose stack")
    primary_service: Optional[str] = Field(default=None, description="Name of the primary application service in Compose stack")
    services: list[str] = Field(default_factory=list, description="All services declared in Compose stack")
    deployment_duration: float = Field(default=0.0, description="Duration in seconds taken to build and ready the sandbox")

    def model_post_init(self, __context) -> None:
        parsed = urlparse(self.base_url)
        host = (parsed.hostname or "localhost").lower()
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        normalized = []
        for h in self.allowed_hosts:
            hl = h.strip().lower()
            if hl and hl not in normalized:
                normalized.append(hl)
        if host not in normalized:
            normalized.append(host)

        # Only allow loopback aliases when the target itself IS loopback or sandboxed
        if self.is_sandboxed or is_loopback_host(host):
            for alias in ("127.0.0.1", "localhost"):
                if alias not in normalized:
                    normalized.append(alias)

        self.allowed_hosts = normalized

        if port not in self.allowed_ports:
            self.allowed_ports.append(port)

    def is_url_allowed(self, url: str) -> bool:
        """Verify that a given target URL strictly falls within allowed hosts, schemes, and ports."""
        if not isinstance(url, str) or not url or "\x00" in url or any(ord(c) < 32 for c in url):
            return False

        parsed = urlparse(url)
        # Disallow protocol-relative URLs (e.g. //evil.com) or non-HTTP schemes
        if url.startswith("//"):
            return False
        if parsed.scheme and parsed.scheme.lower() not in ("http", "https"):
            return False
        if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
            return False

        # Relative paths are scoped to base_url
        if not parsed.netloc:
            return True

        host = (parsed.hostname or "").lower().strip("[]")
        if not host:
            return False

        # Always reject cloud metadata IPs even if host list were manipulated
        try:
            if is_metadata_ip(ipaddress.ip_address(host)):
                return False
        except ValueError:
            pass

        if host not in self.allowed_hosts:
            return False

        try:
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError:
            return False
        if self.allowed_ports and port not in self.allowed_ports:
            return False
        return True

    def validate_or_raise(self, url: str) -> None:
        """Enforces boundary checking. Raises TargetBoundaryViolation if outside scope."""
        if not self.is_url_allowed(url):
            raise TargetBoundaryViolation(
                f"Target URL '{url}' violates assessment boundaries! Allowed hosts: {self.allowed_hosts}"
            )

    def resolve_url(self, path_or_url: str) -> str:
        """Resolves a relative path or verifies an absolute URL."""
        if path_or_url.startswith("http://") or path_or_url.startswith("https://"):
            self.validate_or_raise(path_or_url)
            return path_or_url
        if path_or_url.startswith("//") or "://" in path_or_url.split("?", 1)[0]:
            raise TargetBoundaryViolation(f"Target URL '{path_or_url}' violates assessment boundaries!")
        clean_path = path_or_url if path_or_url.startswith("/") else f"/{path_or_url}"
        resolved = f"{self.base_url.rstrip('/')}{clean_path}"
        self.validate_or_raise(resolved)
        return resolved
