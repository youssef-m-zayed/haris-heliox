"""Haris ONE v6.0 Enterprise Control Plane — True Air-Gapped Offline License & Multi-Tenant Manager.

Directly solves n8n's daily phone-home enterprise licensing friction:
- Verifies signed offline enterprise license tokens with ZERO network calls.
- Enforces tenant quotas, max concurrent agents, expiration timestamps, and
  feature entitlements (SSO, Cedar Fleet Policy, SCITT Witnessing, Air-Gap Mode)
  for DevOps/SRE teams and multi-tenant MSPs.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence


@dataclass(frozen=True)
class LicenseClaims:
    license_id: str
    org_name: str
    tier: str  # "devops-pro" | "msp-multi-tenant" | "enterprise-airgap"
    max_agents: int
    max_tenants: int
    features: Tuple[str, ...]
    issued_at: int
    expires_at: int
    air_gapped: bool = True


from typing import Tuple  # noqa: E402


class AirGapLicenseManager:
    """Zero phone-home cryptographic offline license issuer & verifier."""

    def __init__(self, issuer_secret: bytes) -> None:
        if len(issuer_secret) < 16:
            raise ValueError("issuer_secret must be at least 16 bytes")
        self._secret = issuer_secret

    def issue_offline_license(
        self,
        *,
        license_id: str,
        org_name: str,
        tier: str,
        max_agents: int,
        max_tenants: int,
        features: Sequence[str],
        valid_days: int = 365,
        now: Optional[int] = None,
    ) -> str:
        ts = int(now if now is not None else time.time())
        payload = {
            "license_id": license_id,
            "org_name": org_name,
            "tier": tier,
            "max_agents": max_agents,
            "max_tenants": max_tenants,
            "features": sorted(set(features)),
            "issued_at": ts,
            "expires_at": ts + (valid_days * 86400),
            "air_gapped": True,
        }
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        b64 = base64.urlsafe_b64encode(raw).decode("ascii")
        sig = hmac.new(self._secret, b64.encode("ascii"), hashlib.sha256).hexdigest()
        return f"HARIS-AIRGAP-V1.{b64}.{sig}"

    def verify_offline_license(self, token: str, *, now: Optional[int] = None) -> LicenseClaims:
        """Verify license strictly offline — zero outbound HTTP/DNS calls."""
        parts = token.strip().split(".")
        if len(parts) != 3 or parts[0] != "HARIS-AIRGAP-V1":
            raise ValueError("Malformed Haris air-gapped license token")
        _, b64, sig = parts
        expected = hmac.new(self._secret, b64.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            raise PermissionError("Invalid offline license signature")

        data = json.loads(base64.urlsafe_b64decode(b64.encode("ascii")).decode("utf-8"))
        ts = int(now if now is not None else time.time())
        if ts > int(data["expires_at"]):
            raise TimeoutError(f"License {data['license_id']} expired")

        return LicenseClaims(
            license_id=data["license_id"],
            org_name=data["org_name"],
            tier=data["tier"],
            max_agents=int(data["max_agents"]),
            max_tenants=int(data["max_tenants"]),
            features=tuple(data["features"]),
            issued_at=int(data["issued_at"]),
            expires_at=int(data["expires_at"]),
            air_gapped=bool(data.get("air_gapped", True)),
        )


class MultiTenantFleetRegistry:
    """MSP & Enterprise multi-tenant quota enforcer backed by verified offline license."""

    def __init__(self, claims: LicenseClaims) -> None:
        self.claims = claims
        self._tenants: Dict[str, List[str]] = {}

    def register_tenant(self, tenant_id: str) -> None:
        if tenant_id in self._tenants:
            return
        if len(self._tenants) >= self.claims.max_tenants:
            raise PermissionError(
                f"Tenant quota exceeded ({self.claims.max_tenants} max for tier {self.claims.tier})"
            )
        self._tenants[tenant_id] = []

    def register_agent(self, tenant_id: str, agent_id: str) -> None:
        if tenant_id not in self._tenants:
            self.register_tenant(tenant_id)
        total_agents = sum(len(a) for a in self._tenants.values())
        if agent_id not in self._tenants[tenant_id]:
            if total_agents >= self.claims.max_agents:
                raise PermissionError(
                    f"Agent quota exceeded ({self.claims.max_agents} max for tier {self.claims.tier})"
                )
            self._tenants[tenant_id].append(agent_id)

    def has_feature(self, feature: str) -> bool:
        return feature in self.claims.features

    def summary(self) -> Dict[str, Any]:
        return {
            "org": self.claims.org_name,
            "tier": self.claims.tier,
            "air_gapped": self.claims.air_gapped,
            "tenants_used": len(self._tenants),
            "tenants_max": self.claims.max_tenants,
            "agents_used": sum(len(a) for a in self._tenants.values()),
            "agents_max": self.claims.max_agents,
        }
