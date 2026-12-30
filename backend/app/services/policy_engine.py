"""Configurable Security Policy Engine separating detection from enforcement.

Default mode: MONITOR_ONLY.

Model Limitation Safeguard:
The Phase 4 hybrid risk engine reported an 18.89% false-positive rate on
legitimate-unusual synthetic behavior (travel + new laptop + odd hour).
Therefore this engine:
- NEVER blocks an account solely because its ML score is high.
- NEVER permanently bans accounts automatically.
- Requires corroborating evidence before recommending step-up verification.
- Keeps anomaly-triggered enforcement disabled by default.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

PolicyMode = Literal[
    "MONITOR_ONLY",
    "NOTIFY",
    "STEP_UP_VERIFICATION",
    "ENFORCE_RATE_LIMITS",
]
PolicyAction = Literal["allow_monitor", "notify", "step_up_recommended", "rate_limit"]


@dataclass(frozen=True)
class PolicyDecision:
    mode: PolicyMode
    action: PolicyAction
    block_account: bool
    require_step_up: bool
    reason: str


class SecurityPolicyEngine:
    """Evaluates security events strictly against explicit configurable policy mode."""

    def __init__(self, *, mode: PolicyMode = "MONITOR_ONLY") -> None:
        self.mode: PolicyMode = mode

    def evaluate_login_risk(
        self,
        *,
        risk_level: str,
        failed_attempts_5m: int,
        is_new_device: bool,
        is_new_ip: bool,
        has_mfa_enrolled: bool,
        rate_limited: bool = False,
    ) -> PolicyDecision:
        if rate_limited:
            return PolicyDecision(
                mode=self.mode,
                action="rate_limit",
                block_account=False,
                require_step_up=False,
                reason="Deterministic rate-limit threshold exceeded (independent of ML score).",
            )

        # Corroborating evidence rule: never act on ML score alone.
        has_corroboration = (failed_attempts_5m >= 3) or (
            is_new_device and is_new_ip and failed_attempts_5m >= 1
        )

        if self.mode == "MONITOR_ONLY":
            return PolicyDecision(
                mode=self.mode,
                action="allow_monitor",
                block_account=False,
                require_step_up=False,
                reason="Policy mode MONITOR_ONLY: event logged for visibility without blocking.",
            )

        if self.mode == "NOTIFY":
            if risk_level in ("MEDIUM", "HIGH") or has_corroboration:
                return PolicyDecision(
                    mode=self.mode,
                    action="notify",
                    block_account=False,
                    require_step_up=False,
                    reason="Policy mode NOTIFY: advisory security notification dispatched.",
                )
            return PolicyDecision(
                mode=self.mode,
                action="allow_monitor",
                block_account=False,
                require_step_up=False,
                reason="No elevated alert threshold crossed.",
            )

        if self.mode == "STEP_UP_VERIFICATION":
            if risk_level == "HIGH" and has_corroboration and has_mfa_enrolled:
                return PolicyDecision(
                    mode=self.mode,
                    action="step_up_recommended",
                    block_account=False,
                    require_step_up=True,
                    reason="High risk with corroborating failure signals and enrolled MFA.",
                )
            return PolicyDecision(
                mode=self.mode,
                action="notify",
                block_account=False,
                require_step_up=False,
                reason=(
                    "ML score alone or missing MFA enrollment does not lock out user; "
                    "downgraded to advisory notification."
                ),
            )

        # ENFORCE_RATE_LIMITS: deterministic rate limits active; no ML auto-bans.
        return PolicyDecision(
            mode=self.mode,
            action="notify" if risk_level in ("MEDIUM", "HIGH") else "allow_monitor",
            block_account=False,
            require_step_up=False,
            reason="Deterministic rate limits enforced; accounts are never blocked on ML score alone.",
        )
