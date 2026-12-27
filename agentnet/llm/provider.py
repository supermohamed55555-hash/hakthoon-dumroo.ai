"""LLMProvider interface with deterministic MockLLM (default, no API key required)."""

from abc import ABC, abstractmethod
from typing import Any


class LLMProvider(ABC):
    """Abstract interface so MockLLM can be swapped for a real LLM via env var."""

    @abstractmethod
    def generate_report_markdown(self, findings: list[dict[str, Any]], severity: str) -> str:
        """Turn validated security findings into a concise Markdown report."""


class MockLLM(LLMProvider):
    """Deterministic, zero-key LLM provider used by default for demo, tests, and attacks."""

    def generate_report_markdown(self, findings: list[dict[str, Any]], severity: str) -> str:
        lines = [
            "# Security Log Analysis Report",
            "",
            f"**Overall Severity:** {severity.upper()}",
            f"**Total Validated Findings:** {len(findings)}",
            "",
            "## Findings",
        ]
        if not findings:
            lines.append("- No attacks detected.")
        else:
            for idx, f in enumerate(findings, start=1):
                ev = ", ".join(f["evidence_line_ids"])
                lines.append(
                    f"{idx}. **{f['attack_type']}** from `{f['source_ip']}` "
                    f"({len(f['evidence_line_ids'])} evidence line(s): {ev})"
                )
        lines.extend(
            [
                "",
                "## Recommendations",
                "- Block or rate-limit offending RFC 5737 test source IPs at the firewall.",
                "- Enforce SSH key-only authentication and fail2ban rules.",
                "- Apply parameterized queries for SQLi defense and strict path canonicalization.",
                "",
                "*Generated deterministically by MockLLM. Log content was treated strictly as untrusted data.*",
            ]
        )
        return "\n".join(lines)


def get_llm_provider() -> LLMProvider:
    """Return the configured LLM provider (defaults to MockLLM)."""
    return MockLLM()
