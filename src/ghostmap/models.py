"""Core data models shared across the crawler, injectors, and reporters."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    """Finding severity, ordered so comparisons and sorting are meaningful."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def from_name(cls, name: str) -> Severity:
        try:
            return cls[name.strip().upper()]
        except KeyError as exc:
            valid = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity {name!r}; choose one of: {valid}") from exc

    @property
    def label(self) -> str:
        return self.name.capitalize()


@dataclass(frozen=True)
class FormField:
    """A single input control discovered inside an HTML form."""

    name: str
    field_type: str = "text"
    value: str = ""


@dataclass
class Form:
    """An HTML form discovered during crawling, normalized for probing."""

    action: str
    method: str = "GET"
    fields: list[FormField] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.method = (self.method or "GET").upper()

    @property
    def field_names(self) -> list[str]:
        return [f.name for f in self.fields if f.name]


@dataclass
class Page:
    """A crawled page with its discovered links and forms."""

    url: str
    status_code: int
    links: list[str] = field(default_factory=list)
    forms: list[Form] = field(default_factory=list)
    depth: int = 0


@dataclass
class InjectionPoint:
    """A probeable parameter, derived from a URL query or a form field."""

    url: str
    method: str
    parameter: str
    # All known parameters and their baseline values for the request.
    base_params: dict[str, str] = field(default_factory=dict)
    # Where the parameter lives: "query" or "body".
    location: str = "query"

    def __post_init__(self) -> None:
        self.method = self.method.upper()


@dataclass
class Finding:
    """A confirmed (or strongly suspected) vulnerability."""

    type: str
    url: str
    parameter: str
    method: str
    payload: str
    evidence: str
    severity: Severity
    cwe: str
    remediation: str
    check: str = ""

    def to_dict(self) -> dict:
        return {
            "type": self.type,
            "check": self.check,
            "url": self.url,
            "parameter": self.parameter,
            "method": self.method,
            "payload": self.payload,
            "evidence": self.evidence,
            "severity": self.severity.label,
            "cwe": self.cwe,
            "remediation": self.remediation,
        }
