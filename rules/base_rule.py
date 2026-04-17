from dataclasses import dataclass, field
from enum import Enum
from typing import Callable


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    framework: str
    control_id: str
    description: str
    evidence: str
    recommendation: str
    ai_verdict: str = ""


@dataclass
class Rule:
    rule_id: str
    title: str
    severity: Severity
    framework: str
    control_id: str
    description: str
    recommendation: str
    check: Callable[[dict], str | None]
    # check() returns evidence string if violation found, None if clean
