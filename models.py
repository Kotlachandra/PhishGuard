from dataclasses import asdict, dataclass, field


@dataclass
class Finding:
    category: str
    message: str
    points: int
    evidence: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Report:
    target: str
    score: int
    severity: str
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "score": self.score,
            "severity": self.severity,
            "findings": [finding.to_dict() for finding in self.findings],
        }
