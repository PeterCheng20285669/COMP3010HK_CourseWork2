import re
from typing import Dict, List, Literal, Optional
from pydantic import BaseModel, Field, field_validator

SeverityLevel = Literal["Critical", "High", "Medium", "Low", "Informational"]
FrameworkName = Literal[
    "NIST_CSF",
    "OWASP_TOP10",
    "CIS_CONTROLS",
    "MITRE_ATTACK",
    "CIS_BENCHMARKS",
    "ISO_27001",
    "PCI_DSS",
    "SOC_2",
    "GDPR",
    "HIPAA",
    "NIST_800-53",
    "CWE_TOP25",
]

_VALID_FRAMEWORKS = set(FrameworkName.__args__)
_FRAMEWORK_ALIASES = {
    "NISTCSF": "NIST_CSF",
    "OWASPTOP10": "OWASP_TOP10",
    "OWASP": "OWASP_TOP10",
    "CISCONTROLS": "CIS_CONTROLS",
    "MITREATTACK": "MITRE_ATTACK",
    "ATTACK": "MITRE_ATTACK",
    "MITREATTACK": "MITRE_ATTACK",
    "MITREATTCK": "MITRE_ATTACK",
    "ATTACK": "MITRE_ATTACK",
    "ATTCK": "MITRE_ATTACK",
    "CISBENCHMARKS": "CIS_BENCHMARKS",
    "ISO27001": "ISO_27001",
    "ISOIEC27001": "ISO_27001",
    "PCIDSS": "PCI_DSS",
    "SOC2": "SOC_2",
    "GDPR": "GDPR",
    "HIPAA": "HIPAA",
    "NIST80053": "NIST_800-53",
    "CWETOP25": "CWE_TOP25",
    "CWE": "CWE_TOP25",
}


class Finding(BaseModel):
    title: str
    severity: SeverityLevel
    description: str
    evidence: str = Field(description="Quoted or paraphrased evidence from the source document")
    source_file: Optional[str] = None
    framework: Optional[FrameworkName] = None
    control_id: Optional[str] = None
    remediation: str

    @field_validator("framework", mode="before")
    @classmethod
    def _normalize_framework(cls, v):
        if v is None:
            return None
        if isinstance(v, str):
            raw = v.strip()
            if not raw or raw.lower() in ("null", "none", "n/a"):
                return None
            if raw in _VALID_FRAMEWORKS:
                return raw
            key = re.sub(r"[^A-Z0-9]", "", raw.upper())
            return _FRAMEWORK_ALIASES.get(key)
        return Nonefrom typing import Dict, List, Literal, Optional
from pydantic import BaseModel, Field

SeverityLevel = Literal["Critical", "High", "Medium", "Low", "Informational"]
FrameworkName = Literal["NIST_CSF", "OWASP_TOP10", "CIS_CONTROLS"]


class Finding(BaseModel):
    title: str
    severity: SeverityLevel
    description: str
    evidence: str = Field(description="Quoted or paraphrased evidence from the source document")
    source_file: Optional[str] = None
    framework: Optional[FrameworkName] = None
    control_id: Optional[str] = None
    remediation: str


class SecurityReport(BaseModel):
    title: str
    client_context: str = Field(description="One-paragraph summary of what was reviewed")
    scope: str
    executive_summary: str
    findings: List[Finding]
    overall_risk_rating: SeverityLevel
    recommendations_summary: List[str]
    diagram: Optional[str] = Field(default=None, description="Optional mermaid flowchart source describing the client architecture or data flow")

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Informational"]


def severity_counts(report: SecurityReport) -> Dict[str, int]:
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for finding in report.findings:
        if finding.severity in counts:
            counts[finding.severity] += 1
    return counts


def framework_counts(report: SecurityReport) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for finding in report.findings:
        if finding.framework:
            counts[finding.framework] = counts.get(finding.framework, 0) + 1
    return counts
