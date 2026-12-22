"""
Verifies framework/control_id citations in generated SecurityReports against
Fortis's authoritative seeded framework corpus to quantify hallucination rate.
"""
from functools import lru_cache
import json
import os
from typing import Dict, List, Set, Tuple

from .frameworks import _DIR as _FRAMEWORKS_DIR, _FILES as _FRAMEWORK_FILES
from .reports.schema import SecurityReport


@lru_cache(maxsize=1)
def load_known_controls() -> Dict[str, Set[str]]:
    """Return {framework_name: {UPPER_CONTROL_ID, ...}} from seeded JSON files."""
    index: Dict[str, Set[str]] = {}
    for fw_name, filename in _FRAMEWORK_FILES.items():
        path = os.path.join(_FRAMEWORKS_DIR, filename)
        with open(path, "r", encoding="utf-8") as f:
            entries = json.load(f)
        index[fw_name] = {
            str(entry["id"]).strip().upper()
            for entry in entries
            if entry.get("id")
        }
    return index


def is_valid_control(framework: str, control_id: str) -> bool:
    """True when (framework, control_id) exists in the seeded corpus (also
    matches sub-technique parent IDs like T1059.001 -> T1059)."""
    if not framework or not control_id:
        return False
    known = load_known_controls().get(framework, set())
    cid = control_id.strip().upper()
    if cid in known:
        return True
    # Allow sub-control/sub-technique prefix match (e.g. T1059.001 -> T1059)
    if "." in cid and cid.split(".", 1)[0] in known:
        return True
    return False


def verify_report_citations(report: SecurityReport) -> Dict:
    """Audit all framework citations in a SecurityReport."""
    total_cited = 0
    verified = 0
    unverified_details: List[Dict[str, str]] = []

    for finding in report.findings:
        if not finding.framework or not finding.control_id:
            continue
        total_cited += 1
        if is_valid_control(finding.framework, finding.control_id):
            verified += 1
        else:
            unverified_details.append({
                "finding_title": finding.title,
                "framework": finding.framework,
                "control_id": finding.control_id,
            })

    validity_rate = round(verified / total_cited, 4) if total_cited else 1.0
    return {
        "total_cited": total_cited,
        "verified": verified,
        "unverified": len(unverified_details),
        "citation_validity_rate": validity_rate,
        "hallucination_rate": round(1.0 - validity_rate, 4),
        "unverified_details": unverified_details,
    }
