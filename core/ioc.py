"""
Deterministic SOC Indicator of Compromise (IOC) & threat-artifact extractor.

Supports standard and defanged indicators (hxxp://, [.], [:], [@]) so SOC
analysts can triage raw logs, alerts, and threat reports without LLM
hallucination or latency.
"""
import ipaddress
import re
from typing import Dict, List

from . import vectorstore

_URL_RE = re.compile(
    r"\b(?:hxxps?|https?)(?:\[:\]|:)//[^\s<>\"'`)]+",
    re.IGNORECASE,
)
_IPV4_RE = re.compile(
    r"\b(?:\d{1,3}(?:\[\.\]|\.)){3}\d{1,3}\b"
)
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_ATTACK_RE = re.compile(r"\b(?:TA\d{4}|T\d{4}(?:\.\d{3})?)\b")
_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+(?:\[@\]|@)[A-Za-z0-9.-]+(?:\[\.\]|\.)[A-Za-z]{2,24}\b"
)
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\[\.\]|\.))+[a-zA-Z]{2,24}\b"
)

_IGNORED_EXTENSIONS = {
    "txt", "log", "pdf", "docx", "pptx", "xlsx", "csv", "json", "yaml", "yml",
    "xml", "html", "htm", "py", "js", "ts", "sh", "ps1", "bat", "exe", "dll",
    "bin", "msi", "dmg", "pkg", "iso", "img", "elf", "so", "sys", "dat", "tmp",
    "bak", "sql", "db", "php", "jsp", "asp", "aspx",
    "zip", "gz", "tar", "png", "jpg", "jpeg", "md", "ini", "cfg", "conf",
}


def refang(value: str) -> str:
    """Normalize common SOC defanging patterns back to canonical form."""
    out = value.strip().rstrip(".,;:")
    out = re.sub(r"^hxxps://", "https://", out, flags=re.IGNORECASE)
    out = re.sub(r"^hxxp://", "http://", out, flags=re.IGNORECASE)
    out = out.replace("[.]", ".").replace("[:]", ":").replace("[@]", "@")
    return out


def _is_valid_ipv4(candidate: str) -> bool:
    try:
        ipaddress.IPv4Address(candidate)
        return True
    except ValueError:
        return False


def extract_iocs(text: str) -> Dict[str, List[str]]:
    """Extract deduplicated, sorted IOCs and threat identifiers from raw text."""
    text = text or ""

    urls = sorted({refang(m.group(0)) for m in _URL_RE.finditer(text)})
    ipv4s = sorted({
        refang(m.group(0))
        for m in _IPV4_RE.finditer(text)
        if _is_valid_ipv4(refang(m.group(0)))
    })

    sha256s = sorted({m.group(0).lower() for m in _SHA256_RE.finditer(text)})
    sha1s = sorted({
        m.group(0).lower()
        for m in _SHA1_RE.finditer(text)
        if not any(m.group(0).lower() in h for h in sha256s)
    })
    md5s = sorted({
        m.group(0).lower()
        for m in _MD5_RE.finditer(text)
        if not any(m.group(0).lower() in h for h in sha256s)
        and not any(m.group(0).lower() in h for h in sha1s)
    })

    cves = sorted({m.group(0).upper() for m in _CVE_RE.finditer(text)})
    attack_ids = sorted({m.group(0).upper() for m in _ATTACK_RE.finditer(text)})
    emails = sorted({refang(m.group(0)).lower() for m in _EMAIL_RE.finditer(text)})

    email_domains = {e.split("@", 1)[1] for e in emails if "@" in e}
    domains = set()
    for m in _DOMAIN_RE.finditer(text):
        d = refang(m.group(0)).lower()
        tld = d.rsplit(".", 1)[-1]
        if tld in _IGNORED_EXTENSIONS:
            continue
        if _is_valid_ipv4(d):
            continue
        domains.add(d)
    domains.update(email_domains)

    return {
        "ipv4": ipv4s,
        "domains": sorted(domains),
        "urls": urls,
        "emails": emails,
        "sha256": sha256s,
        "sha1": sha1s,
        "md5": md5s,
        "cves": cves,
        "mitre_attack": attack_ids,
    }


def extract_engagement_iocs(engagement_id: str) -> Dict[str, List[str]]:
    """Run deterministic IOC extraction across all uploaded files in an engagement."""
    parts: List[str] = []
    for filename in vectorstore.list_engagement_files(engagement_id):
        parts.extend(vectorstore.get_document_chunks(engagement_id, filename))
    return extract_iocs("\n".join(parts))


def format_ioc_markdown(iocs: Dict[str, List[str]]) -> str:
    """Render extracted IOCs as a concise SOC triage Markdown table."""
    labels = [
        ("ipv4", "IPv4 Addresses"),
        ("domains", "Domains"),
        ("urls", "URLs"),
        ("emails", "Email Addresses"),
        ("sha256", "SHA-256 Hashes"),
        ("sha1", "SHA-1 Hashes"),
        ("md5", "MD5 Hashes"),
        ("cves", "CVE Identifiers"),
        ("mitre_attack", "MITRE ATT&CK IDs"),
    ]
    rows = []
    total = 0
    for key, label in labels:
        vals = iocs.get(key) or []
        if vals:
            total += len(vals)
            joined = ", ".join(f"`{v}`" for v in vals)
            rows.append(f"| {label} | {len(vals)} | {joined} |")
    if not rows:
        return "No Indicators of Compromise (IPs, domains, URLs, hashes, CVEs, or ATT&CK IDs) were found."
    header = (
        f"**Extracted {total} IOC / threat artifact(s)** (deterministic, zero-hallucination scan)\n\n"
        "| Type | Count | Indicators |\n"
        "| --- | ---: | --- |\n"
    )
    return header + "\n".join(rows)
