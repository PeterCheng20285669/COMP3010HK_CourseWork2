"""Tests for deterministic SOC IOC extraction and framework citation verification."""
from fastapi.testclient import TestClient

from core.citation_verifier import is_valid_control, verify_report_citations
from core.ioc import extract_iocs, format_ioc_markdown
from core.reports.schema import Finding, SecurityReport
from server.app import app


def test_extract_iocs_handles_defanged_and_standard_indicators():
    sample = (
        "Alert: host contacted hxxps://dropper[.]evil-domain[.]example/stage2.bin "
        "at 185[.]220[.]101[.]4 from user secops[@]corp[.]example. "
        "Exploited CVE-2024-3094 via MITRE T1059.001. "
        "SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 "
        "MD5: d41d8cd98f00b204e9800998ecf8427e"
    )
    iocs = extract_iocs(sample)
    assert "185.220.101.4" in iocs["ipv4"]
    assert "https://dropper.evil-domain.example/stage2.bin" in iocs["urls"]
    assert "dropper.evil-domain.example" in iocs["domains"]
    assert "secops@corp.example" in iocs["emails"]
    assert "CVE-2024-3094" in iocs["cves"]
    assert "T1059.001" in iocs["mitre_attack"]
    assert "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" in iocs["sha256"]
    assert "d41d8cd98f00b204e9800998ecf8427e" in iocs["md5"]
    assert "stage2.bin" not in iocs["domains"]


def test_ioc_endpoint_and_slash_command():
    with TestClient(app) as client:
        resp = client.post(
            "/api/ioc/extract",
            json={"text": "C2 at 203.0.113.42 using CVE-2023-44487 and T1595"},
        )
        assert resp.status_code == 200
        iocs = resp.json()["iocs"]
        assert iocs["ipv4"] == ["203.0.113.42"]
        assert iocs["cves"] == ["CVE-2023-44487"]
        assert iocs["mitre_attack"] == ["T1595"]

        cmd = client.post("/api/command", json={"text": "/ioc C2 at 203.0.113.42 CVE-2023-44487"})
        assert cmd.status_code == 200
        assert "203.0.113.42" in cmd.json()["text"]
        assert "CVE-2023-44487" in cmd.json()["text"]


def test_citation_verifier_flags_hallucinated_controls():
    assert is_valid_control("NIST_CSF", "GV.OC") is True
    assert is_valid_control("MITRE_ATTACK", "T1595") is True
    assert is_valid_control("NIST_CSF", "ZZ.999") is False

    report = SecurityReport(
        title="Test",
        client_context="Ctx",
        scope="Scope",
        executive_summary="Summary",
        overall_risk_rating="High",
        recommendations_summary=["Fix it"],
        findings=[
            Finding(
                title="Valid Citation",
                severity="High",
                description="Desc",
                evidence="Ev",
                framework="NIST_CSF",
                control_id="GV.OC",
                remediation="Rem",
            ),
            Finding(
                title="Hallucinated Citation",
                severity="Medium",
                description="Desc",
                evidence="Ev",
                framework="NIST_CSF",
                control_id="ZZ.999",
                remediation="Rem",
            ),
        ],
    )
    audit = verify_report_citations(report)
    assert audit["total_cited"] == 2
    assert audit["verified"] == 1
    assert audit["unverified"] == 1
    assert audit["citation_validity_rate"] == 0.5
    assert audit["hallucination_rate"] == 0.5
    assert audit["unverified_details"][0]["control_id"] == "ZZ.999"
