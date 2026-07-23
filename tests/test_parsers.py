"""Parser unit tests: each adapter turns real-shaped tool output into Findings,
without executing the binary. This is where most adapter logic is verified."""

from pentaf.config import Target
from pentaf.core.runner import CommandResult
from pentaf.tools.ffuf import FfufTool
from pentaf.tools.nikto import NiktoTool
from pentaf.tools.nmap import NmapTool
from pentaf.tools.nuclei import NucleiTool
from pentaf.tools.sqlmap import SqlmapTool
from pentaf.tools.whatweb import WhatWebTool
from pentaf.tools.zap_baseline import ZapBaselineTool

DVWA = Target(name="dvwa", host="dvwa", port=80, base_url="http://dvwa:80")


def _result(stdout: str) -> CommandResult:
    return CommandResult(argv=["x"], returncode=0, stdout=stdout, stderr="", duration=1.0)


def test_nmap_parses_open_ports_only():
    xml = """<?xml version="1.0"?><nmaprun><host><ports>
      <port protocol="tcp" portid="80"><state state="open"/>
        <service name="http" product="Apache httpd" version="2.4.49"/></port>
      <port protocol="tcp" portid="22"><state state="closed"/>
        <service name="ssh"/></port>
    </ports></host></nmaprun>"""
    findings = NmapTool().parse(_result(xml), DVWA)
    assert len(findings) == 1
    assert "80/tcp" in findings[0].title and "Apache httpd 2.4.49" in findings[0].title


def test_whatweb_lists_technologies():
    line = '{"target":"http://dvwa:80","plugins":{"Apache":{},"PHP":{},"Cookies":{}}}'
    findings = WhatWebTool().parse(_result(line), DVWA)
    assert len(findings) == 1
    assert "Apache" in findings[0].evidence and "PHP" in findings[0].evidence


def test_ffuf_flags_protected_paths_as_low():
    js = (
        '{"results":[{"input":{"FUZZ":"admin"},"status":200,"length":12,"words":3,'
        '"url":"http://dvwa:80/admin"},{"input":{"FUZZ":"config"},"status":403,'
        '"length":5,"words":1,"url":"http://dvwa:80/config"}]}'
    )
    findings = FfufTool().parse(_result(js), DVWA)
    assert len(findings) == 2
    sev = {f.location.rsplit("/", 1)[-1]: f.severity for f in findings}
    assert sev["config"] == "low" and sev["admin"] == "info"


def test_nikto_only_plus_lines_and_severity_hint():
    txt = (
        "- Nikto v2.5.0\n"
        "+ Server: Apache/2.4.49\n"
        "+ /: X-Frame-Options header is not present.\n"
        "+ OSVDB-3268: /config/: Directory indexing found.\n"
    )
    findings = NiktoTool().parse(_result(txt), DVWA)
    titles = [f.title for f in findings]
    assert any("X-Frame-Options" in t for t in titles)
    assert any(f.severity == "medium" for f in findings)  # osvdb hint bumps severity
    assert all(not t.startswith("Server:") for t in titles)


def test_nuclei_maps_severity_and_cve():
    jsonl = (
        '{"template-id":"apache-detect","info":{"name":"Apache","severity":"info"},'
        '"matched-at":"http://dvwa:80"}\n'
        '{"template-id":"CVE-2021-41773","info":{"name":"Path Traversal",'
        '"severity":"critical","classification":{"cve-id":["CVE-2021-41773"]},'
        '"reference":["https://nvd"]},"matched-at":"http://dvwa:80/cgi-bin"}\n'
    )
    findings = NucleiTool().parse(_result(jsonl), DVWA)
    assert len(findings) == 2
    crit = [f for f in findings if f.severity == "critical"][0]
    assert crit.reference == "CVE-2021-41773"


def test_zap_maps_fail_and_warn():
    txt = (
        "WARN-NEW: X-Content-Type-Options Header Missing [10021] x 5\n"
        "FAIL-NEW: SQL Injection [40018] x 1\n"
        "PASS: Vulnerable JS Library [10003]\n"
    )
    findings = ZapBaselineTool().parse(_result(txt), DVWA)
    sevs = sorted(f.severity for f in findings)
    assert sevs == ["high", "medium"]


def test_sqlmap_detects_confirmed_injection():
    out = (
        "sqlmap identified the following injection point\n"
        "Parameter: id (GET)\n"
        "    Type: boolean-based blind\n"
        "    Title: AND boolean-based blind\n"
        "    Payload: id=1 AND 1=1&Submit=Submit\n"
    )
    findings = SqlmapTool().parse(_result(out), DVWA)
    assert len(findings) == 1
    assert findings[0].severity == "high" and findings[0].reference == "CWE-89"


def test_sqlmap_no_false_positive():
    out = "all tested parameters do not appear to be injectable.\n"
    assert SqlmapTool().parse(_result(out), DVWA) == []


def test_sqlmap_only_applies_to_known_injectables():
    juice = Target(
        name="juice-shop", host="juice-shop", port=3000, base_url="http://juice-shop:3000"
    )
    assert SqlmapTool().applicable(DVWA) is True  # dvwa has an injectable spec
    assert SqlmapTool().applicable(juice) is False  # juice-shop does not
