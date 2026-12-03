from backend.services import tool_runner


def test_catch_all_rules_are_skipped(tmp_path):
    csv_path = tmp_path / "c.csv"
    csv_path.write_text(
        "product,version_regex,cve,severity,title,reference\n"
        "openssh,.*,CVE-2018-0001,high,catch all,\n"
        "openssh,7\.2,CVE-2018-0002,high,specific,\n",
        encoding="utf-8",
    )
    svc = [{"host": "h", "port": 22, "service": "ssh", "version": "OpenSSH 7.2", "fingerprint": "openssh 7.2"}]
    hits = tool_runner.match_service_versions_to_cves(svc, str(csv_path))
    assert [h["cve"] for h in hits] == ["CVE-2018-0002"]
