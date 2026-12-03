import io
import json
import tarfile

from backend.config import settings
from backend.services import cve_updater


def _tar(records: dict[str, dict]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, rec in records.items():
            data = json.dumps(rec).encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _rec(cve, product="acme", version="1.0"):
    return {
        "cveMetadata": {"cveId": cve},
        "containers": {"cna": {"affected": [{"product": product, "versions": [{"version": version, "status": "affected"}]}]}},
    }


def test_keeps_newest_cves_when_over_cap(monkeypatch):
    monkeypatch.setattr(settings, "cve_cvelist_max_rows", 1000)
    monkeypatch.setattr(settings, "cve_cvelist_years_back", 20)
    recs = {f"cvelistV5-main/cves/2019/0xxx/CVE-2019-{i:04d}.json": _rec(f"CVE-2019-{i:04d}", version=f"1.{i}") for i in range(1200)}
    recs["cvelistV5-main/cves/2026/0xxx/CVE-2026-0001.json"] = _rec("CVE-2026-0001", version="9.9")
    csv_text, n = cve_updater._generate_csv_from_cvelist_tar_bytes(_tar(recs))
    assert n == 1000
    assert "CVE-2026-0001" in csv_text
    assert "CVE-2019-" in csv_text  # older years keep their share
