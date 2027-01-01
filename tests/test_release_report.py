"""공개 결과에서 호스트 실패와 실행 도구 실패가 가려지지 않아야 한다."""
import runpy
import sys
from pathlib import Path

import pytest


def test_report_preserves_failures_and_rejects_invalid_results(monkeypatch, tmp_path):
    src = Path(__file__).resolve().parents[1] / "scripts/security/report.py"
    monkeypatch.setattr(sys, "argv", [str(src)])
    report = runpy.run_path(str(src))
    source = tmp_path / "result.tsv"
    source.write_text("FAIL\t네트워크\t호스트 방화벽(ufw)\nFAIL\t정리\t정리: 세션\n")
    assert [item[0] for item in report["read"](source)] == ["FAIL", "FAIL"]
    assert not report["FIXED"]
    for row in ("SKIP\t입력\t결과", "PASS\t\t내용", "FAIL\t기타\t새 항목"):
        source.write_text(row)
        with pytest.raises(ValueError):
            list(report["read"](source))
