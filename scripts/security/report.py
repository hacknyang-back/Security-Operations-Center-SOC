#!/usr/bin/env python3
"""evidence/release-1.5.0/step05-results.tsv → docs/SECURITY_CHECKS.md (제품의 '검증 상태' 화면이 이 문서를 그대로 읽는다).
  python3 scripts/security/report.py [이전 STEP 05 기록을 만들 때만 YYYY-MM-DD]
값이 실행마다 달라지는 세부 내용(시간·건수)은 문서에 넣지 않고 TSV에 둔다: 문서는 설치본에도 들어가므로 같은 결과면 같은 바이트여야 한다."""
import collections
import json
import os
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EV = os.path.join(REPO, "evidence", "step05")
DAY = sys.argv[1] if len(sys.argv) > 1 else "2026-12-15"      # 아래 판을 시험한 날. 문서를 다시 만드는 날이 아니다
TESTED = "v1.1.0(설치본, 커밋 0ba90ab)"      # evidence/step05의 결과를 얻은 판. 전체를 다시 하면 함께 고친다
# 그 뒤의 판에서 일부를 다시 한 결과(같은 모양의 TSV). 통과한 행의 '확인한 날'에 재확인 날짜를 적는다
RECHECK, RECHECK_DAY, RECHECK_ON = os.path.join(REPO, "evidence", "release-1.2.0", "step05-results.tsv"), "2026-12-25", "v1.2.0(격리된 시험 환경)"
# 동작이 바뀌어 검사의 기준과 이름을 고친 것(예전 이름 → 새 이름). v1.2.0부터 감사 기록은 되풀이를 한 번만 적는다
RENAMED = {"거부된 요청마다 감사 기록(denied)이 남음": "거부된 계정과 경로마다 감사 기록(denied)이 남고, 거부된 요청보다 많지 않음",
           "잠금 중의 시도가 실제 출발지 주소와 함께 감사 기록에 남음": "잠금 중의 시도가 실제 출발지 주소마다 한 번씩 감사 기록에 남음"}

# 분야(로드맵의 10개 + SOC 특화) ← TSV의 묶음 이름, 그 묶음을 만든 명령
AREAS = [("접근 (권한·세션·로그인·CSRF)", ["권한", "세션", "로그인", "CSRF"]), ("입력 검증", ["입력", "경로", "본문", "SSRF"]),
         ("DAST (실행 중인 콘솔에 보낸 요청)", ["전송", "XSS"]), ("비밀값", ["비밀"]), ("SCA (의존성)", ["SCA"]), ("SAST (소스 점검)", ["SAST"]),
         ("악성코드·파일 목록", ["악성코드"]), ("네트워크", ["네트워크"]), ("행위 (실행 중인 서비스의 권한)", ["행위"]), ("무결성", ["무결성"]),
         ("SOC 특화: 데이터", ["데이터"]), ("SOC 특화: SOAR", ["SOAR"]), ("SOC 특화: AI", ["AI"])]
STEP = {"권한": "step05.js authz", "세션": "step05.js sess", "로그인": "step05.js login", "CSRF": "step05.js csrf", "입력": "step05.js inj", "경로": "step05.js path",
        "본문": "step05.js body", "SSRF": "step05.js ssrf", "전송": "step05.js tls", "XSS": "step05.js xss", "데이터": "step05.js data", "SOAR": "step05.js soar",
        "AI": "step05.js ai", "비밀": "host_checks.py secrets · static_checks.py", "네트워크": "host_checks.py network", "행위": "host_checks.py behavior",
        "무결성": "host_checks.py integrity", "SAST": "static_checks.py · bandit.json", "악성코드": "static_checks.py", "SCA": "pip-audit.json"}
# 처음 실행에서 실패했고 고친 뒤 다시 통과한 항목(항목 글의 일부 → 무엇을 고쳤는지). docs/STEP05_REPORT.md의 결함 번호
FIXED = {"호스트 방화벽(ufw)": "VM 설정: ufw 켬(22·8443·1514·1515는 실습망, 514는 db2만)", "보호 대상·잘못된 대상": "F2 대상 형식 검사", "(chunked) 본문": "F3 본문 크기 제한", "읽기 전에 413": "F3 본문 크기 제한", "이동 주소가 바깥 사이트": "F4 돌아갈 주소 제한",
         "고약한 값": "F5 숫자 검증", "soc.db(+WAL)": "F1 비밀번호 교체(옛 값은 기록에 남아 있으나 무효)", "백업 묶음 전체": "F1 비밀번호 교체(옛 값은 기록에 남아 있으나 무효)",
         "journald(모든 유닛": "F1 비밀번호 교체(옛 값은 기록에 남아 있으나 무효)", "events.db(+WAL)": "F1 비밀번호 교체(옛 값은 기록에 남아 있으나 무효)",
         "HNSOC_VERIFY_PW 줄": "F1 마스킹 이름 추가", "sudo --preserve-env": "F1 실행기 수정", "systemd 격리 노출 점수": "F6 격리 지시어 추가", "감사 기록은 추가만 됨": "F7 변경 금지 트리거"}
# v1.1.0 릴리스 전 재점검(12-15)에서 bandit을 다시 돌려 나온 것: 검증 도구가 root로 /tmp의 고정 경로에 파일을 썼다(B108)
FIXED["bandit: MEDIUM은"] = "v1.1.0 재점검: 그림 검사 도구의 고정 임시 파일 경로를 tempfile로"
# 확인하지 못한 것. 통과로 세지 않는다
UNCHECKED = {"악성코드": [("백신 검사", "clamscan이 설치돼 있지 않음. 파일 종류·실행 권한·난독화 여부만 확인")],
             "전송": [("자동 스캐너(ZAP 등)로 한 점검", "하지 않음. 직접 쓴 요청으로만 확인")],
             "SSRF": [("주소 검사와 실제 접속 사이에 DNS 응답이 바뀌는 경우", "설치본에서 확인하지 않음. 2026-12-25에 이름을 한 번만 풀어 검사한 주소로 연결하게 고치고 자동 시험을 더함")],
             "네트워크": [("다른 장비에서 본 열린 포트(외부 스캔)", "하지 않음. 이 VM 안에서 본 수신 목록으로만 확인")],
             "무결성": [("DB 파일을 직접 고친 경우의 감지", "수단 없음(한계). 트리거는 제품을 거친 변경만 막음")],
             "AI": [("다른 주입 문구·다른 모델에서의 동작", "주입 문구 1종, Provider 1개(claude_cli)로만 확인. 대응 실행 차단은 모델과 무관하게 서버가 함")],
             "로그인": [("여러 주소에서 나눠 보내는 비밀번호 대입", "주소별·계정별 잠금만 있음. 계정 잠금으로 5분간 정상 사용자도 막힘(설계상 절충)")]}


CURRENT = len(sys.argv) == 1 or DAY == "2027-01-01"
if CURRENT:
    EV = os.path.join(REPO, "evidence", "release-1.5.0")
    DAY = "2027-01-01"
    TESTED = "v1.5.0(검증판, 설치·브라우저별 커밋은 VERIFICATION.md 참조)"
    FIXED = {}
    UNCHECKED["AI"] = [("다른 문구와 모델에서의 동작", "격리한 로컬 모델 한 종류만 확인")]
    AREAS.append(("검사 도구와 정리", ["화면", "정리"]))
    STEP.update({"화면": "step05.js trust", "정리": "step05.js off"})


def read(path):
    """TSV 한 줄 → (결과, 묶음, 실행마다 달라지는 수를 뺀 항목)."""
    for line in open(path, encoding="utf-8"):
        res, group, item = (line.rstrip("\n").split("\t") + ["", ""])[:3]
        if CURRENT and (res not in ("PASS", "FAIL") or group not in STEP or not item):
            raise ValueError(f"검사 결과 형식 확인 필요: {group}")
        if res == "PASS" and item.startswith("기록:"):
            continue
        if not CURRENT and (group == "정리" or item.startswith("기록:") or item.startswith("정리:")):
            continue
        item = re.sub(r"\(작업 폴더, HEAD [0-9a-f]+\)", "(작업 폴더)", item).replace("|", "/")
        for pat, word in ((r"증거 스냅샷 \d+건", "증거 스냅샷 전체"), (r"커밋 \d+개", "모든 커밋"), (r"저장소 \d+개 파일", "저장소의 모든 파일")):
            item = re.sub(pat, word, item)  # 사건·커밋이 생길 때마다 느는 수는 문서에 넣지 않는다
        yield res, group, RENAMED.get(item, item)


def rows():
    out = collections.defaultdict(list)
    for res, group, item in read(os.path.join(EV, "step05-results.tsv")):
        fixed = next((why for key, why in FIXED.items() if key in item), None)
        out[group].append((item, "FAIL" if res == "FAIL" else f"수정함 — {fixed}" if fixed else "PASS"))
    if CURRENT:
        missing = {g for _, groups in AREAS for g in groups if g != "SCA" and not out[g]}
        if len(out["AI"]) < 6:
            out["AI"].append(("로컬 모델 응답 후 권한과 인용 대조 전체", "미확인 — 선행 분석 실패 또는 기록 부족"))
        if missing:
            raise ValueError(f"점검 결과가 누락된 분야: {sorted(missing)}")
    audit = json.load(open(os.path.join(EV, "pip-audit.json"), encoding="utf-8"))
    deps = audit["dependencies"] if isinstance(audit, dict) else audit
    if CURRENT and (not deps or any("vulns" not in d or d.get("skip_reason") for d in deps)):
        raise ValueError("의존성 검사가 불완전합니다")
    vulns = sum(len(d.get("vulns", [])) for d in deps)
    out["SCA"].append((f"고정된 가상환경 패키지 {len(deps)}개에 알려진 취약점이 없음(pip-audit)", "PASS" if vulns == 0 else "FAIL"))
    # 고정 파일: 요구 사항마다 정확한 버전(==)과 sha256 해시가 있어야 한다. 처음 점검 때는 범위 지정이라 미확인이었다
    reqs = re.split(r"\n(?=\S)", re.sub(r"(?m)^#.*\n", "", open(os.path.join(REPO, "requirements.txt"), encoding="utf-8").read()).strip())
    pinned = [r for r in reqs if re.match(r"[A-Za-z0-9_.-]+==\S+", r) and "--hash=sha256:" in r]
    out["SCA"].append((f"의존성 {len(reqs)}개가 모두 정확한 버전과 sha256 해시로 고정됨(requirements.txt)",
                       "수정함 — STEP 02 보완: pip-compile로 버전·해시 고정" if reqs and len(pinned) == len(reqs) else "FAIL"))
    bandit = json.load(open(os.path.join(EV, "bandit.json"), encoding="utf-8"))
    sev = collections.Counter(r["issue_severity"] for r in bandit["results"])
    out["SAST"].append((f"bandit: 심각도 HIGH 0건(MEDIUM {sev['MEDIUM']}건은 전수 판정, VERIFICATION.md)", "PASS" if sev["HIGH"] == 0 else "FAIL"))
    return out


def main():
    data, n = rows(), collections.Counter()
    # AI 묶음은 뺀다: 격리된 시험 환경의 AI는 가짜 CLI라서 '실제 AI 요청'을 다시 한 것이 아니다
    again = {(g, item): res for res, g, item in read(RECHECK) if g != "AI"} if not CURRENT and os.path.exists(RECHECK) else {}
    known = {(g, item) for _, groups in AREAS for g in groups for item, _ in data.get(g, [])}      # 문서에 실리는 행만 센다
    redone = {k for k in known if again.get(k) == "PASS"}
    md = ["# 보안 검사 결과", "", f"STEP 05(Security Assurance)에서 설치된 콘솔과 이 VM에 실제로 해 본 점검의 결과다. 마지막 전체 실행: {DAY}, 시험한 판: {TESTED}.",
          *([f"그 뒤 {RECHECK_DAY}에 {RECHECK_ON}에서 {len(redone)}행을 다시 확인했고, 그 행의 '확인한 날'에 재확인이라고 적었다. 나머지는 {TESTED[:6]}의 결과다."] if redone else []),
          "결과는 셋 중 하나와 FAIL이다. **PASS** 실제로 확인해 통과 · **수정함** 결함을 찾아 고친 뒤 다시 통과 · **미확인** 확인하지 못함(통과로 세지 않음) · **FAIL** 지금도 통과하지 못함.",
          "세부 값(건수·시간·응답 코드)은 `evidence/release-1.5.0/step05-results.tsv`, 고치기 전의 결과는 `evidence/step05/first-run/`, 결함과 수정 내용은 `docs/STEP05_REPORT.md`에 있다.",
          "이 문서는 `python3 scripts/security/report.py`가 만든다. 손으로 고치지 않는다.", ""]
    if CURRENT:
        md[2] = f"시험한 판: {TESTED}. {DAY}에 GitHub Actions의 격리 Ubuntu에서 실행했다."
        md[4] = "공개 기록은 `evidence/release-1.5.0/step05-results.tsv`의 결과·분야·항목으로 제한한다. 초기 실패와 재검증은 VERIFICATION.md에 기록했다."
    for title, groups in AREAS:
        md += [f"## {title}", "", "| 항목 | 결과 | 확인한 날 | 근거 |", "|---|---|---|---|"]
        for g in groups:
            for item, res in data.get(g, []):
                md.append(f"| {item} | {res} | {DAY}{f', 재확인 {RECHECK_DAY}' if (g, item) in redone else ''} | `{STEP[g]}` |")
                n[res.split(" ")[0]] += 1
            for item, why in UNCHECKED.get(g, []):
                md.append(f"| {item} | 미확인 — {why} | - | - |")
                n["미확인"] += 1
        md.append("")
    open(os.path.join(REPO, "docs", "SECURITY_CHECKS.md"), "w", encoding="utf-8").write("\n".join(md))
    print(dict(n), "재확인", len(redone))
    if CURRENT and (n["FAIL"] or sum(not res.startswith("미확인") for _, res in data["AI"]) < 6):
        raise SystemExit(1)
    for k, res in again.items():      # 다시 했을 때 실패했거나 예전 문서에 없는 행은 사람이 보고 판단한다
        if res != "PASS" or k not in known:
            print(res, *k, sep=" | ")


if __name__ == "__main__":
    main()
