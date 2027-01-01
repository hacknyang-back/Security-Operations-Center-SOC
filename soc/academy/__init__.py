"""교육 전용 자료. 운영 로그, 사용자 권한, 대응 코드와 독립적으로 읽는다."""
from functools import cache
from pathlib import Path

PATHS = ('sources alerts explorer health explorer explorer agents health rules incidents explorer alerts '
         'correlation incidents incidents mitre playbooks runs runs incidents metrics ai reports incidents').split()
PARTS = ('보안 관제 입문|로그 수집과 관찰|탐지와 분석|사건 조사|대응과 복구|실무 종합',
         'SOC basics|Collection and observation|Detection and analysis|Investigation|Response and recovery|Applied practice')
LEVELS = ('관제 입문생|로그 관찰자|로그 분석원|초급 관제 분석가|사건 조사관|대응 분석가|수석 관제 분석가|센티넬 마스터',
          'SOC trainee|Log observer|Log analyst|Junior analyst|Investigator|Response analyst|Senior analyst|Sentinel master')
CASES = (
    ('09:00 A·B 수신 → 09:12 B 연결 중단 → 10:20 B 경보 0건. A 수신은 계속된다.',
     '09:00 A and B reporting → 09:12 B disconnected → 10:20 zero alerts on B. A still reports.'),
    ('11:00 승인 배포 시작 → 11:03 파일 변경 경보 E2. 승인 경로와 실제 파일 대조 기록은 없다.',
     '11:00 approved deployment → 11:03 file change E2. No comparison with approved paths.'),
    ('12:00 A의 작업자 X 인증 실패 → 12:01 B의 동명 계정 성공. 두 노드는 공유 주소를 쓴다.',
     '12:00 failed login X on A → 12:01 same name succeeds on B. Both nodes share an address.'),
    ('E4 시각 13:00 반입 13:15, E5 시각 13:06 반입 13:07. 13:08 사건 생성, 시계 동기화 자료 없음.',
     'E4 at 13:00 received 13:15, E5 at 13:06 received 13:07. Case opened 13:08. Clock sync unknown.'),
    ('14:00 요청 R1 → 14:04 승인 → 14:05 전송 후 응답 중단. 대상의 651 기록은 아직 없다.',
     '14:00 R1 requested → 14:04 approved → reply lost at 14:05. No 651 observed at target.'),
    ('15:00 적용 E6 → 15:10 동일 대상 해제 E7 → 15:12 서비스 오류 지속. 인접 노드는 정상이다.',
     '15:00 application E6 → 15:10 matching removal E7 → 15:12 service still failing. Neighbor healthy.'))
RUBRIC = (
    ('현재 확인된 사실', 'Verified facts', '자료에 있는 사실만', 'Only recorded facts'),
    ('미확인 사항', 'Unknowns', '확인의 한계 명시', 'Limits of observation'),
    ('관련 증거와 시각', 'Evidence and times', '출처와 순서 대조', 'Source and order'),
    ('가능한 원인 두 가지', 'Two possible causes', '구별되는 가설', 'Distinct hypotheses'),
    ('가설별 반증', 'Counterevidence for each', '각 가설을 뒤집을 관측', 'Falsifier per hypothesis'),
    ('다음 확인 사항', 'Next checks', '우선순위와 이유', 'Priority and rationale'),
    ('권고와 승인 필요 여부', 'Recommendation and approval', '권한과 영향 구분', 'Permission and impact'),
    ('복구 확인 기준', 'Recovery criteria', '효과와 가용성 구분', 'Effect and availability'),
    ('사건 종료 판단', 'Closure decision', '잔여 위험과 담당자', 'Residual risk and owner'),
    ('3분 발표 요약', 'Three-minute briefing', '근거 중심 전달과 질의 응답', 'Evidence and live Q&A'))


@cache
def course(en):
    text = Path(__file__).with_name('en.txt' if en else 'ko.txt').read_text(encoding='utf-8')
    units = []
    for i, block in enumerate(text.strip().split('\n\n')):
        lesson, left, right, calc = block.splitlines()
        title, scene, theory, field, trap, harm, probe = lesson.split('|')
        units.append(dict(id=i+1, title=title, scene=scene, theory=theory, field=field,
                          trap=trap, harm=harm, probe=probe, path='/'+PATHS[i], calc=calc,
                          cases=[left.split('|'), right.split('|')]))
    return units
