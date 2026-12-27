"""정답을 먼저 적은 이야기(stories.py)로 매번 채점하는 짧은 판. 긴 판은 tests/scorecard.py --n 3000.

사건이 있기만 하면 통과하지 않는다: 공격마다 사건이 꼭 하나이고, 그 공격의 경보가 모두 들어 있고, 남의 것이 섞이지 않아야 한다."""
import collections
import logging

import pytest

from . import stories
from .scorecard import NOW

HARD = dict(stories.HARD)
LIMIT = {"주소마다 한 번씩 여러 시간", "하루 24건 아래로 두드리기"}      # 놓치는 줄 알면서 적어 둔 것(docs/RULES.md)


@pytest.fixture(autouse=True)
def quiet():
    logging.disable(logging.CRITICAL)
    yield
    logging.disable(logging.NOTSET)


@pytest.mark.parametrize("first", range(0, 80, 20))
def test_every_attack_becomes_exactly_one_incident(tmp_path, monkeypatch, first):
    import time
    start, real = time.time(), time.time
    monkeypatch.setattr(time, "time", lambda: NOW / 1000 + real() - start)
    for seed in range(first, first + 20):
        s = stories.make(seed, NOW)
        got = stories.run(s, str(tmp_path / str(seed)))
        n, kinds = got["n"], got["kinds"]
        bad = {k: n[k] for k in ("잃은 줄", "겹친 줄", "지어낸 줄", "틀린 칸", "더 쪼갠 사건", "섞인 사건", "남의 증거", "상관없는 관련 로그", "못 찾은 딸린 줄", "틀린 검색", "틀린 점수") if n[k]}
        missed = {k: v for (k, what), v in kinds.items() if what == "놓침" and v and k not in LIMIT}
        false = {k: v for k, v in got["false"].items() if k not in HARD}
        moves = 3 if "노드 사이 이동" in s.traits else 0      # 이동은 세 단계까지만 잇는다
        assert not bad and not missed and not false and n["사건에 빠진 경보"] <= moves and n["기록된 깨진 줄"] == n["깨진 줄"], (seed, bad, missed, false, got["wrong"][:10])


def test_the_answer_key_notices_a_product_that_is_wrong(tmp_path, monkeypatch):
    """채점이 정말 틀린 것을 알아채는가: 제품을 일부러 망가뜨리면 점수가 나빠져야 한다."""
    from soc import correlate, incidents
    seeds = range(8)
    base = [stories.run(stories.make(i, NOW), str(tmp_path / f"a{i}"), enrich=False)["n"] for i in seeds]
    assert sum(b["놓친 공격"] + b["사건에 빠진 경보"] for b in base) <= sum(b["공격"] for b in base) // 4
    with monkeypatch.context() as m:                       # 증거를 하나씩만 붙인다: '증거가 하나라도 있으면 통과'하는 시험은 이것을 모른다
        real = incidents.add_evidence
        m.setattr(correlate.incidents, "add_evidence", lambda c, i, uids, *a, **k: real(c, i, list(uids)[:1], *a, **k))
        worse = [stories.run(stories.make(i, NOW), str(tmp_path / f"b{i}"), enrich=False)["n"] for i in seeds]
    assert sum(b["사건에 빠진 경보"] for b in worse) > 10
    with monkeypatch.context() as m:                       # 출발지를 보지 않고 묶는다
        m.setitem(correlate.BY_ID["auth_bruteforce"], "key", lambda a: ("ip:all", "1=1", []))
        mixed = sum((stories.run(stories.make(i, NOW), str(tmp_path / f"c{i}"), enrich=False)["n"] for i in range(30)), collections.Counter())
    assert mixed["남의 증거"] + mixed["잘못 울린 사건"] > 5
