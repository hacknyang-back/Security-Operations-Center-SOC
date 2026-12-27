"""모델 시험(soc_model.py)의 짧은 판: 한 번 깨졌던 이야기와, 늘 같은 무작위 이야기 몇십 개. 안전장치를 빼면 모델이 알아채는지도 본다.

발행 전의 긴 판:  python -m tests.soc_model --minutes 50 --workers 4 --out broken/"""
import json
import logging
import os
from pathlib import Path

import pytest
from hypothesis import seed
from hypothesis.stateful import run_state_machine_as_test

from soc import ingest, soar, store

from . import soc_model as m

STORIES = sorted((Path(__file__).parent / "broken").glob("*.json"))
pytestmark = pytest.mark.filterwarnings("ignore")


@pytest.fixture(autouse=True)
def quiet():
    logging.disable(logging.CRITICAL)
    yield
    logging.disable(logging.NOTSET)


def story(name):
    return json.loads((Path(__file__).parent / "broken" / f"{name}.json").read_text())["story"]


@pytest.mark.parametrize("file", STORIES, ids=lambda f: f.stem)
def test_a_story_that_broke_a_rule_once_does_not_any_more(file):
    assert m.replay(json.loads(file.read_text())["story"]) == ""


def test_made_up_stories():
    """늘 같은 이야기들. SOC_MODEL_EXAMPLES로 씨앗마다의 수를 바꾼다."""
    m.COUNTS.clear()
    for n in range(3):
        run_state_machine_as_test(seed(n)(m.machine()), settings=m.settings_for(int(os.environ.get("SOC_MODEL_EXAMPLES", 25)), print_blob=False))
    for k in ("명령을 보냄", "attack", "cut", "rotate", "die 중간에", "lock 중간에", "full 중간에", "도중에 cancel", "도중에 approve", "stop-web"):
        assert m.COUNTS.get(k), (k, m.COUNTS)       # 이야기가 정말 그곳까지 갔는가


# ---- 안전장치를 하나씩 뺀다 -------------------------------------------------------------
def test_without_comparing_the_bytes_before_the_place(monkeypatch):
    monkeypatch.setattr(ingest, "MARK", 0)
    monkeypatch.setattr(ingest.Tail, "_ingest_chunk", unmarked(ingest.Tail._ingest_chunk))
    assert "R1" in m.replay(story("cut-and-refilled"))


def unmarked(real):
    class Never(bytes):
        def __add__(self, other):
            return Never()

        def __getitem__(self, k):
            return Never()

    def f(self, *a, **k):
        r = real(self, *a, **k)
        self.mark = Never()
        return r
    return f


def test_without_keeping_a_second_alert_of_the_same_number(monkeypatch):
    monkeypatch.setattr(ingest.Tail, "_same_id_other_line", lambda self, rows: 0)
    assert "저장되지 않음" in m.replay([["log", "001", "same-id"]])


def test_without_one_transaction_for_lines_and_place(monkeypatch):
    """읽은 자리를 로그와 따로 적으면, 그 사이에 꺼질 때 잃거나 건너뛴다."""
    real = ingest.Tail._ingest_chunk

    def first_the_place(self, data, base, file_id, final=False, inode=None, again=None):
        self._save_checkpoint(inode or self.inode, base + data.rfind(b"\n") + 1, file_id)
        return real(self, data, base, file_id, final, inode, again)
    monkeypatch.setattr(ingest.Tail, "_ingest_chunk", first_the_place)
    assert any("저장되지 않음" in m.replay([["attack", "001"], ["ingest", ["die", k]]]) for k in range(2, 12))


def test_without_looking_for_another_block_of_the_same_target(monkeypatch):
    monkeypatch.setattr(soar, "_blocks", lambda c, since: [])
    assert "다시 차단함" in m.replay(story("approve-while-sending"))


def test_without_watching_blocks_nobody_waits_for(monkeypatch):
    monkeypatch.setattr(soar, "watch_unblocks", lambda c, now=None: None)
    assert "아무도 알리지 않음" in m.replay(story("cancelled-while-blocked"))
    assert "아무도 알리지 않음" in m.replay(story("crash-after-sending"))


def test_without_ordering_the_release_after_the_block(monkeypatch):
    monkeypatch.setattr(soar, "_released", lambda ctx, p, resp: soar._ar_alert(ctx, p, resp, "delete"))
    assert "R4" in m.replay(story("block-again-at-once"))


def test_without_comparing_what_was_approved(monkeypatch):
    monkeypatch.setattr(soar, "_hash", lambda *a: "same")
    assert "다른" in m.replay([["ask", "001", 0, 0, None], ["approve-changed", 0]])


def test_without_the_approval_step(monkeypatch):
    real = soar.load_playbooks

    def no_approval(cfg):
        got = real(cfg)
        got["pb-block-ip"]["steps"] = [s for s in got["pb-block-ip"]["steps"] if s.get("type") != "approval"]
        return got
    monkeypatch.setattr(soar, "load_playbooks", no_approval)
    assert m.replay([["ask", "001", 0, 0, None]]) == ""                  # 단계가 빠져도 실행기가 승인 기록을 따로 본다
    monkeypatch.setitem(soar.ACTIONS[m.BLOCK], "permission", "auto")
    assert "승인하지 않은" in m.replay([["ask", "001", 0, 0, None]])


def test_without_closing_what_a_dead_worker_left(monkeypatch):
    monkeypatch.setattr(soar, "mark_interrupted", lambda c: 0)
    stories = [[["ask", "001", 0, 0, None], ["approve", 0, ["die", k], []]] for k in range(5, 60, 5)]
    assert not any(m.replay(s) for s in stories)            # 안전장치가 둘이다: 다시 뜰 때, 그리고 도는 동안
    monkeypatch.setattr(soar, "close_orphans", lambda c: 0)
    assert any("남아 있음" in m.replay(s) for s in stories)


@pytest.mark.parametrize("name, story", [("waiting_for_correlation", [["attack", "001"], ["stall", 3]]), ("ingest_gaps", [["log", "001", "normal"], ["cut", False]])])
def test_without_a_reason_to_worry_on_the_screen(monkeypatch, name, story):
    monkeypatch.setattr(store, name, {"waiting_for_correlation": lambda c, cur: None, "ingest_gaps": lambda c, since: (0, 0)}[name])
    assert "R2" in m.replay(story)


def test_a_long_story_is_shortened_to_what_breaks_the_rule(monkeypatch):
    monkeypatch.setattr(ingest.Tail, "_same_id_other_line", lambda self, rows: 0)
    got, broke = m.shorten([["attack", "001"], ["wait", 1], ["log", "001", "same-id"], ["ingest", ["lock", 3]]])
    assert "저장되지 않음" in broke and got == [["log", "001", "same-id"]]
