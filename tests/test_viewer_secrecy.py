"""권한이 낮은 사람은 어떤 검색으로도 가려진 값을 알아낼 수 없는가.

가려지는 값만 다르고 나머지가 똑같은 두 세상을 만든다. 두 세상의 답이 하나라도 다르면, 그 질문으로 값을 알아낼 수 있다는 뜻이다.
걸린 시간은 여기서 재지 않는다: 사본의 색인(test_maskcheck)과 답하는 시간 맞추기(test_web)가 맡는다."""
import json
import random
import time

import pytest

from soc import db, maskcheck, store
from soc.normalize import INSERT_SQL, normalize

SHAPES = ["login ok for deploy password={s} from desk{i} sshd", "sudo: deploy : COMMAND=/usr/bin/mysql -p{s} shop{i}", "mail to {s}@corp.example sent item{i}",
          "GET /api?token={s}&page={i} HTTP/1.1", "session opened for user deploy sshd item{i}", "비밀번호 password: {s} 확인 {i}"]


def world(tmp, name, words, now, checked):
    (tmp / name).mkdir()
    ev = db.init_events(str(tmp / name / "events.db"))
    rows = []
    for i in range(120):
        d = {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S.000+0000", time.gmtime(now / 1000 - i * 60)), "id": f"1.{i}", "agent": {"id": f"00{i % 3 + 1}", "name": f"n{i % 3}"},
             "rule": {"id": str(5700 + i % 4), "level": 3 + i % 9, "description": "token={s} seen".format(s=words[i % 7]) if i % 11 == 0 else "sshd: attempt"},
             "data": {"srcip": "203.0.113.7", "srcuser": f"{words[i % 7]}@corp.example" if i % 13 == 0 else "deploy"}, "location": "/var/log/auth.log",
             "full_log": SHAPES[i % len(SHAPES)].format(s=words[i % 7], i=i)}
        rows.append(normalize(json.dumps(d), "alert" if i % 2 else "event", "f", i, now, False))
    ev.executemany(INSERT_SQL, rows)
    if checked:
        maskcheck.new_rows(ev, 10_000 if checked == "all" else 50)
    ev.close()
    return db.open_soc(str(tmp / name / "soc.db"), str(tmp / name / "events.db"))


def answers(c, f):
    """화면이 이 조건으로 보여 줄 수 있는 모든 것. 거절도 답이다."""
    out = []

    def ask(fn):
        try:
            out.append(fn())
        except store.QueryError as e:
            out.append(("거절", str(e)))
    rows = lambda rs: [store.masked_columns({k: v for k, v in {**dict(r), "uid": store.public_uid(r, False) if "id" in r.keys() else None}.items()}) for r in rs]
    with_hits = []
    ask(lambda: with_hits.append(1) or [store.search(c, f, 500)[1], rows(store.search(c, f, 500)[0])])
    ask(lambda: store.histogram(c, f))
    ask(lambda: store.count(c, f))
    ask(lambda: rows(store.alerts(c, f)[0]))
    ask(lambda: rows(store.alert_groups(c, f)))
    ask(lambda: [rows(store.live(c, 0, f)[0]), store.live(c, 0, f)[1]])

    def page():
        with store.matched(c, f) as g:
            return [rows(store.search(c, g, 500)[0]), store.histogram(c, g), len(store.facets(c, g, ("agent_name", "rule_id"))[0]["rule_id"])]
    ask(page)
    return json.loads(json.dumps(out, default=str))


@pytest.mark.parametrize("checked", ["all", "some", None])
def test_two_worlds_that_differ_only_in_hidden_values_answer_the_same(tmp_path, checked):
    now, rnd = int(time.time() * 1000), random.Random(5)
    letters = "abcdefghjkmnpqrstuvwxyz"
    make = lambda: ["".join(rnd.choice(letters) for _ in range(7)) + str(rnd.randint(10, 99)) for _ in range(7)]
    a, b = make(), make()
    one, two = world(tmp_path, "one", a, now, checked), world(tmp_path, "two", b, now, checked)
    span, asked = {"from": str(now - 86400_000), "to": str(now)}, 0
    guesses = [*a, *b, *(w[:3] + "*" for w in a), *(w[:1] + "*" for w in b), a[0].upper(), f"password {a[0]}", f'"password {a[0]}"', f'"{a[1]} shop1"', f"sshd OR {a[2]}",
               f"{a[0]} OR masked", "h* OR masked", "masked", "secret", "sshd", "deploy", "password", "token", "item4", f"{a[3]} corp", f'"p{a[1]}"', "★", '"password from"', '"for deploy from desk0"']
    for q in guesses:
        for more in ({}, {"kind": "alert"}, {"level": "5"}):
            f = {"q": q, **span, "masked_only": "1", **more}
            assert answers(one, f) == answers(two, f), (q, more)
            asked += 1
    for key in ("user", "ip", "location", "agent_name", "group"):
        for v in (f"{a[0]}@corp.example", f"{b[0]}@corp.example", "nobody@corp.example", "deploy"):
            f = {key: v, **span, "masked_only": "1"}
            assert answers(one, f) == answers(two, f), (key, v)
    assert asked == len(guesses) * 3
    # 시험이 무는지: 분석가의 눈으로 물으면 두 세상은 다르다
    assert store.count(one, {"q": a[0], **span}) != store.count(two, {"q": a[0], **span})


def test_a_guess_is_not_masked_line_by_line(tmp_path, monkeypatch):
    """맞힌 짐작에서만 줄마다 마스킹하면 걸린 시간이 답이 된다. 사본이 있으면 어떤 검색도 줄마다 마스킹하지 않는다."""
    now = int(time.time() * 1000)
    c = world(tmp_path, "one", ["hunter42x"] * 7, now, "all")
    calls = []
    monkeypatch.setattr(store, "visible", lambda *a: calls.append(a) or 0)
    c.create_function("hn_visible", 3, lambda *a: calls.append(a) or 0)
    f = {"q": "hunter42x", "from": str(now - 86400_000), "to": str(now), "masked_only": "1"}
    with store.matched(c, f) as g:
        assert store.search(c, g)[0] == [] == store.alerts(c, g)[0] == store.alert_groups(c, g)
    assert store.live(c, 0, f)[0] == [] and calls == []
