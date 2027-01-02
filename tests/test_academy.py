import json
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from soc import auth, db
from soc.academy import course, records
from soc.academy.assessment import exam, grade, summary


@pytest.mark.parametrize('n',range(1,25))
def test_independent_check(n):
    # 문항 생성기에서 답을 가져오지 않고 원자료와 별도 식으로 두 언어의 모든 선택지를 다시 푼다.
    for lang in (False,True):
        u=course(lang)[n-1]
        assert len(u['cases'])==2 and all(x!=y for x,y in zip(*u['cases']))
        for t, (scene, fact, check, evidence, principle) in enumerate(u['cases']):
            given, q=exam(n,t,lang)
            assert given==scene
            assert all(set(item['options']) == {case[i+1] for case in u['cases']}
                       for i,item in enumerate(q[:4]))
            assert all(answer in item['why'] for answer,item in zip((fact,check,evidence,principle),q[:4]))
            a,b=10+(n+t*5)%6,1+(n+t)%4
            if n in (14,21,24):
                a+=24
            expected={3:a,6:b,10:a+b*4,11:9+b,13:5-b,21:(b+a)*.5,24:180-b-a}.get(n,a-b)
            assert q[4]['prompt']==u['calc'].format(a=a,b=b)
            answers=[str(item['options'].index(val)) for item,val in zip(q,[fact,check,evidence,principle])]
            answers.append(str(expected))
            assert grade(q,answers)==[]
            for i in range(5):
                wrong=answers.copy()
                wrong[i]=str(1-int(wrong[i])) if i<4 else '-1'
                assert grade(q,wrong)==[i]


@pytest.fixture
def student(tmp_path):
    c=db.open_soc(str(tmp_path/'soc'))
    auth.create_user(c,'student','only-a-fixture-1','viewer')
    records.init(c)
    yield SimpleNamespace(db=c,user={'id':1},lang='ko',audit=lambda *a,**k: None)
    c.close()


def test_reveal_conflict_and_badges(student):
    def send(op,rev,demo=False,**kw):
        records.update(student,demo,dict(unit=1,rev=rev,op=op,**kw))
    send('predict',0,prediction='?')
    send('reveal',1)
    with pytest.raises(HTTPException) as conflict:
        send('retry',1)
    assert conflict.value.status_code==409
    answers=lambda t:[q['key'] for q in exam(1,t,False)[1]]
    with pytest.raises(HTTPException):
        send('grade',2,answers=answers(0))
    send('retry',2)
    send('grade',3,answers=answers(1))
    send('retry',4)
    send('reveal',5)
    send('predict',0,True,prediction='0')
    send('grade',1,True,answers=answers(0))
    assert not summary(records.read(student,True))['done']
    result=summary(records.read(student,False))
    assert result['done']=={1} and result['review']==[1]
    assert not auth.setting(student.db,'lab:student')


def test_project_and_damaged_file(student):
    records.update(student,False,dict(op='work',rev=0,fields=['E1']*60))
    row=records.work(student.db,1)
    records.mark(student,row,dict(scores=[8]*10,revision=1))
    state=records.read(student,False)
    assert state['project'] and summary(state)['level']==1
    with pytest.raises(HTTPException):
        records.update(student,False,dict(op='restore',rev=2,backup={'data':{'project':True}}))
    assert records.read(student,False)==state
    auth.set_setting(student.db,records.key(student,False),{'broken':1})
    with pytest.raises(HTTPException):
        records.update(student,False,dict(op='predict',rev=0))
    assert auth.setting(student.db,records.key(student,False))=={'broken':1}


def copy_of(student, owner=True):
    """화면에서 내려받는 진도 파일. owner=False는 v1.5.0까지의 파일(주인 표시가 없다)."""
    from soc.routes import academy
    data = json.loads(academy.export(student).body)
    if not owner:
        data = records.sealed(student.db, {k: data['data'][k] for k in ('units', 'last', 'project')})
    return data


def earned(student):
    """1단원을 통과하고, 2단원은 해설을 열었고, 프로젝트 평가를 받은 학습자."""
    def send(op, unit, **kw):
        records.update(student, False, dict(unit=unit, rev=records.read(student, False)['rev'], op=op, **kw))
    for unit in (1, 2):
        send('predict', unit, prediction='?')
    send('grade', 1, answers=[q['key'] for q in exam(1, 0, False)[1]])
    send('reveal', 2)
    records.update(student, False, dict(op='work', rev=records.read(student, False)['rev'], fields=['E1'] * 60))
    records.mark(student, records.work(student.db, student.user['id']), dict(scores=[9] * 10, revision=1))


def wiped(student):
    student.db.execute("DELETE FROM settings WHERE key=?", (records.key(student, False),))


def test_my_own_progress_file_brings_everything_back(student):
    earned(student)
    before, file = records.read(student, False), copy_of(student)
    assert 'student' not in json.dumps(file)                  # 이름은 파일에 들어가지 않는다
    wiped(student)
    assert records.update(student, False, dict(op='restore', rev=0, backup=file))['restored'] == 'all'
    after = records.read(student, False)
    assert {k: after[k] for k in ('units', 'last', 'project')} == {k: before[k] for k in ('units', 'last', 'project')}
    assert 'owner' not in after and after['project'] and summary(after)['done'] == {1}


def test_another_learners_file_gives_nothing(student):
    """v1.5.0까지: 이 SOC에서 만든 파일이면 누구의 것이든 합격, 강사 평가, 등급이 그대로 옮겨졌다."""
    earned(student)
    file = copy_of(student)
    auth.create_user(student.db, 'other', 'only-a-fixture-3', 'viewer')
    student.user = {'id': student.db.execute("SELECT id FROM users WHERE username='other'").fetchone()[0]}
    with pytest.raises(HTTPException) as denied:
        records.update(student, False, dict(op='restore', rev=0, backup=file))
    assert denied.value.status_code == 422
    assert records.read(student, False) == dict(rev=0, units={}, project=False, last=0)


def test_a_new_account_with_the_old_number_is_another_person(student):
    earned(student)
    file, c = copy_of(student), student.db
    c.execute('DELETE FROM users WHERE id=1')
    auth.create_user(c, 'replacement', 'only-a-fixture-2', 'viewer')
    c.execute('UPDATE users SET created=created+1')
    with pytest.raises(HTTPException) as denied:
        records.update(student, False, dict(op='restore', rev=0, backup=file))
    assert denied.value.status_code == 422


def test_a_file_without_an_owner_gives_no_credit(student):
    """예전 파일은 누구의 것인지 알 수 없다. 공부한 단원과 위치만 되살리고 합격과 강사 평가는 되살리지 않는다."""
    earned(student)
    old = copy_of(student, owner=False)
    wiped(student)
    assert records.update(student, False, dict(op='restore', rev=0, backup=old))['restored'] == 'study'
    after = records.read(student, False)
    assert set(after['units']) == {'1', '2'} and after['last'] == 2
    assert not after['project'] and not summary(after)['done'] and {r['phase'] for r in after['units'].values()} == {'review'}
    # 다시 풀면 합격할 수 있다
    records.update(student, False, dict(op='retry', unit=1, rev=1))
    records.update(student, False, dict(op='grade', unit=1, rev=2, answers=[q['key'] for q in exam(1, 1, False)[1]]))
    assert summary(records.read(student, False))['done'] == {1}


def test_an_old_file_does_not_touch_what_is_already_earned(student):
    earned(student)
    old, before = copy_of(student, owner=False), records.read(student, False)
    assert records.update(student, False, dict(op='restore', rev=before['rev'], backup=old))['restored'] == 'none'      # 더한 것이 없으면 복원했다고 하지 않는다
    assert records.read(student, False) == dict(before, rev=before['rev'] + 1)


def test_an_owner_mark_cannot_be_written_by_hand(student):
    earned(student)
    file = copy_of(student)
    for change in (dict(owner='x'), dict(owner=None)):
        with pytest.raises(HTTPException) as denied:
            records.update(student, False, dict(op='restore', rev=records.read(student, False)['rev'], backup=dict(file, data=dict(file['data'], **change))))
        assert denied.value.status_code == 400


def test_invalid_null_is_not_a_new_student(student):
    auth.set_setting(student.db, records.key(student, False), None)
    with pytest.raises(HTTPException) as conflict:
        records.read(student, False)
    assert conflict.value.status_code == 409


def test_reused_account_id_has_no_credit_or_worksheet(student):
    c = student.db
    for demo in (True, False):
        records.update(student, demo, dict(unit=2, rev=0, op='predict', prediction='?'))
    records.update(student, False, dict(op='work', rev=1, fields=['E2']*60))
    c.execute('DELETE FROM users WHERE id=1')
    auth.create_user(c, 'replacement', 'only-a-fixture-2', 'viewer')
    assert c.execute('SELECT id FROM users').fetchone()[0] == 1
    assert not records.work(c, 1)
    for demo in (True, False):
        assert not records.read(student, demo)['units']


def test_demonstration_cannot_mark_a_real_submission(student, monkeypatch):
    from soc.routes import academy

    student.form = dict(op='mark', demo=True, revision=1, scores=[10]*10)
    monkeypatch.setattr(academy, 'submission', lambda *a: pytest.fail("demo opened a learner worksheet"))
    with pytest.raises(HTTPException) as denied:
        academy.save(student)
    assert denied.value.status_code == 403
