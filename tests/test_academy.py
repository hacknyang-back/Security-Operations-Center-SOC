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
