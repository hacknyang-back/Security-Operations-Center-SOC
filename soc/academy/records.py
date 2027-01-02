"""학습 기록은 사용자별로 분리한다. 익명 백업에는 자유 서술, 식별자, 시연 기록을 넣지 않는다."""
import hashlib
import hmac
import json
import secrets
import sqlite3

from fastapi import HTTPException

from .. import auth, db
from .assessment import exam, grade

EMPTY = dict(attempt=0, passed=False, phase='predict', prediction='', wrong=[])


def init(c):
    c.execute("""CREATE TABLE IF NOT EXISTS academy_work(
        owner INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        code TEXT UNIQUE NOT NULL, revision INTEGER NOT NULL, body TEXT NOT NULL, scores TEXT)""")
    # SQLite는 삭제된 마지막 계정 번호를 다시 쓸 수 있다.
    c.execute("""CREATE TRIGGER IF NOT EXISTS academy_forget AFTER DELETE ON users
                 BEGIN DELETE FROM settings WHERE key IN
                 ('academy.student.'||OLD.id, 'academy.demo.'||OLD.id); END""")
    if not auth.setting(c, 'academy.key'):
        c.execute("INSERT OR IGNORE INTO settings VALUES('academy.key',?)", (json.dumps(secrets.token_hex(32)),))


def sign(c, value):
    raw = json.dumps(value, sort_keys=True, separators=(',',':')).encode()
    return hmac.new(auth.setting(c, 'academy.key').encode(), raw, hashlib.sha256).hexdigest()


def sealed(c, data):
    return dict(course='SOC-1', data=data, check=sign(c, ['SOC-1', data]))


def verified(c, envelope):
    if not isinstance(envelope, dict) or envelope.get('course') != 'SOC-1' or not isinstance(envelope.get('data'), dict):
        raise ValueError
    if not hmac.compare_digest(sign(c, ['SOC-1', envelope['data']]), str(envelope.get('check'))):
        raise ValueError
    return envelope['data']


def owner(ctx):
    """이 계정만의 표시. 이름이나 번호가 드러나지 않게 서버의 열쇠로 섞는다. 지운 계정의 번호를 새 계정이 다시 써도 만든 시각이 달라 다른 사람이다."""
    created = ctx.db.execute('SELECT created FROM users WHERE id=?', (ctx.user['id'],)).fetchone()[0]
    return sign(ctx.db, ['academy-owner', ctx.user['id'], created])


def portable(ctx):
    """내려받는 진도 파일. 주인 표시를 함께 봉인해 다른 사람의 진도가 되지 않게 한다."""
    state = read(ctx, False)
    return sealed(ctx.db, dict({k: state[k] for k in ('units', 'last', 'project')}, owner=owner(ctx)))


def key(ctx, demo):
    return f"academy.{'demo' if demo else 'student'}.{ctx.user['id']}"


def read(ctx, demo):
    try:
        missing = object()
        row = auth.setting(ctx.db, key(ctx, demo), missing)
        return verified(ctx.db, row) if row is not missing else dict(rev=0, units={}, project=False, last=0)
    except (ValueError, TypeError, RecursionError):
        raise HTTPException(409, "학습 기록 손상 · 원본 보존")


def work(c, owner):
    return c.execute('SELECT * FROM academy_work WHERE owner=?', (owner,)).fetchone()


def update(ctx, demo, form):
    c = ctx.db
    try:
        # soc.db만 쓴다. ATTACH한 읽기 전용 events.db는 잠그지 않는다.
        c.execute('BEGIN IMMEDIATE')
        state = read(ctx, demo)
        if form.get('rev') != state['rev']:
            raise HTTPException(409, "다른 탭에서 저장했습니다. 새로고침하세요.")
        op, out = form['op'], {}
        if op == 'restore' and not demo:
            restored = verified(c, form['backup'])
            if set(restored) - {'owner'} != {'units','last','project'}:
                raise ValueError
            out['restored'] = 'all'
            if 'owner' not in restored:
                # v1.5.0까지의 파일에는 주인이 없다. 누구의 것인지 알 수 없으므로 합격과 강사 평가는 옮기지 않고, 내게 없는 단원만 더한다
                restored['project'] = False
                restored['units'] = {k: dict(r, passed=False, phase='review' if r['phase']=='passed' else r['phase'])
                                     for k, r in restored['units'].items() if k not in state['units']}
                out['restored'] = 'study' if restored['units'] or restored['last'] and not state['last'] else 'none'
            elif not hmac.compare_digest(restored['owner'], owner(ctx)):
                raise HTTPException(422, "다른 계정의 진도 파일입니다. 아무것도 바꾸지 않았습니다.")
            for k, r in restored['units'].items():
                current = state['units'].get(k)
                if not current or current['attempt'] < r['attempt']:
                    state['units'][k] = r
                    r['passed'] |= bool(current and current['passed'])
                else:
                    current['passed'] |= r['passed']
            state['project'] |= restored['project']
            state['last'] = state['last'] or restored['last']
        elif op == 'work' and not demo:
            fields = form['fields']
            if not isinstance(fields, list) or len(fields)!=60 or any(not isinstance(v,str) or len(v)>800 for v in fields):
                raise ValueError
            from ..masking import mask
            if any(mask(v)[1] for v in fields):
                raise HTTPException(400, "민감한 값을 제외하세요.")
            c.execute("""INSERT INTO academy_work VALUES(?,?,1,?,NULL) ON CONFLICT(owner) DO UPDATE SET
                         revision=revision+1,body=excluded.body,scores=NULL""",
                      (ctx.user['id'], secrets.token_hex(8), json.dumps(fields)))
        else:
            unit = form['unit']
            if type(unit) is not int or not 1 <= unit <= 24:
                raise ValueError
            state['last'] = unit
            r = state['units'].setdefault(str(unit), EMPTY.copy())
            if op == 'predict' and r['phase']=='predict' and form['prediction'] in ('0','1','?'):
                r.update(prediction=form['prediction'], phase='exam')
            elif op in ('grade','reveal') and r['phase']=='exam':
                _, questions = exam(unit, r['attempt'], ctx.lang=='en')
                wrong = grade(questions, form['answers']) if op=='grade' else []
                passed = op=='grade' and not wrong and not demo
                r.update(wrong=wrong, phase='passed' if passed else 'review', passed=r['passed'] or passed)
            elif op=='retry' and r['phase'] in ('passed','review'):
                r.update(attempt=r['attempt']+1, phase='exam', wrong=[])
            else:
                raise ValueError
        state['rev'] += 1
        auth.set_setting(c, key(ctx, demo), sealed(c, state))
        c.execute('COMMIT')
        return {'rev':state['rev'], **out}
    except (KeyError, TypeError, ValueError, RecursionError, OverflowError):
        raise HTTPException(400, "형식 또는 검사값 오류")
    except sqlite3.OperationalError:
        raise HTTPException(503, "저장하지 못했습니다. 다시 시도하세요.")
    finally:
        db.rollback(c)


def mark(ctx, row, form):
    """강사가 발표와 제출본을 함께 평가한다. 바뀐 답안에 예전 평가를 적용하지 않는다."""
    scores = form.get('scores')
    if not isinstance(scores,list) or len(scores)!=10 or any(type(s) is not int or not 0<=s<=10 for s in scores):
        raise HTTPException(400, '0–10 × 10')
    if not all(s.strip() for s in json.loads(row['body'])):
        raise HTTPException(400, "미작성 항목")
    if type(form.get('revision')) is not int or not 0 < form['revision'] < 2**63:
        raise HTTPException(400)
    c = ctx.db
    try:
        c.execute('BEGIN IMMEDIATE')
        if not c.execute("UPDATE academy_work SET scores=? WHERE code=? AND revision=? AND scores IS NULL",
                         (json.dumps(scores), row['code'], form.get('revision'))).rowcount:
            raise HTTPException(409, "제출본을 다시 확인하세요.")
        k = f"academy.student.{row['owner']}"
        data = verified(c, auth.setting(c,k))
        data['project'] |= sum(scores)>=80
        data['rev'] += 1
        auth.set_setting(c,k,sealed(c,data))
        ctx.audit('academy.mark', detail={'total':sum(scores)})
        c.execute('COMMIT')
        return {'total':sum(scores)}
    except (ValueError, TypeError, RecursionError):
        raise HTTPException(409, "학습 기록 손상 · 원본 보존")
    except sqlite3.OperationalError:
        raise HTTPException(503, "저장하지 못했습니다. 다시 시도하세요.")
    finally:
        db.rollback(c)
