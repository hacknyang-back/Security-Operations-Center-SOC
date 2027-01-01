"""수업 화면에 들어올 때만 교육 자료와 평가 엔진을 읽는다."""
import json
import re

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse

from ..webcore import Ctx, need, render

router = APIRouter()


def submission(ctx, code):
    if not ctx.can('admin') or not isinstance(code, str) or not re.fullmatch('[0-9a-f]{16}',code):
        raise HTTPException(403)
    row = ctx.db.execute('SELECT * FROM academy_work WHERE code=?', (code,)).fetchone()
    if not row or row['owner']==ctx.user['id']:
        raise HTTPException(404, "다른 학습자의 제출 코드를 확인하세요.")
    return row


@router.get('/learn/academy')
def academy(ctx: Ctx = Depends(need())):
    from ..academy import CASES, LEVELS, PARTS, RUBRIC, course, records
    from ..academy.assessment import exam, summary
    records.init(ctx.db)
    q = ctx.request.query_params
    demo, en = q.get('demo')=='1', ctx.lang=='en'
    state = records.read(ctx,demo)
    data = dict(en=en, t=lambda ko,eng: eng if en else ko, demo=demo, progress=state, result=summary(state),
                parts=PARTS[en].split('|'), levels=LEVELS[en].split('|'), units=course(en))
    if demo and q.get('code'):
        raise HTTPException(403)
    if q.get('project') or q.get('code'):
        row = submission(ctx,q['code']) if q.get('code') else None if demo else records.work(ctx.db,ctx.user['id'])
        data.update(project=True, cases=[pair[en] for pair in CASES], rubric=[(r[en],r[2+en]) for r in RUBRIC],
                    marking=bool(q.get('code')), work=row, fields=json.loads(row['body']) if row else ['']*60,
                    scores=json.loads(row['scores']) if row and row['scores'] else [])
    elif n := ctx.qint('unit',0,0,24):
        r = state['units'].get(str(n), records.EMPTY)
        scene, questions = exam(n,r['attempt'],en)
        draft = records.sign(ctx.db, ['draft-v2',ctx.user['csrf'],demo,n,r['attempt']])[:24]
        data.update(unit=course(en)[n-1], record=r, scene=scene, questions=questions,
                    draft=draft if r['phase']=='exam' else '', variant='AB'[r['attempt']%2])
    return render(ctx,'academy.html',**data)


@router.get('/learn/academy/export')
def export(ctx: Ctx = Depends(need())):
    from ..academy import records
    records.init(ctx.db)
    state = records.read(ctx,False)
    return JSONResponse(records.sealed(ctx.db,{k:state[k] for k in ('units','last','project')}),
                        headers={'Content-Disposition':'attachment; filename="soc-progress.json"'})


@router.post('/learn/academy')
def save(ctx: Ctx = Depends(need())):
    from ..academy import records
    records.init(ctx.db)
    demo = ctx.form.get('demo', False)
    if type(demo) is not bool:
        raise HTTPException(400)
    if ctx.form.get('op')=='mark':
        if demo:
            raise HTTPException(403)
        return records.mark(ctx,submission(ctx,ctx.form.get('code')),ctx.form)
    return records.update(ctx,demo,ctx.form)
