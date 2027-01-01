"""SOC rules and offline evidence. Replay itself does not write to either database."""
import difflib
import hmac
import json
import secrets

from fastapi import APIRouter, Depends, HTTPException

from .. import db, detection as engine, intelligence
from ..webcore import Ctx, need, render
from .siem import go

router=APIRouter()
_secret=secrets.token_bytes(32)


def sign(ctx,*parts):
    msg=json.dumps([ctx.name,ctx.user['csrf'],*parts],sort_keys=True).encode()
    return hmac.digest(_secret,msg,'sha256').hex()


def number(v):
    if not str(v).isascii() or not str(v).isdigit() or len(str(v))>17:
        raise HTTPException(400,'number')
    return int(v)


def revision(c,rid):
    row=c.execute('SELECT * FROM detection_rules WHERE id=?',(rid,)).fetchone()
    if not row:
        raise HTTPException(404,'revision')
    return row


def lab(ctx,**data):
    rules=matches=[]
    if ctx.can('triage'):
        rules=ctx.db.execute('SELECT * FROM detection_rules ORDER BY active DESC,id DESC LIMIT 60').fetchall()
        matches=ctx.db.execute("""WITH recent AS (
            SELECT uid,ts,revision,reason,evaluated,digest FROM detection_matches ORDER BY evaluated DESC LIMIT 200)
            SELECT m.uid,m.ts,m.digest,(SELECT id FROM ev.events WHERE uid=m.uid AND ts=m.ts) event_id,
                   group_concat(m.revision || ' · ' || m.reason,' / ') reasons,
                   (SELECT min(incident_id) FROM evidence WHERE event_uid=m.uid AND event_ts=m.ts AND sha256=m.digest) iid
            FROM recent m GROUP BY uid,ts,digest ORDER BY max(evaluated) DESC LIMIT 30""").fetchall()
    return render(ctx,'sigma.html',rules=rules,matches=matches,fields=engine.FIELDS,**data)


@router.get('/sigma')
def sigma(ctx:Ctx=Depends(need())):
    rid=ctx.qint('revision',0,0,10**16)
    iid=ctx.qint('incident',0,0,10**16)
    if (iid or rid) and not ctx.can('triage'):
        raise HTTPException(403,'triage')
    body=revision(ctx.db,rid)['body'] if rid else engine.DEFAULT
    return lab(ctx,body=body,mode='incident' if iid else 'sample',iid=iid,examples=engine.training())


@router.post('/sigma/replay')
def replay(ctx:Ctx=Depends(need())):
    mode=ctx.f('mode','sample')
    body=ctx.f('body')
    if not isinstance(body,str):
        raise HTTPException(400,'YAML')
    body=body.replace('\r\n','\n')
    iid=number(ctx.f('iid') or 0)
    base=number(ctx.f('base') or 0)
    if (mode!='sample' or base or iid) and not ctx.can('triage'):
        raise HTTPException(403,'triage')
    if mode not in ('sample','history','incident') or mode=='incident' and not iid:
        raise HTTPException(400,'case')
    c=ctx.db
    try:
        rule=engine.convert(body)
        prior=c.execute('SELECT * FROM detection_rules WHERE family=? AND active=1',(rule.name,)).fetchone() if ctx.can('triage') else None
        old=revision(c,base) if base else prior
        before=old['body'] if old else engine.BROAD
        examples=engine.training()
        cases=examples if mode=='sample' else engine.historical(c,iid if mode=='incident' else 0)
        a,b=engine.replay(engine.convert(before),cases),engine.replay(rule,cases)
    except ValueError as exc:
        raise HTTPException(400,str(exc)[:200])
    expected=prior['id'] if prior else 0
    expiry=db.now_ms()+600000
    ticket=None
    if ctx.can('admin') and any(r['hit'] for r in b['rows']) and any(
            not r['hit'] and r['result']!='hold' for r in b['rows']):
        ticket=sign(ctx,body,expected,expiry)
    diff='\n'.join(difflib.unified_diff(before.splitlines(),body.splitlines(),lineterm=''))
    return lab(ctx,body=body,mode=mode,iid=iid,examples=examples,rule=rule,base=base,
               old=old,expected=expected,diff=diff,a=a,b=b,pairs=list(zip(a['rows'],b['rows'])),
               ticket=ticket,expiry=expiry,prediction=ctx.f('prediction'))


@router.post('/sigma/activate')
def activate(ctx:Ctx=Depends(need('admin'))):
    body=ctx.f('body')
    if not isinstance(body,str):
        raise HTTPException(400,'YAML')
    body=body.replace('\r\n','\n')
    expected=number(ctx.f('expected'))
    expiry=number(ctx.f('expiry'))
    if expiry<=db.now_ms() or sign(ctx,body,expected,expiry)!=ctx.f('ticket'):
        raise HTTPException(409,'preview expired')
    try:
        rid=engine.activate(ctx.db,body,ctx.name,expected)
    except ValueError as exc:
        raise HTTPException(409,str(exc))
    ctx.audit('sigma.activate',rid,{'previous':expected})
    return go('/sigma?revision='+str(rid))


@router.post('/sigma/pause')
def pause(ctx:Ctx=Depends(need('admin'))):
    rid=number(ctx.f('revision'))
    if not ctx.db.execute('UPDATE detection_rules SET active=0 WHERE active AND id=?',(rid,)).rowcount:
        raise HTTPException(409,'revision')
    ctx.audit('sigma.pause',rid)
    return go('/sigma')


@router.get('/intel')
def intel(ctx:Ctx=Depends(need('triage'))):
    sources=ctx.db.execute("""SELECT s.*,count(v.kind) n FROM intel_sources s LEFT JOIN intel_values v
                              USING(source) GROUP BY s.source ORDER BY issued DESC""").fetchall()
    values=ctx.db.execute("""SELECT * FROM intel_values JOIN intel_sources USING(source)
                    ORDER BY observed DESC LIMIT 100""").fetchall()
    return render(ctx,'intel.html',sources=sources,values=values)


@router.post('/intel')
def refresh(ctx:Ctx=Depends(need('admin'))):
    raw=ctx.f('body')
    if not isinstance(raw,str):
        raise HTTPException(400,'JSON')
    try:
        source,count=intelligence.refresh(ctx.db,raw,db.now_ms())
    except ValueError as exc:
        raise HTTPException(400,str(exc))
    ctx.audit('intel.refresh',source,{'count':count})
    return go('/intel')
