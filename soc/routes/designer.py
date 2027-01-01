import difflib
import json

from fastapi import APIRouter, Depends, HTTPException

from .. import db, designer, soar
from ..webcore import Ctx, cfg, need, render
from .detection import number, sign
from .siem import go

router=APIRouter()


def page(ctx,body,iid,target,preview=False):
    c=ctx.db
    pb=designer.load(body)
    previous=''
    ticket=None
    expiry=db.now_ms()+600000
    if preview:
        prior=soar.load_playbooks(cfg).get(pb['id'])
        previous=designer.source(prior) if prior else ''
        if ctx.can('admin') and (not prior or not prior['_builtin']):
            ticket=sign(ctx,body.strip().replace('\r\n','\n'),previous,expiry)
    diff='\n'.join(difflib.unified_diff(previous.splitlines(),body.splitlines(),lineterm='')) if preview else ''
    return render(ctx,'designer.html',pb=pb,body=body,actions=soar.ACTIONS,
                  books=soar.load_playbooks(cfg),target=target,iid=iid,expiry=expiry,ticket=ticket,diff=diff,
                  history=c.execute('SELECT revision,name,created FROM playbook_history ORDER BY revision DESC LIMIT 40').fetchall() if ctx.can('admin') else [],
                  preview=designer.inspect(c,cfg,pb,iid,target) if preview else [])


@router.get('/playbook-designer')
def editor(ctx:Ctx=Depends(need('triage'))):
    iid=ctx.qint('incident',0,0,10**16)
    rev=ctx.qint('revision',0,0,10**16)
    if rev and not ctx.can('admin'):
        raise HTTPException(403,'admin')
    try:
        if rev:
            body=ctx.db.execute('SELECT body FROM playbook_history WHERE revision=?',(rev,)).fetchone()[0]
        else:
            body=designer.source(soar.load_playbooks(cfg)[ctx.request.query_params.get('id','pb-block-ip')])
        return page(ctx,body,iid,{'agent_id':'','src_ip':''})
    except (ValueError,KeyError,TypeError,OSError):
        raise HTTPException(400,'Cannot represent this definition. Original YAML preserved in /playbooks.')


@router.post('/playbook-designer')
def review(ctx:Ctx=Depends(need('triage'))):
    body=ctx.f('body')
    try:
        iid=number(ctx.f('iid') or 0)
        target={k:ctx.f(k) for k in ('agent_id','src_ip')}
        if any(not isinstance(v,str) or len(v)>64 for v in target.values()):
            raise ValueError
        if ctx.f('op')=='edit':
            order=json.loads(ctx.f('order'))
            if not isinstance(order,list) or any(type(i) is not int for i in order):
                raise ValueError
            body=designer.edit(body,ctx.f('name'),order,[ctx.f('when'+str(i)) for i in range(len(order))])
        return page(ctx,body,iid,target,True)
    except (TypeError,ValueError,KeyError,IndexError,RecursionError,OSError) as e:
        raise HTTPException(400,'YAML / when · '+str(e)[:300])


@router.post('/playbook-designer/save')
def save(ctx:Ctx=Depends(need('admin'))):
    body=ctx.f('body')
    expiry=number(ctx.f('expiry'))
    try:
        body=body.replace('\r\n','\n') if isinstance(body,str) else ''
        previous=designer.current(cfg,designer.load(body)['id'])
        if expiry<=db.now_ms() or sign(ctx,body,previous,expiry)!=ctx.f('ticket'):
            raise HTTPException(409,'Preview expired')
        name=designer.publish(ctx.db,cfg,body,ctx.name,previous)
    except (ValueError,OSError):
        raise HTTPException(409,'Definition changed')
    return go('/playbook-designer?id='+name)
