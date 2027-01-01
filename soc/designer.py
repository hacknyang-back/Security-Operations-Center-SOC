"""Playbook editing has no path to the executor or to the Wazuh API."""
import json
import os
import tempfile
import threading
from pathlib import Path

import yaml

from . import auth, db, soar
from .detection import safe_yaml
from .intelligence import require, unique

_lock=threading.Lock()


def load(body):
    pb=safe_yaml(body)
    require(not any(k.startswith('_') for k in pb),'reserved key')
    errs=soar.validate(pb)
    require(not errs,' / '.join(errs)[:500])
    require(1<=len(pb['steps'])<=48,'steps (1–48)')
    runtime=yaml.safe_load(body)
    require(not soar.validate(runtime) and runtime==pb,'YAML round trip')
    return pb


def edit(body,name,order,conditions):
    pb=load(body)
    require(sorted(order)==list(range(len(pb['steps']))),'step order')
    pb['id']=name
    for i,step in enumerate(pb['steps']):
        text=conditions[i]
        require(isinstance(text,str),'when missing')
        when=json.loads(text,object_pairs_hook=unique) if text else None
        require(when is None or isinstance(when,dict),'when · JSON object')
        if when!=step.get('when'):
            step.pop('when',None)
            if when is not None:
                step['when']=when
    pb['steps']=[pb['steps'][i] for i in order]
    edited=yaml.safe_dump(pb,allow_unicode=True,sort_keys=False)
    require(load(edited)==pb,'YAML round trip')
    return edited


def source(pb):
    path=Path(pb['_path'])
    require(not path.is_symlink() and path.is_file() and path.stat().st_size<=32768,'unsupported file')
    return path.read_text(encoding='utf8')


def current(cfg,name):
    prior=soar.load_playbooks(cfg).get(name)
    if prior:
        require(not prior['_builtin'] and Path(prior['_path']).name==name+'.yaml','기본 제공 플레이북은 덮어쓸 수 없습니다. id를 바꿔 저장하세요. 검증에 실패하면 저장되지 않습니다.')
        return source(prior)
    return ''


def publish(c,cfg,body,actor,expected=None):
    """Save a new file atomically. Archive the previous definition before publishing."""
    name=load(body)['id']
    with _lock:
        previous=current(cfg,name)
        require(expected is None or expected==previous,'revision changed')
        folder=Path(soar.playbook_dirs(cfg)[1])
        folder.mkdir(exist_ok=True,parents=True)
        path=folder/(name+'.yaml')
        require(not folder.is_symlink() and not path.is_symlink() and
                (not path.exists() or previous and path.read_text(encoding='utf8')==previous),'file changed')
        with tempfile.NamedTemporaryFile('w',dir=folder,encoding='utf8',delete=False) as tmp:
            tmp_path=Path(tmp.name)
            try:
                tmp.write(body)
                tmp.flush()
                os.fsync(tmp.fileno())
                if previous:
                    c.execute('INSERT INTO playbook_history(name,body,actor,created) VALUES(?,?,?,?)',
                              (name,previous,actor,db.now_ms()))
                auth.audit(c,actor,'playbook.prepare',name)
                os.replace(tmp_path,path)
            finally:
                tmp_path.unlink(missing_ok=True)
        auth.audit(c,actor,'playbook.save',name)
        return name


def inspect(c,cfg,pb,iid,target):
    inc=c.execute("SELECT id,status,severity,title,source FROM incidents WHERE id=?",(iid,)).fetchone()
    scope={'incident':dict(inc) if inc else {},'target':target}
    results=[]
    for step in pb['steps']:
        cond=step.get('when') or {}
        known=all(len(path.split('.'))==2 and path.partition('.')[2] in scope.get(path.partition('.')[0],{})
                  for path in cond)
        enabled=soar._when(cond,scope) if known else None
        detail=dict(id=step['id'],enabled=enabled,action=step.get('action'),error=None)
        if step.get('action'):
            try:
                params=soar.check_params(step['action'],soar._render(step.get('params') or {},scope))
                if step['action'].startswith('wazuh.ar.'):
                    detail['error']=soar.protected_reason(cfg,params['agent_id'],params['src_ip'])
                    if any(params[k]!=target.get(k) for k in ('agent_id','src_ip')):
                        detail['error']='Target differs from the form'
                detail['params']=params
            except (soar.ActionError,ValueError):
                detail['error']='Unresolved input'
        results.append(detail)
    return results
