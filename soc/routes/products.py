"""기존 Connector의 수집 소스 또는 수동 파일. 외부 URL을 호출하지 않는다."""
import json
import secrets
import sqlite3

from fastapi import APIRouter, Depends, HTTPException
from starlette.datastructures import UploadFile

from .. import db, products
from ..masking import mask
from ..webcore import Ctx, need, render
from .siem import go

router = APIRouter()
PATH = '/integrations/events'


@router.get(PATH)
def overview(ctx: Ctx = Depends(need())):
    q, c = ctx.request.query_params, ctx.db
    product = q.get('product','')
    if product not in ('','FAC','LAC','KSC'):
        raise HTTPException(400)
    where, args = ['1'], []
    if product:
        where.append('product=?')
        args.append(product)
    if q.get('id'):
        where.append('id=?')
        args.append(q['id'])
    if q.get('cursor'):
        try:
            ts,i = map(int,q['cursor'].split(','))
        except ValueError:
            raise HTTPException(400)
        where.append('(occurred,id)<(?,?)')
        args.extend((ts,i))
    rows=c.execute("SELECT * FROM product_events WHERE "+" AND ".join(where)+" ORDER BY occurred DESC,id DESC LIMIT 51",args).fetchall()
    return render(ctx,'products.html',formats=products.FORMATS,stats=list(products.stats(c,db.now_ms())),
                  product=product,rows=rows[:50],selected=bool(q.get('id')),
                  nxt=f"{rows[49]['occurred']},{rows[49]['id']}" if len(rows)>50 else None,
                  connectors=c.execute("SELECT id,name,source_key FROM connectors WHERE collect=1 ORDER BY name").fetchall(),
                  en=ctx.lang=='en')


@router.post(PATH+'/preview')
def preview(ctx: Ctx = Depends(need('admin'))):
    fmt, file, cid = ctx.f('kind'),ctx.form.get('file'),ctx.f('connector')
    if not isinstance(fmt,str) or fmt not in products.FORMATS or not isinstance(file,UploadFile):
        raise HTTPException(400)
    origin, key, revision = '', None, None
    if not isinstance(cid, str):
        raise HTTPException(400)
    if cid:
        column = 'id' if cid.isdecimal() and len(cid) < 20 else 'source_key'
        row=ctx.db.execute(f"SELECT * FROM connectors WHERE {column}=? AND collect=1",(cid,)).fetchone()
        if not row:
            raise HTTPException(400)
        key, revision = row['source_key'], row['revision']
        origin = mask(row['name'])[0]
    batch=products.preview(fmt,file.file.read(products.MAX_FILE+1),origin,key)
    batch.update(source_key=key,revision=revision)
    c, now, token = ctx.db,db.now_ms(),secrets.token_hex(16)
    c.execute("DELETE FROM product_preview WHERE expires<=?",(now,))
    if batch['rows']:
        c.execute("INSERT OR REPLACE INTO product_preview VALUES(?,?,?,?)",
                  (ctx.user['id'],token,now+600000,json.dumps(batch,ensure_ascii=False)))
    ctx.audit('connector.preview',fmt,dict(accepted=len(batch['rows']),issues=batch['issues']))
    return render(ctx,'products.html',formats=products.FORMATS,preview=batch,token=token,
                  issues=products.ISSUES,en=ctx.lang=='en')


@router.post(PATH+'/import')
def commit_preview(ctx: Ctx = Depends(need('admin'))):
    c = ctx.db
    token = ctx.f('token')
    if not isinstance(token, str):
        raise HTTPException(400)
    try:
        c.execute("BEGIN IMMEDIATE")
        now = db.now_ms()
        if not c.execute("""SELECT 1 FROM users u JOIN sessions s ON s.user_id=u.id
                            WHERE u.id=? AND u.role='admin' AND u.disabled=0 AND u.must_change=0
                            AND s.token_hash=? AND s.expires>?""",
                         (ctx.user['id'],ctx.user['token_hash'],now)).fetchone():
            raise HTTPException(403)
        row=c.execute("SELECT data FROM product_preview WHERE owner=? AND token=? AND expires>?",
                      (ctx.user['id'],token,now)).fetchone()
        if not row:
            raise HTTPException(409, "미리보기를 다시 여세요.")
        batch=json.loads(row['data'])
        if 'source_key' not in batch or (batch['source_key'] and not c.execute(
                "SELECT 1 FROM connectors WHERE source_key=? AND revision=? AND collect=1",
                (batch['source_key'],batch['revision'])).fetchone()):
            raise HTTPException(409, "미리보기를 다시 여세요.")
        added=products.save(c,batch,now)
        c.execute("DELETE FROM product_preview WHERE owner=?",(ctx.user['id'],))
        counts=dict(added=added,duplicates=len(batch['rows'])-added,invalid=sum(batch['issues'].values()),ignored=batch['ignored'])
        ctx.audit('connector.import',batch['rows'][0]['kind'],dict(counts,source_key=batch['source_key']))
        c.execute('COMMIT')
    except sqlite3.OperationalError:
        raise HTTPException(503, "저장하지 못했습니다. 다시 시도하세요.")
    finally:
        db.rollback(c)
    return render(ctx,'products.html',summary=counts,en=ctx.lang=='en')


@router.post(PATH+'/{eid}/link')
def link(eid:int, ctx: Ctx = Depends(need('triage'))):
    c=ctx.db
    try:
        iid=int(ctx.f('incident'))
    except (TypeError,ValueError):
        raise HTTPException(400)
    c.execute("BEGIN IMMEDIATE")
    try:
        if not c.execute("SELECT 1 FROM incidents WHERE id=? AND status!='closed'",(iid,)).fetchone():
            raise HTTPException(404)
        if not c.execute("UPDATE product_events SET incident_id=? WHERE id=? AND incident_id IS NULL",(iid,eid)).rowcount:
            raise HTTPException(409)
        ctx.audit('connector.link',eid,dict(incident=iid))
        c.execute('COMMIT')
    finally:
        db.rollback(c)
    return go(f'/incidents/{iid}?tab=timeline')
