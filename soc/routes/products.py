"""기존 Connector의 수집 소스 또는 수동 파일. 외부 URL을 호출하지 않는다."""
import json
import secrets
import sqlite3

from fastapi import APIRouter, Depends, HTTPException
from starlette.datastructures import UploadFile

from .. import db, products, product_inbox
from ..masking import mask
from ..webcore import Ctx, need, render, cfg
from .siem import go

router = APIRouter()
PATH = '/integrations/events'


def watchers(c,now):
    for f in product_inbox.configured(cfg):
        source = c.execute('SELECT name,collect,type FROM connectors WHERE source_key=?',(f.key,)).fetchone()
        row = c.execute("""SELECT f.*,p.fresh,p.advanced,p.lag,p.paged,
                           (SELECT min(since) FROM product_wait w WHERE w.feed=f.feed) AS waiting_since,
                           (SELECT total(remaining) FROM product_wait w WHERE w.feed=f.feed) AS remaining
                           FROM product_feeds f LEFT JOIN product_progress p ON p.feed=f.feed
                           WHERE f.feed=?""",(f.id,)).fetchone()
        state = 'waiting'
        if not source or not source['collect'] or not products.compatible(source['type'],f.kind):
            state = 'disabled'
        elif row:
            state = 'paused' if row['paused'] else row['state']
            if not row['paused'] and row['checked'] and now-max(row['checked'],row['retry'])>90000:
                state = 'unknown'
        sample = c.execute('SELECT * FROM product_sample WHERE feed=?',(f.id,)).fetchone()
        active = state in ('waiting','watching','writing','reading')
        phase = 'received' if sample and sample['added'] else 'duplicates'
        if not sample or state=='waiting':
            phase = 'waiting'
        # 가장 긴 무진행과 가장 큰 대기를 구분한다. 이름·경로는 노출하지 않는다.
        inputs = []
        count = 0
        age = None
        rank = {'stalled':6,'overloaded':5,'growing':4,'recovering':3,'delayed':2,'partial':1,'tail':0}
        for item in product_inbox.pending_inputs(c,f.id):
            if item['observed'] is None:
                continue
            status = item['phase']
            if item['observed']-item['motion']>=product_inbox.STALL_MS:
                status = 'stalled'
            inputs.append(dict(ref=item['file_key'][:10],phase=status,remaining=item['remaining'],
                               age=max(0,item['observed']-item['since']),delta=item['delta'],
                               observed=item['observed'],interval=item['interval_ms']))
            count += 1
            age = max(age or 0,inputs[-1]['age'])
            inputs.sort(key=lambda x:(rank[x['phase']],x['remaining']),reverse=True)
            del inputs[5:]
        if inputs:
            phase = inputs[0]['phase']
        if not active:
            phase = state
        yield dict(id=f.id,age=age,stalled=phase=='stalled',phase=phase,inputs=inputs[:5],
                   pending=count,sample=sample,active=active,
                   name=source['name'] if source else '',key=f.key,product=products.FORMATS[f.kind][0],
                   kind=f.kind,state=state,row=row)


@router.post(PATH+'/control')
def control(ctx: Ctx = Depends(need('admin'))):
    c, op = ctx.db, ctx.f('operation')
    feed = next((f for f in product_inbox.configured(cfg) if f.id==ctx.f('feed')),None)
    if not feed or op not in ('pause','resume','retry'):
        raise HTTPException(400)
    try:
        c.execute('BEGIN IMMEDIATE')
        product_inbox.register(c,feed)
        if not c.execute('''UPDATE product_feeds SET paused=?,generation=generation+1,state='waiting',
                       retry=0,attempts=0,reason=NULL WHERE feed=? AND generation=? AND paused=?''',
                     (int(op=='pause'),feed.id,ctx.f('generation'),int(op=='resume'))).rowcount:
            raise HTTPException(409)
        if op=='resume':
            # 재개부터 새 관측을 시작한다. 원본 이벤트와 마지막 반입·진행 시각은 보존한다.
            c.execute('DELETE FROM product_pressure WHERE feed=?',(feed.id,))
            c.execute('DELETE FROM product_sample WHERE feed=?',(feed.id,))
            c.execute('UPDATE product_wait SET since=? WHERE feed=?',(db.now_ms(),feed.id))
        ctx.audit('connector.'+op,feed.key,{'kind':feed.kind})
        c.execute('COMMIT')
    finally:
        db.rollback(c)
    return go(PATH)


@router.get(PATH)
def overview(ctx: Ctx = Depends(need())):
    q, c = ctx.request.query_params, ctx.db
    product = q.get('product','')
    if product not in ('','FAC','LAC','KSC'):
        raise HTTPException(400)
    now = db.now_ms()
    period, method = q.get('period',''), q.get('method','')
    if period not in ('','24h','7d') or method not in ('','manual','auto','legacy'):
        raise HTTPException(400)
    where, args = ['1'], []
    if period:
        where.append('occurred BETWEEN ? AND ?')
        args.extend((now-(1 if period=='24h' else 7)*86400000,now))
    if method:
        where.append('method=?')
        args.append(method)
    if q.get('source'):
        where.append('source_key=?')
        args.append(q['source'])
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
        if not -(1 << 63) <= ts < 1 << 63 or not 0 < i < 1 << 63:
            raise HTTPException(400)
        where.append('(occurred,id)<(?,?)')
        args.extend((ts,i))
    rows=c.execute("SELECT * FROM product_events WHERE "+" AND ".join(where)+" ORDER BY occurred DESC,id DESC LIMIT 51",args).fetchall()
    return render(ctx,'products.html',formats=products.FORMATS,stats=list(products.stats(c,now)), issues=products.ISSUES,
                  now_ms=now,filters=dict(product=product,period=period,method=method,source=q.get('source','')),
                  activity=list(products.activity(c,now)),watchers=list(watchers(c,now)),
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
        if not row or not products.compatible(row['type'],fmt):
            raise HTTPException(400)
        key, revision = row['source_key'], row['revision']
        origin = mask(row['name'])[0]
    batch=products.preview(fmt,file.file.read(products.MAX_FILE+1),origin,key)
    batch.update(source_key=key,revision=revision)
    c, now, token = ctx.db,db.now_ms(),secrets.token_hex(16)
    c.execute("DELETE FROM product_preview WHERE expires<=?",(now,))
    if not batch['rows'] and batch['issues']:
        products.receipt(c,batch,key,origin,fmt,'manual',now,0)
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
    # Reject malformed identifiers consistently, before looking up either side.
    if not (0 < iid < 1 << 63 and 0 < eid < 1 << 63):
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
