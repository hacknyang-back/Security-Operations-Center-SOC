"""파일로 받은 제품별 관측 자료. 허용한 필드만 옮기고 원문과 인증 정보는 보관하지 않는다."""
import csv
import hashlib
from functools import lru_cache
import io
import ipaddress
import json
import re
from collections import Counter
from datetime import datetime, timezone

from . import auth
from .masking import mask
from .normalize import parse_ts

KSC_GENERATORS = {'Kali Security Center '+v for v in ('1.6.1','1.7.0','1.7.1','1.7.2','1.8.0')}
FORMATS = {'eve':('FAC','Suricata eve.json'), 'nft':('FAC','nftables · short-iso / GET /api/logs/firewall'),
           'lac':('LAC','GET /api/audit · JSON'), 'ksc':('KSC','Scout 1.6.1 / 1.7.0–2 / 1.8.0 · JSON / CSV')}
COLUMNS = 'id severity status title target port source_tool confidence cve cwe cvss first_seen last_seen evidence'.split()
MAX_FILE, MAX_ROWS = 1 << 20, 1000
NFT = re.compile(r'^(\S+)\s+(?:\S+\s+)?kernel:\s+(?:\[[^]]{1,32}\]\s+)?FAC:([A-Z0-9]{1,24}):([ADR])\s+(LAB\s+)?(.*)$')
ISSUES = {
    'format': ('형식 오류 · 원래 내보내기 형식과 UTF-8을 확인하세요.', 'Check the original export format and UTF-8 encoding.'),
    'version': ('미지원 버전 · 지원 형식으로 다시 내보내세요.', 'Unsupported version. Use the listed export format.'),
    'time': ('시각 오류 · 시간대 또는 epoch 초를 확인하세요.', 'Check the UTC offset or epoch seconds.'),
    'field': ('필수 값 누락 또는 오류 · 출처와 필드 형식을 확인하세요.', 'Check missing or invalid required fields and source.'),
    'limit': ('파일을 1 MiB, 1,000건 이하로 나누세요.', 'Split into files of at most 1 MiB and 1,000 records.'),
    'empty': ('대상 없음 · 경보, 차단 또는 검사 자료를 확인하세요.', 'No matching records. Check the selected source.'),
}


def compatible(typ, kind):
    """기존 자유 입력 유형은 유지하되 알려진 제품 간 오지정을 막는다."""
    names = {'fac':'FAC','eve':'FAC','nft':'FAC','firewall':'FAC','ids':'FAC',
             'lac':'LAC','audit':'LAC','ksc':'KSC','scanner':'KSC'}
    return names.get(typ.strip().lower(), FORMATS[kind][0]) == FORMATS[kind][0]


class Invalid(ValueError):
    pass


def require(ok, code='field'):
    if not ok:
        raise Invalid(code)


def token(v):
    require(isinstance(v,str) and re.fullmatch(r'[\w.,:\[\] -]{1,100}',v) and v.strip() and not mask(v)[1])
    return v


def integer(v):
    require(type(v) is int and 0 < v < 2**64)
    return str(v)


def address(v):
    require(isinstance(v,str) and '%' not in v)
    return str(ipaddress.ip_address(v))


# 대다수 스트림은 초 또는 3·6자리 소수와 정시형 오프셋을 사용한다.
# 다른 구문은 기존 strptime 경로로 처리해 허용하는 시각 표현을 유지한다.
_STREAM_TIME = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}'
                          r'(?:\.[0-9]{3}(?:[0-9]{3})?)?[+-](?:[01][0-9]|2[0-3]):?[0-5][0-9]')


def stream_time(stamp):
    if isinstance(stamp,str) and _STREAM_TIME.fullmatch(stamp):
        if stamp[-3]!=':':
            stamp = stamp[:-2]+':'+stamp[-2:]
        return datetime.fromisoformat(stamp)


def timestamp(v, iso=False):
    try:
        if iso:
            require(isinstance(v,str) and len(v)<=48, 'time')
            parsed = stream_time(v)
            ms = int(parsed.timestamp()*1000) if parsed else parse_ts(v)
        else:
            require(type(v) in (float,int),'time')
            ms = int(v*1000)
        require(0 < ms < 4102444800000, 'time')
        return ms
    except (OverflowError, ValueError):
        raise Invalid('time')


def unique(pairs):
    d = dict(pairs)
    require(len(pairs)==len(d), 'format')
    return d


def decode(s):
    try:
        return json.loads(s, object_pairs_hook=unique, parse_constant=lambda x: require(False,'format'))
    except (RecursionError,ValueError):
        raise Invalid('format')


def records(fmt, text):
    if fmt=='ksc' and text.startswith('id,'):
        reader=csv.DictReader(io.StringIO(text,newline=''),strict=True)
        require(reader.fieldnames==COLUMNS,'format')
        return reader
    d=decode(text)
    require(isinstance(d,dict),'format')
    require('version' not in d and 'schema_version' not in d,'version')
    if fmt=='ksc':
        require(isinstance(d.get('generator'),str) and d['generator'] in KSC_GENERATORS,'version')
        rows=d.get('findings')
    else:
        rows=d.get('items' if fmt=='lac' else 'entries')
    require(isinstance(rows,list),'format')
    return rows


def parse_one(fmt, row, csv_row, token=token, address=address):
    if fmt=='nft':
        raw=row if isinstance(row,str) else row['raw']
        require(isinstance(raw,str))
        m=NFT.fullmatch(raw.strip())
        require(m,'format')
        stamp,tag,act,lab,body=m.groups()
        if act=='A':
            return
        fields=unique(re.findall(r'\b(SRC|DST|PROTO|SPT|DPT)=(\S+)',body))
        src, dst=address(fields['SRC']),address(fields['DST'])
        # short-iso는 초 단위다. 같은 초의 다른 패킷은 원문 지문으로 구별한다.
        return timestamp(stamp, True), 'lab' if lab else 'host', 'unknown', {'D':'drop','R':'reject'}[act], None, tag, src, dst, raw.strip()
    if fmt=='eve':
        row=decode(row)
    require(isinstance(row,dict))
    require('schema_version' not in row and 'version' not in row,'version')
    if fmt=='eve':
        require(isinstance(row.get('event_type'),str))
        if row['event_type']!='alert':
            return
        a=row['alert']
        require(isinstance(a,dict))
        sid=integer(a['signature_id'])
        flow=integer(row['flow_id']) if row.get('flow_id') is not None else None
        priority=a.get('severity')
        require(priority is None or type(priority) is int and 0<=priority<=255)
        result=a.get('action','unknown')
        require(result in ('allowed','blocked','unknown'))
        src,dst=address(row['src_ip']),address(row['dest_ip'])
        ident=[row['timestamp'],flow,sid,src,dst,row.get('src_port'),row.get('dest_port'),row.get('pcap_cnt'),row.get('proto')]
        return timestamp(row['timestamp'],True), dst, 'unknown' if priority is None else str(priority), result, None, 'SID '+sid, src,dst,ident
    if fmt=='lac':
        uid=integer(row['id'])
        status=row['status']
        require(status in ('success','no_change','failed','invalid','confirmation_required','permission_required','unsupported','conflict'))
        return timestamp(row['ts']),token(row['target']),'unknown',status,uid,token(row['action']),None,None,[uid,row['ts']]
    if csv_row:
        require(None not in row and all(v is not None for v in row.values()))
        require(re.fullmatch('[0-9]{1,18}',row['id']))
        row['id']=int(row['id'])
        try:
            row['last_seen']=float(row['last_seen'])
        except ValueError:
            raise Invalid('time')
    uid,sev,result=integer(row['id']),row['severity'],row['status']
    require(sev in ('critical','high','medium','low','info'))
    require(result in ('discovered','suspected','needs_review','confirmed','false_positive','resolved','reverified'))
    ts=timestamp(row['last_seen'])
    return ts,token(row['target']),sev,result,uid,token(row['source_tool']),None,None,[uid,ts,result,sev]


def preview(fmt, data, origin='', source_key=None, *, lines=False):
    # Only within this input. Do not retain data from a previous installation or upload.
    checked = lru_cache(maxsize=64, typed=True)(token)
    addresses = lru_cache(maxsize=64, typed=True)(address)
    issues, good, ignored = Counter(), [], 0
    try:
        require(fmt in FORMATS,'format')
        require(len(data)<=MAX_FILE,'limit')
        if lines or fmt=='eve' or (fmt=='nft' and not data.removeprefix(b'\xef\xbb\xbf').lstrip().startswith(b'{')):
            rows = (line for line in io.BytesIO(data) if line.strip())
        else:
            rows = records(fmt,data.decode('utf-8-sig'))
        for num,row in enumerate(rows,1):
            require(num<=MAX_ROWS,'limit')
            try:
                if isinstance(row,bytes):
                    row = row.decode('utf-8-sig')
                item=parse_one(fmt,row,isinstance(rows,csv.DictReader),checked,addresses)
                if item is None:
                    ignored+=1
                    continue
                ts,node,sev,result,uid,detail,src,dst,identity=item
                if source_key:
                    # 기존 파일 영역의 지문은 그대로 두고, 설치본별 자료는 해석 결과까지 대조한다.
                    if fmt=='eve':
                        stamp = identity[0]
                        pattern = '%Y-%m-%dT%H:%M:%S.%f%z' if '.' in stamp[:26] else '%Y-%m-%dT%H:%M:%S%z'
                        identity[0] = (stream_time(stamp) or datetime.strptime(stamp,pattern)).astimezone(timezone.utc).isoformat()
                    elif fmt=='lac':
                        identity[1] = float(identity[1])
                    identity = [identity,node,sev,result,detail]
                fingerprint=hashlib.sha256(json.dumps([fmt,source_key or origin,identity],separators=(',',':')).encode()).hexdigest()
                good.append(dict(product=FORMATS[fmt][0],source_key=source_key,origin=origin,kind=fmt,external_id=uid,occurred=ts,node=node,
                                 severity=sev,result=result,detail=detail,src=src,dst=dst,fingerprint=fingerprint))
            except UnicodeDecodeError:
                issues['format']+=1
            except Invalid as exc:
                issues[str(exc)]+=1
            except (ValueError,TypeError,KeyError,OverflowError,RecursionError):
                issues['field']+=1
        if not good and not issues:
            issues['empty']+=1
    except Invalid as exc:
        issues[str(exc)]+=1
        good=[]
    except (UnicodeError,csv.Error):
        issues['format']+=1
        good=[]
    return dict(rows=good, issues=dict(issues), ignored=ignored)


def save(c, batch, now, method='manual'):
    """감사·미리보기 소비와 같은 트랜잭션 안에서 실행한다."""
    sql = """INSERT INTO product_events(product,origin,kind,external_id,occurred,collected,
        node,severity,result,detail,src,dst,fingerprint,source_key,method)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(fingerprint) DO NOTHING"""
    inserted = c.executemany(sql, (
        (r['product'],r['origin'],r['kind'],r['external_id'],r['occurred'],now,r['node'],
         r['severity'],r['result'],r['detail'],r['src'],r['dst'],r['fingerprint'],r['source_key'],method)
        for r in batch['rows'])).rowcount
    if batch['rows'] and not batch['issues']:
        name = batch['rows'][0]['product']
        auth.set_setting(c, 'product.receipt.' + name, now)
    if batch['rows']:
        r = batch['rows'][0]
        receipt(c, batch, r['source_key'], r['origin'], r['kind'], method, now, inserted)
    return inserted


def receipt(c, batch, key, label, kind, method, now, added):
    issues = batch['issues']
    c.execute('''INSERT INTO product_batches(source_key,origin,kind,method,stamp,added,duplicates,
              failed,reason,newest,successful) VALUES(?,?,?,?,?,?,?,?,?,?,?)''',
              (key,label,kind,method,now,added,len(batch['rows'])-added,sum(issues.values()),
               next(iter(issues),None),max((r['occurred'] for r in batch['rows']),default=None),
               int(not issues and bool(batch['rows']))))


def stats(c, now):
    day=86400_000
    for name in ('FAC','LAC','KSC'):
        kinds = [k for k,v in FORMATS.items() if v[0]==name]
        slots = ','.join('?' for _ in kinds)
        n,last,recent,prev = c.execute(f"""SELECT coalesce(sum(added),0),max(CASE WHEN added>0 THEN stamp END),
            sum(CASE WHEN stamp>? AND stamp<=? THEN added ELSE 0 END),
            sum(CASE WHEN stamp>? AND stamp<=? THEN added ELSE 0 END)
            FROM product_batches WHERE kind IN ({slots})""", [now-day,now,now-2*day,now-day,*kinds]).fetchone()
        newest=c.execute("SELECT max(occurred) FROM product_events WHERE product=?", (name,)).fetchone()[0]
        successful = auth.setting(c, 'product.receipt.' + name)
        yield dict(name=name,n=n,last=last,newest=newest,successful=successful,
                   recent=recent or 0,change=(recent or 0)-(prev or 0),
                   stale=last and min(last,newest)<now-day)


def activity(c, now):
    """반입 회차만 집계한다. 중복뿐인 반입과 실제 신규 관측을 구분한다."""
    for r in c.execute("""WITH totals AS (
        SELECT source_key,kind,method,max(id) AS latest,
               max(CASE WHEN successful THEN stamp END) AS success,
               max(CASE WHEN added>0 THEN stamp END) AS fresh,max(newest) AS observed,
               sum(added) AS n,sum(duplicates) AS dup,sum(failed) AS bad
        FROM product_batches GROUP BY source_key,kind,method)
        SELECT t.*,b.origin,b.reason,b.added,x.name AS current_name
        FROM totals t JOIN product_batches b ON b.id=t.latest
        LEFT JOIN connectors x ON x.source_key=t.source_key ORDER BY b.id DESC"""):
        status = 'invalid' if r['reason'] else 'duplicates' if not r['added'] else 'received'
        yield dict(r, product=FORMATS[r['kind']][0], status=status,
                   delayed=not r['fresh'] or not r['observed'] or min(r['fresh'],r['observed'])<now-86400000)
