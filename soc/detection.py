"""Bounded, local Wazuh alert rules. The replay path has no write or network interface."""
import hashlib
import json
import re
import time
from collections import defaultdict
from dataclasses import dataclass

import yaml

from . import db
from .intelligence import require

SCHEMA="""
CREATE TABLE IF NOT EXISTS detection_rules(
 id INTEGER PRIMARY KEY, family TEXT, body TEXT, created INTEGER, actor TEXT,
 active INTEGER DEFAULT 0, checked INTEGER DEFAULT 0, missed INTEGER DEFAULT 0,
 matched INTEGER DEFAULT 0, elapsed_us INTEGER DEFAULT 0, recent INTEGER);
CREATE UNIQUE INDEX IF NOT EXISTS one_revision ON detection_rules(family) WHERE active=1;
CREATE TABLE IF NOT EXISTS detection_matches(
 uid TEXT, ts INTEGER, revision INTEGER REFERENCES detection_rules, reason TEXT, evaluated INTEGER, digest TEXT,
 PRIMARY KEY(uid,ts,revision,digest)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS matches_time ON detection_matches(evaluated DESC);
CREATE TABLE IF NOT EXISTS playbook_history(
 revision INTEGER PRIMARY KEY, name TEXT, body TEXT, actor TEXT, created INTEGER);
"""
FIELDS = {'rule.id':'rule_id','rule.level':'rule_level','rule.description':'rule_desc',
          'agent.id':'agent_id','agent.name':'agent_name','SourceIp':'src_ip','DestinationIp':'dst_ip',
          'User':'user','Message':'message','decoder.name':'decoder','Program':'program'}
DEFAULT = """title: SSH review
logsource:
    product: wazuh
    service: alerts
detection:
    selection:
        rule.id: '5710'
    condition: selection
level: medium"""
BROAD = DEFAULT.replace("'5710'", "['5710', '5716']")


class Loader(yaml.SafeLoader):
    def construct_mapping(self,node,deep=False):
        from yaml.nodes import MappingNode
        require(isinstance(node,MappingNode),"mapping")
        out={}
        for k,v in node.value:
            key=self.construct_object(k)
            if key is True and k.value=="on":
                key="on"  # YAML 1.1 trigger key
            require(isinstance(key,str) and key not in out,f'line {k.start_mark.line+1} · key')
            out[key]=self.construct_object(v,deep=True)
        return out


def safe_yaml(text):
    require(isinstance(text,str) and 0<len(text)<=32768,'YAML 1–32768')
    try:
        depth=0
        for n,e in enumerate(yaml.parse(text,Loader=Loader)):
            require(n<1024 and not getattr(e,'anchor',None) and not getattr(e,'tag',None),
                    f'line {e.start_mark.line+1} · complexity / anchor / tag')
            if isinstance(e,(yaml.events.MappingStartEvent,yaml.events.SequenceStartEvent)):
                depth+=1
            if isinstance(e,(yaml.events.MappingEndEvent,yaml.events.SequenceEndEvent)):
                depth-=1
            require(depth<=10,'YAML depth > 10')
        loader=Loader(text)
        try:
            obj=loader.get_single_data()
        finally:
            loader.dispose()
        require(isinstance(obj,dict),'YAML mapping')
        json.dumps(obj,allow_nan=False,ensure_ascii=False).encode()
        return obj
    except (yaml.YAMLError,TypeError,UnicodeError,OverflowError,RecursionError) as exc:
        raise ValueError('YAML syntax / type') from exc


@dataclass(frozen=True)
class Rule:
    name: str
    tests: dict
    condition: tuple

    def check(self,row):
        """반환: (True 맞음 | False 안 맞음 | None 모름, 까닭). 값이 없거나 너무 긴 필드는 '안 맞음'이 아니라 '모름'이다.
        모르는 값이 무엇이든 결과가 같을 때만 답한다: A or B는 하나가 맞으면 맞고, A and B는 하나가 안 맞으면 안 맞는다."""
        results={}
        missing=set()
        for name,tests in self.tests.items():
            hits=[]
            for field,op,choices in tests:
                val=row.get(field)
                if val is None or len(str(val))>8192:
                    missing.add(field)
                    hits.append(None)
                    continue
                val=str(val).casefold()
                if op=='eq':
                    hits.append(val in choices)
                elif op=='contains':
                    hits.append(any(x in val for x in choices))
                elif op=='startswith':
                    hits.append(val.startswith(choices))
                else:
                    hits.append(val.endswith(choices))
            results[name]=_all(hits)
        a,*rest=self.condition
        result=results[a]
        if rest:
            b=results[rest[-1]]
            if rest[0]=='or':
                result=_not(_all([_not(result),_not(b)]))
            else:
                result=_all([result,_not(b) if len(rest)==3 else b])
        if result is None:
            return None,', '.join(sorted(missing))
        return result,' '.join(f"{k}={'?' if v is None else int(v)}" for k,v in results.items())


def _all(values):
    """세 값의 '그리고': 하나라도 안 맞으면 안 맞음, 아니면서 모르는 것이 있으면 모름."""
    return False if False in values else None if None in values else True


def _not(value):
    return None if value is None else not value


def convert(text):
    spec=safe_yaml(text)
    from .masking import mask
    require(not mask(text)[1],'sensitive field')
    extra=set(spec)-{'title','id','description','author','date','references','tags','level','status',
                     'falsepositives','logsource','detection','license','modified'}
    require(not extra,'unsupported: '+', '.join(sorted(extra))[:100])
    require(spec.get('logsource')==dict(product='wazuh',service='alerts'),'logsource.product=wazuh / service=alerts')
    name=spec.get('title')
    require(isinstance(name,str) and re.fullmatch(r'[\w .:/()-]{1,100}',name) and name.strip()==name,'title')
    d=spec.get('detection')
    require(isinstance(d,dict) and isinstance(d.get('condition'),str),'detection.condition')
    cond=tuple(d.pop('condition').split())
    require(len(cond)==1 or len(cond)==3 and cond[1] in ('and','or')
            or len(cond)==4 and cond[1:3]==('and','not'),'detection.condition · A / A and B / A or B / A and not B')
    require(set(d)=={cond[0],cond[-1]},'detection.condition · missing or unused selection')
    tests={}
    for group,sel in d.items():
        path='detection.'+group
        require(re.fullmatch('[a-zA-Z_][a-zA-Z_0-9]{0,31}',group) and group not in ('and','not','or')
                and isinstance(sel,dict) and 1<=len(sel)<=6,path+' · selection mapping (1–6)')
        tests[group]=[]
        for key,values in sel.items():
            field,sep,op=key.partition('|')
            err=path+'.'+key[:80]
            require(field in FIELDS and (not sep or op in ('contains','startswith','endswith')),err+' · field / modifier')
            values=values if isinstance(values,list) else [values]
            require(1<=len(values)<=8,err+' · list (1–8)')
            for v in values:
                require((isinstance(v,str) or type(v) is int and field in ('rule.id','rule.level'))
                        and 0<len(str(v))<=160 and not set('*?\\\x00')&set(str(v)),err+' · literal')
            tests[group].append((FIELDS[field],op or 'eq',tuple(str(v).casefold() for v in values)))
    return Rule(name,tests,cond)


def replay(rule,cases):
    """One incident = one vote. Unknown labels and non-evaluable cases never earn credit."""
    totals=dict(tp=0,fp=0,fn=0,tn=0,hold=0,unlabelled=0)
    out=[]
    start=time.perf_counter_ns()
    for name,truth,rows in cases:
        checks=[(r, *rule.check(r)) for r in rows]
        hit=[r for r,v,_ in checks if v]
        decision=True if hit else None if not checks or any(v is None for _,v,_ in checks) else False
        key='hold' if decision is None else 'unlabelled' if truth is None else ('t' if truth==decision else 'f')+('p' if decision else 'n')
        totals[key]+=1
        out.append(dict(case=name,truth=truth,result=key,hit=[r['uid'] for r in hit],
                        reasons=[(r['uid'],v,why) for r,v,why in checks],
                        priority=priority(hit),context=assess(rows)))
    elapsed=(time.perf_counter_ns()-start)//1000
    tp=totals['tp']
    def ratio(n,d):
        return round(n/d,3) if d else None
    return dict(counts=totals,rows=out,us=elapsed,precision=ratio(tp,tp+totals['fp']),
                recall=ratio(tp,sum(t is True for _,t,_ in cases)),hold=ratio(totals['hold'],len(cases)))


def priority(rows):
    """Replay only the severity and repetition components, using unique alert IDs."""
    import math
    unique={r['uid']:r for r in rows}
    return (4*max(r.get('rule_level') or 0 for r in unique.values())+
            min(20,round(5*math.log2(len(unique))))) if unique else 0


def training():
    def event(n,rid,user):
        return dict(uid=str(n),rule_id=rid,user=user,rule_level=5,agent_id='012',
                    agent_name='training',src_ip='192.0.2.12',ts=1798761600000+n*3600000)
    return [('A',False,[event(i,'5716','batch') for i in (1,2,3)]),
            ('B',True,[event(i,'5710',u) for i,u in zip((5,7,13),('demo1','demo2','demo3'))]),
            ('C',False,[event(14,'5715','batch')]),('D',None,[event(15,None,None)])]


def activate(c,body,actor,expected):
    rule=convert(body)
    c.execute('BEGIN IMMEDIATE')
    try:
        previous=c.execute('SELECT id FROM detection_rules WHERE active AND family=?',(rule.name,)).fetchone()
        require((previous[0] if previous else 0)==expected,'revision changed')
        c.execute('UPDATE detection_rules SET active=0 WHERE active AND family=?',(rule.name,))
        require(c.execute('SELECT count(*) FROM detection_rules WHERE active').fetchone()[0]<16,'16 active rules')
        rid=c.execute('INSERT INTO detection_rules(family,body,created,actor,active) VALUES(?,?,?,?,1)',
                      (rule.name,body,db.now_ms(),actor)).lastrowid
        c.execute('COMMIT')
        return rid
    finally:
        db.rollback(c)


def apply(c,rows):
    rules=[(r['id'],convert(r['body'])) for r in c.execute('SELECT id,body FROM detection_rules WHERE active')]
    if not rules or not rows:
        return
    now=db.now_ms()
    records=[dict(r) for r in rows]
    digests={}
    for rid,rule in rules:
        start=time.perf_counter_ns()
        hits=[]
        skipped=0
        for r in records:
            matched,why=rule.check(r)
            if matched:
                if r['id'] not in digests:
                    raw=c.execute("SELECT raw FROM ev.events WHERE id=? AND uid=? AND ts=?",
                                  (r['id'],r['uid'],r['ts'])).fetchone()
                    if raw is None:
                        skipped+=1
                        continue
                    digests[r['id']]=hashlib.sha256(raw[0].encode()).hexdigest()
                hits.append((r['uid'],r['ts'],rid,why,now,digests[r['id']]))
            skipped+=matched is None
        elapsed=(time.perf_counter_ns()-start)//1000
        c.execute('BEGIN IMMEDIATE')
        try:
            n=c.executemany('INSERT OR IGNORE INTO detection_matches VALUES(?,?,?,?,?,?)',hits).rowcount
            c.execute("""UPDATE detection_rules SET checked=checked+?, missed=missed+?, matched=matched+?,
                       elapsed_us=elapsed_us+?, recent=coalesce(?,recent) WHERE id=?""",
                      (len(rows),skipped,n,elapsed,now if n else None,rid))
            c.execute('COMMIT')
        finally:
            db.rollback(c)


SSH_FAILURES = ("5710", "5716", "5760")


def assess(rows):
    """A single-source sparse authentication hypothesis. Clear means no such link."""
    if not rows or any(not r.get('rule_id') for r in rows):
        return 'hold'
    if all(r['rule_id']=='5715' for r in rows):
        return 'clear'
    sources={(r.get('agent_id'),r.get('agent_name'),r.get('src_ip')) for r in rows}
    if not all(all(key) for key in sources):
        return 'hold'
    if len(sources)!=1:
        return 'clear'
    if any(r.get('ts') is None for r in rows):
        return 'hold'
    return 'investigate' if sparse(rows) else 'hold'


ATTEMPT_MS = 120000      # sshd의 LoginGraceTime 기본값. 한 연결은 이 안에 로그인을 끝내야 한다


def attempts(rows):
    """실패 경보를 한 번의 시도로 묶는다. 비밀번호를 한 번 틀려도 Wazuh 경보는 여러 건이다(없는 계정은 5710 · 5503 · 5710, 있는 계정은 5503 · 5760).
    한 시도 = 한 출발지가 한 계정 이름으로, 첫 경보부터 2분 안에 낸 실패 전부. 이름은 대소문자를 가리지 않는다.
    이름이 없는 경보(PAM 등)는 같은 출발지의 그 2분 안의 마지막 시도에 넣고, 넣을 곳이 없으면 이름 없는 시도로 센다.
    sshd의 것이 아닌 실패는 묶지 않고 한 건을 한 시도로 센다(ssh=False). 반환: [{ts, user, rules, rows, src_ip, ssh}] (시각 순)
    이름을 수만 개 바꿔 보내도 느려지지 않게 출발지마다 이름별 마지막 시도만 기억한다."""
    out, last, named = [], {}, {}
    for r in sorted(rows, key=lambda r: r['ts']):
        ssh = r['rule_id'] in SSH_FAILURES or r.get('program') == 'sshd'
        src = r['src_ip']
        name = r['user'].strip().casefold() if r.get('user') else '' if r['rule_id'] == '5710' else None
        t = None
        if ssh:
            t = last.get(src)      # 이름 없는 시도가 있다면 그것은 늘 마지막 시도다
            if t and name is not None and t['user'] not in (None, name):
                t = named.get((src, name))
            if t and r['ts'] - t['ts'] > ATTEMPT_MS:
                t = None
        if t is None:
            t = dict(ts=r['ts'], user=name, rules=set(), rows=[], src_ip=src, ssh=ssh)
            out.append(t)
            if ssh:
                last[src] = t
        if t['user'] is None:
            t['user'] = name
        if ssh and t['user'] is not None:
            named[src, t['user']] = t
        t['rules'].add(r['rule_id'])
        t['rows'].append(r)
    return [dict(t, user=t['user'] or '') for t in out]


def sparse(rows):
    """A review signal, never proof of compromise. The caller isolates one asset and source."""
    tries = attempts(rows)
    if not 3<=len(tries)<=24 or not all(t['ssh'] for t in tries):
        return False
    # Count unknown accounts only for the threshold, but measure spacing on the
    # entire failure sequence. Otherwise a subset of a scheduled job looks irregular.
    unknown = {t['user'] for t in tries if t['user'] and '5710' in t['rules']}
    if len(unknown)<3:
        return False
    stamps=[t['ts'] for t in tries]
    gaps=[b-a for a,b in zip(stamps,stamps[1:])]
    span = stamps[-1]-stamps[0]
    jitter = max(gaps)-min(gaps)
    sustained = span >= 6*3600000 and len(unknown) >= 6 and jitter >= 600000
    return span<=86400000 and min(gaps)>=600000 and (sustained or jitter>max(300000,min(gaps)//4))


def historical(c,iid=0):
    """Bounded local replay from protected, immutable incident evidence."""
    from .normalize import normalize
    cases=[]
    where='AND id=?' if iid else ''
    remaining=4*1024*1024
    for inc in c.execute(f"""SELECT id,classification FROM incidents WHERE is_test=0 {where}
                           ORDER BY id DESC LIMIT 24""",(iid,) if iid else ()).fetchall():
        ident=inc['id']
        refs=c.execute("""SELECT id,length(CAST(snapshot AS BLOB)) FROM evidence
                       WHERE kind='alert' AND incident_id=? ORDER BY id LIMIT 101""",(ident,)).fetchall()
        cost=sum(n for _,n in refs)
        if len(refs)>100 or cost>remaining:
            raise ValueError('replay limit · 100 alerts / case, 4 MiB total')
        remaining-=cost
        rows=[]
        for key,_ in refs:
            e=c.execute('SELECT * FROM evidence WHERE id=? AND incident_id=?',(key,ident)).fetchone()
            require(e and hashlib.sha256(e['snapshot'].encode()).hexdigest()==e['sha256'],'evidence integrity')
            values=normalize(e['snapshot'],'alert','replay',key,0)
            columns='uid kind ts orig_ts ingested_at agent_id agent_name agent_ip rule_id rule_level rule_desc rule_groups mitre src_ip dst_ip user decoder program location message'.split()
            row=dict(zip(columns,values))
            row['uid']=str(key)
            rows.append(row)
        truth={'true_positive':True,'false_positive':False,'benign':False}.get(inc['classification'])
        cases.append((ident,truth,rows))
    return cases

def evidence_matches(c,iid):
    return c.execute("""SELECT DISTINCT d.family,d.id,m.reason FROM evidence e
                    JOIN detection_matches m ON e.event_uid=m.uid AND e.event_ts=m.ts AND e.sha256=m.digest
                    JOIN detection_rules d ON d.id=m.revision WHERE e.incident_id=? LIMIT 20""",(iid,)).fetchall()
