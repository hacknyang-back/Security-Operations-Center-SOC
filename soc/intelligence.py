"""Offline snapshots. No URL fetching, raw report storage or external queries."""
import ipaddress
import json
import re
from datetime import datetime

from . import db
from .normalize import _get

SCHEMA = """
CREATE TABLE IF NOT EXISTS intel_sources(
 source TEXT PRIMARY KEY, issued INTEGER, expires INTEGER, basis TEXT, imported INTEGER);
CREATE TABLE IF NOT EXISTS intel_values(
 source TEXT REFERENCES intel_sources ON DELETE CASCADE, kind TEXT, indicator TEXT,
 state TEXT, asset TEXT, host TEXT, package TEXT, version TEXT, observed INTEGER,
 PRIMARY KEY(source,kind,indicator,asset,host,package)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS intel_lookup ON intel_values(kind,indicator);
CREATE TABLE IF NOT EXISTS first_risk(
 iid INTEGER PRIMARY KEY REFERENCES incidents ON DELETE CASCADE, at INTEGER, version TEXT,
 score INTEGER, factors TEXT);
"""
TOKEN = re.compile(r'[a-zA-Z0-9_.:+@~-]{1,100}')
CVE = re.compile(r'CVE-[0-9]{4}-[0-9]{4,7}')
VERSION = 'SOC-09.1'


def require(ok, why):
    if not ok:
        raise ValueError(why)


def unique(items):
    out = {}
    for k,v in items:
        require(k not in out,'duplicate key')
        out[k] = v
    return out


def token(s):
    require(isinstance(s,str) and TOKEN.fullmatch(s),'identifier')
    return s


def value(kind,s):
    require(isinstance(s,str) and len(s)<=253,'value')
    if kind=='ip':
        require('%' not in s,'IP')
        ip=ipaddress.ip_address(s)
        return str(getattr(ip,'ipv4_mapped',None) or ip)
    if kind=='domain':
        s=s.lower().removesuffix('.')
        require('.' in s and all(re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',p)
                                 for p in s.split('.')),'domain')
        return s
    require(kind=='sha256' and re.fullmatch('[0-9a-fA-F]{64}',s),'type or SHA256')
    return s.lower()


def finding(x,inventory=False):
    # Elastic/OpenSearch hit or an individual Wazuh finding from a trusted offline export.
    x=x.get('_source',x)
    agent=_get(x,'wazuh.agent') or x.get('agent')
    if _get(x,'wazuh.agent'):
        require(_get(x,'wazuh.schema.version') in (None,'1.0.0') and 'agent' not in x,'schema')
    if inventory:
        require(not _get(x,'event.action'),'state document')
        state='active'
        t=x['vulnerability']['detected_at']
    else:
        action=_get(x,'event.action')
        state={'vulnerability-detected':'active','vulnerability-resolved':'resolved'}.get(action)
        t=x['@timestamp']
    if state=='active' and (_get(x,'vulnerability.severity')=='-' or _get(x,'vulnerability.score.base')==-1):
        state='unknown'
    require(state and (state!='active' or _get(x,'vulnerability.severity') in
                       ('Low','Medium','High','Critical')),'finding action or severity')
    stamp=datetime.fromisoformat(t.removesuffix('Z')+'+00:00' if t.endswith('Z') else t)
    require(stamp.tzinfo,'timezone')
    return dict(type='cve',value=x['vulnerability']['id'],state=state,asset=agent['id'],
                host=agent['name'],package=x['package']['name'],version=x['package']['version'],
                observed=int(stamp.timestamp()*1000))


def parse(raw,now):
    require(len(raw)<=512000,'size')
    try:
        doc=json.loads(raw,object_pairs_hook=unique)
        require(isinstance(doc,dict) and set(doc)=={'format','source','issued','expires','basis','items'}
                and doc['format'] in ('soc-intel/1','wazuh-findings/1','wazuh-inventory/1'),'format')
        src=token(doc['source'])
        start,end=doc['issued'],doc['expires']
        require(type(start) is type(end) is int and 0<start<=now<end<=start+90*86400000,'time')
        require(isinstance(doc['items'],list) and len(doc['items'])<=2000,'items')
        records={}
        for i,x in enumerate(doc['items'],1):
            require(isinstance(x,dict),'object')
            if doc['format']!='soc-intel/1':
                x=finding(x,doc['format']=='wazuh-inventory/1')
            k,state=x['type'],x['state']
            if k=='cve':
                require(set(x)=={'type','state','value','asset','host','package','version','observed'},'CVE fields')
                v,asset,host,pkg,version=[token(x[key]) for key in ('value','asset','host','package','version')]
                require(CVE.fullmatch(v) and re.fullmatch('[0-9]{3,8}',asset) and int(asset)>0,'CVE / agent')
                when=x['observed']
                require(state in ('active','resolved','unknown') and type(when) is int and 0<when<=start,'status or time')
            else:
                require(set(x)=={'type','value','state'} and state in ('active','withdrawn','benign'),'indicator')
                v=value(k,x['value'])
                asset=host=pkg=version=''
                when=start
            key=(k,v,asset,host,pkg)
            row=(src,k,v,state,asset,host,pkg,version,when)
            require(key not in records or records[key]==row,'conflict')
            records[key]=row
        return (src,start,end,token(doc['basis']),now),list(records.values())
    except (ValueError,KeyError,TypeError,AttributeError,OverflowError,OSError,RecursionError) as exc:
        raise ValueError(f"JSON · items[{i}]" if 'i' in locals() else 'JSON · format / issued / expires') from exc


def refresh(c,raw,now):
    meta,rows=parse(raw,now)
    c.execute('BEGIN IMMEDIATE')
    try:
        old=c.execute('SELECT issued FROM intel_sources WHERE source=?',meta[:1]).fetchone()
        require(not old or old[0]<meta[1],'stale revision')
        c.execute('DELETE FROM intel_sources WHERE source=?',meta[:1])
        c.execute('INSERT INTO intel_sources VALUES(?,?,?,?,?)',meta)
        c.executemany('INSERT INTO intel_values VALUES(?,?,?,?,?,?,?,?,?)',rows)
        c.execute('COMMIT')
        return meta[0],len(rows)
    finally:
        db.rollback(c)


def observe(j,f,keys):
    for kind,item in [('ip',f['src_ip']),('ip',f['dst_ip']),('domain',_get(j,'data.dns.rrname')),
                      ('sha256',_get(j,'syscheck.sha256_after'))]:
        if item:
            try:
                keys.add((kind,value(kind,item)))
            except ValueError:
                pass
    # Only explicit identifiers in the alert text, not incidental JSON metadata.
    if f['agent_id'] and f['agent_name'] and _get(j,'data.sca') is None:
        for text in (_get(j,'rule.description'),f['message'],_get(j,'data.vulnerability.cve')):
            if isinstance(text,str):
                for cv in re.finditer(r'\bCVE-[0-9]{4}-[0-9]{4,7}\b',text):
                    keys.add(('cve',cv[0],f['agent_id'],f['agent_name']))


def contributions(c,keys,now):
    hits={'취약점':set(),'위협 지표':set()}
    for k,v,*asset in sorted(keys):
        rows=c.execute("""SELECT * FROM intel_values JOIN intel_sources USING(source)
                        WHERE kind=? AND indicator=? AND issued<=? AND expires>?""",(k,v,now,now))
        matched=[r for r in rows if not asset or asset==[r['asset'],r['host']]]
        if not matched or any(r['state']!='active' for r in matched):
            continue
        for r in matched:
            label='취약점' if asset else '위협 지표'
            hits[label].add(f"{v} {r['asset']} {r['host']} {r['package']} {r['version']} · {r['source']} @{r['observed']}")
    return [(name,10,' / '.join(sorted(values)[:5])) for name,values in hits.items() if values]
