"""Frozen, synthetic Wazuh alert outcomes. No live authentication or external lookups."""
import json
import pytest
from soc import auth, correlate, db, incidents, humanize
from soc.normalize import INSERT_SQL, normalize

# Labels are fixed independently of the detector. Times are minutes since midnight.
# case, rules, accounts, minutes, agent IDs, expected outcome
HOLDOUT = [
    ("weekly-job", ["5716"]*4, ["batch"]*4, [0,120,240,360], ["012"]*4, "hold"),
    ("renamed-job", ["5710"]*4, ["old"]*4, [0,120,240,360], ["012"]*4, "hold"),
    ("irregular", ["5710"]*4, list("abcd"), [0,51,273,355], ["012"]*4, "investigate"),
    ("delayed", ["5710"]*3, list("bac"), [121,0,302], ["012"]*3, "investigate"),
    ("unrelated", ["5710"]*3, list("abc"), [0,76,301], ["012","013","014"], "clear"),
    ("regular-many", ["5710"]*3, list("abc"), [0,90,180], ["012"]*3, "hold"),
    ("insufficient", ["5710"]*2, list("ab"), [0,42], ["012"]*2, "hold"),
    ("one-success", ["5715"], ["user"], [0], ["012"], "clear"),
    ("boundary", ["5710"]*3, list("abc"), [0,42,1441], ["012"]*3, "hold"),
    ("mixed", ["5710","5716","5710"], list("xyz"), [0,61,219], ["012"]*3, "hold"),
]
EXPLAIN = ["5710","5716","5715","550","60122","19008","100200","86601","23503","23504","60103","999999"]

@pytest.fixture
def lab(tmp_path):
    path = str(tmp_path/"events.db")
    ev = db.init_events(path)
    c = db.open_soc(str(tmp_path/"soc.db"),path)
    correlate.run_once(c)
    def add(n=0, rid="5710", account="synthetic", minutes=0, agent="012", **kw):
        j = dict(id=f"sim.{n}", agent=dict(id=agent,name="node-"+agent),
                 timestamp=f"2026-12-{20+minutes//1440:02}T{minutes//60%24:02}:{minutes%60:02}:00+0000",
                 rule=dict(id=rid,level=5,groups=["authentication_failed"] if rid in ("5710","5716") else []),
                 data=dict(srcip="192.0.2.12",dstuser=account),full_log="notice CVE-2025-10001")
        j.update(kw)
        row=normalize(json.dumps(j),"alert","synthetic",n,db.now_ms())
        ev.execute(INSERT_SQL,row)
        return row[0]
    yield c,add
    c.close()
    ev.close()


@pytest.mark.parametrize("check",[None,"passed","failed"])
def test_reference_is_not_a_confirmed_finding(lab,check):
    c,add=lab
    iid=incidents.create(c,"reference","manual","test")
    uid=add(data={"sca":{"check":{"result":check}}} if check else {})
    incidents.add_evidence(c,iid,[uid],"test")
    assert incidents.score(c,iid)[0] == 20

from soc import intelligence

CVE=dict(type='cve',value='CVE-2025-10001',state='active',asset='012',host='node-012',
         package='demo',version='1.2',observed=100)
IP=dict(type='ip',value='192.0.2.12',state='active')


def feed(*items,source='lab',issued=200,fmt='soc-intel/1'):
    return json.dumps(dict(format=fmt,source=source,issued=issued,expires=2000,basis='checked',items=items))


@pytest.mark.parametrize('change,bonus',[({},10),({'state':'resolved'},0),({'asset':'014'},0),
                                         ({'host':'other'},0),({'state':'unknown'},0)])
def test_asset_priority(lab,change,bonus):
    c,add=lab
    iid=incidents.create(c,'review','manual','test')
    incidents.add_evidence(c,iid,[add()],'test')
    item=dict(CVE,**change)
    assert intelligence.refresh(c,feed(item,item),300)==('lab',1)
    assert incidents.score(c,iid,at=300,persist=False)[0]==20+bonus
    c.execute("INSERT INTO watchlist(type,value,weight,added_by,ts) VALUES('asset','node-012',12,'test',150)")
    assert incidents.score(c,iid,at=300)[0]==32+bonus
    assert c.execute('SELECT score FROM first_risk').fetchone()[0]==20


def test_intel_lifecycle_and_atomic_failure(lab):
    import sqlite3
    c,add=lab
    iid=incidents.create(c,'review','manual','test')
    incidents.add_evidence(c,iid,[add(),add(1)],'test')
    score=lambda t: incidents.score(c,iid,at=t,persist=False)[0]
    intelligence.refresh(c,feed(IP,CVE),300)
    assert (score(300),score(2000))==(45,25)
    for raw in ('{}','[',feed(IP),feed(IP,dict(IP,state='withdrawn'),issued=210),feed(CVE,{},issued=220)):
        with pytest.raises(ValueError):
            intelligence.refresh(c,raw,300)
        assert score(300)==45
    c.execute("CREATE TRIGGER fail BEFORE INSERT ON intel_values BEGIN SELECT RAISE(ABORT,'full'); END")
    with pytest.raises(sqlite3.Error):
        intelligence.refresh(c,feed(CVE,issued=250),300)
    assert score(300)==45
    c.execute('DROP TRIGGER fail')
    intelligence.refresh(c,feed(dict(IP,state='benign'),source='other'),300)
    assert score(300)==35
    intelligence.refresh(c,feed(dict(IP,state='withdrawn'),dict(CVE,state='resolved'),issued=299),300)
    assert score(300)==25


def test_wazuh_finding_and_other_indicators(lab):
    c,add=lab
    report={'@timestamp':'1970-01-01T09:00:00.100+09:00','agent':dict(id='012',name='node-012'),
            'event':dict(action='vulnerability-detected'),'package':dict(name='demo',version='1.2'),
            'vulnerability':dict(id=CVE['value'],severity='High')}
    intelligence.refresh(c,feed(report,fmt='wazuh-findings/1'),300)
    assert c.execute('SELECT observed FROM intel_values').fetchone()[0]==100
    intelligence.refresh(c,feed(dict(IP,type='domain',value='Lab.example.'),
                                dict(IP,type='sha256',value='A'*64),source='second'),300)
    iid=incidents.create(c,'review','manual','test')
    uid=add(data={'dns':{'rrname':'lab.example'}},syscheck={'sha256_after':'a'*64})
    incidents.add_evidence(c,iid,[uid],'test')
    total,items=incidents.score(c,iid,at=300)
    assert total==40 and 'lab.example' in str(items) and 'a'*64 in str(items)
