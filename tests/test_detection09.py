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

from soc import detection


@pytest.mark.parametrize("name,rr,aa,mm,ids,truth",HOLDOUT)
def test_sparse_holdout(lab,name,rr,aa,mm,ids,truth):
    c,add=lab
    uids=[add(i,*row) for i,row in enumerate(zip(rr,aa,mm,ids))]
    assert detection.assess([dict(r) for r in c.execute("SELECT * FROM ev.events")])==truth
    correlate.run_once(c)
    correlate.run_once(c)
    cases=c.execute("SELECT id FROM incidents").fetchall()
    assert len(cases)==int(truth=='investigate')
    if cases:
        assert {r[0] for r in c.execute('SELECT event_uid FROM evidence')}==set(uids)


@pytest.mark.parametrize('bad',["User|re: x","User|all: x","foo: x","User: '*'","User: null",
                                "User: &anchor x","User: [A, *anchor]","User: 42","User: x\n        User: y"])
def test_sigma_rejected(bad):
    with pytest.raises(ValueError):
        detection.convert(detection.DEFAULT.replace("rule.id: '5710'",bad))


def test_sigma_replay_versions_live_and_duplicate(lab):
    c,add=lab
    broad=detection.convert(detection.BROAD)
    narrow=detection.convert(detection.DEFAULT)
    a,b=[detection.replay(rule,detection.training()) for rule in (broad,narrow)]
    assert a['counts']==dict(tp=1,fp=1,fn=0,tn=1,hold=1,unlabelled=0)
    assert b['counts']==dict(tp=1,fp=0,fn=0,tn=2,hold=1,unlabelled=0)
    rev=detection.activate(c,detection.BROAD,'admin',0)
    with pytest.raises(ValueError):
        detection.activate(c,detection.DEFAULT,'admin',0)
    rev2=detection.activate(c,detection.DEFAULT,'admin',rev)
    detection.activate(c,detection.DEFAULT.replace('SSH review','Other'),'admin',0)
    add(1)
    add(2,'5716')
    correlate.run_once(c)
    auth.set_setting(c,"corr_cursor",0)
    correlate.run_once(c)
    assert c.execute('select count(distinct uid),count(*) from detection_matches').fetchone()[:]==(1,2)
    assert c.execute('select count(*) from incidents').fetchone()[0]==0
    detection.activate(c,detection.BROAD,'admin',rev2)
    assert c.execute('select count(*) from detection_rules where active').fetchone()[0]==2


def test_history_replay_is_read_only_and_checks_integrity(lab):
    c,add=lab
    iid=incidents.create(c,'replay','manual','test')
    incidents.add_evidence(c,iid,[add(),add(1,'5716')],'test')
    incidents.set_status(c,iid,'closed','test','false_positive','fixture')
    n=c.total_changes
    data=detection.historical(c,iid)
    rule=detection.convert(detection.DEFAULT)
    report=detection.replay(rule,data)
    assert report['counts']['fp']==1 and report['rows'][0]['hit']==['1']
    assert c.total_changes==n
    c.execute("UPDATE evidence SET snapshot='{}'")
    with pytest.raises(ValueError,match='integrity'):
        detection.historical(c,iid)


def test_logic_and_hold():
    r=detection.convert(detection.DEFAULT.replace('    condition: selection',
        '    service_account:\n        User|startswith: batch\n    condition: selection and not service_account'))
    for user,decision in [('BATCH2',False),('temp',True),(None,None)]:
        assert r.check(dict(rule_id='5710',user=user))[0] is decision


def test_designer_roundtrip_and_reorder():
    from soc import designer
    from pathlib import Path
    for p in Path('playbooks').glob('*.yaml'):
        body=p.read_text()
        pb=designer.load(body)
        order=list(range(len(pb['steps'])))
        when=[json.dumps(s.get('when')) for s in pb['steps']]
        assert designer.load(designer.edit(body,pb['id'],order,when))==pb
        if pb['id']=='pb-block-ip':
            order[1],order[2]=order[2],order[1]
            with pytest.raises(ValueError):
                designer.edit(body,pb['id'],order,when)


def test_irregular_unknown_sample_from_a_regular_hourly_sequence(lab):
    c,add=lab
    for i in range(25):
        add(i,'5710' if i in (0,1,4,11,13,23) else '5716',str(i),i*60)
    correlate.run_once(c)
    assert [r[0] for r in c.execute("SELECT corr_rule FROM incidents")]==['auth_slow']
    assert c.execute("SELECT count(*) FROM evidence").fetchone()[0]==25


@pytest.mark.parametrize("times,expected",[(list(range(160,182)),"auth_bruteforce"),(list(range(200,1300,50)),"auth_slow")])
def test_sparse_becomes_volume_without_a_second_incident(lab,times,expected):
    c,add=lab
    for i,m in enumerate([0,45,151]+times):
        add(i,'5710',str(i),m)
    correlate.run_once(c)
    assert [r[0] for r in c.execute("SELECT corr_rule FROM incidents")]==[expected]
    assert c.execute("SELECT count(*) FROM evidence").fetchone()[0]==25


def test_state_index_identity_and_pending(lab):
    c,add=lab
    row=dict(wazuh={'agent':{'id':'012','name':'node-012'},'schema':{'version':'1.0.0'}},
             vulnerability=dict(id=CVE['value'],severity='High',detected_at='1970-01-01T00:00:00.100Z'),
             package=dict(name='demo',version='1.2'))
    intelligence.refresh(c,feed({'_source':row},fmt='wazuh-inventory/1'),300)
    iid=incidents.create(c,'review','manual','test')
    incidents.add_evidence(c,iid,[add()],'test')
    assert incidents.score(c,iid,at=300)[0]==30
    row['vulnerability']['severity']='-'
    intelligence.refresh(c,feed(row,fmt='wazuh-inventory/1',issued=299),300)
    assert incidents.score(c,iid,at=300)[0]==20


A, B = "{rule.id: '5710'}", "{User: root}"
T, F, U = dict(rule_id='5710'), dict(rule_id='1'), dict()                       # A가 맞음, 안 맞음, 값이 없음
def _b(v): return {} if v is None else dict(user='root' if v else 'kim')


@pytest.mark.parametrize("condition,table", [
    ("a or b",      {(1,1):1, (1,0):1, (1,None):1, (0,1):1, (0,0):0, (0,None):None, (None,1):1, (None,0):None, (None,None):None}),
    ("a and b",     {(1,1):1, (1,0):0, (1,None):None, (0,1):0, (0,0):0, (0,None):0, (None,1):None, (None,0):0, (None,None):None}),
    ("a and not b", {(1,1):0, (1,0):1, (1,None):None, (0,1):0, (0,0):0, (0,None):0, (None,1):0, (None,0):None, (None,None):None})])
def test_an_empty_field_is_unknown_not_a_mismatch(condition, table):
    """v1.5.0까지: 아무 필드나 하나 비면 규칙 전체를 판단하지 않아, 확실히 맞는 'A or B'도 빠졌다."""
    rule = detection.convert(f"title: t\nlogsource: {{product: wazuh, service: alerts}}\ndetection:\n  a: {A}\n  b: {B}\n  condition: {condition}")
    for (a, b), want in table.items():
        got, why = rule.check({**{1: T, 0: F, None: U}[a], **_b(b)})
        assert got is (None if want is None else bool(want)), (condition, a, b)
        assert why and ('?' in why or a is not None and b is not None or got is None), why


def test_a_field_that_fails_decides_a_group_with_an_empty_one():
    rule = detection.convert("title: t\nlogsource: {product: wazuh, service: alerts}\ndetection:\n  a: {rule.id: '5710', User: root}\n  condition: a")
    assert rule.check(dict(rule_id='1'))[0] is False                 # 사용자가 무엇이든 안 맞는다
    assert rule.check(dict(rule_id='5710')) == (None, 'user')         # 사용자에 달렸다: 모름


def test_same_alert_id_and_time_cannot_transfer_rule(lab):
    c,add=lab
    detection.activate(c,detection.DEFAULT,'admin',0)
    uid=add()
    correlate.run_once(c)
    iid=incidents.create(c,'check','manual','test')
    incidents.add_evidence(c,iid,[uid],'test')
    assert len(detection.evidence_matches(c,iid))==1
    c.execute("UPDATE evidence SET sha256='changed' WHERE incident_id=?",(iid,))
    assert not detection.evidence_matches(c,iid)


def test_wrong_rule_exposes_miss_and_false_positive():
    wrong=detection.convert(detection.DEFAULT.replace('5710','5716'))
    result=detection.replay(wrong,detection.training())
    assert result['counts']==dict(tp=0,fp=1,tn=1,fn=1,hold=1,unlabelled=0)
    assert result['precision']==result['recall']==0


def test_preexisting_score_kept_on_upgrade(lab):
    from soc import intelligence
    c,add=lab
    iid=incidents.create(c,'legacy','manual','test')
    incidents.add_evidence(c,iid,[add()],'test')
    c.execute("DROP TABLE first_risk")
    c.execute("UPDATE incidents SET risk_score=30,risk_detail='[]'")
    name=c.execute('PRAGMA database_list').fetchone()[2]
    reopened=db.open_soc(name)
    incidents.score(reopened,iid)
    assert reopened.execute("SELECT score,version FROM first_risk").fetchone()[:]==(30,'legacy')
    reopened.close()


def test_state_index_unsupported_identity(lab):
    c,_=lab
    row={'wazuh':{'schema':{'version':'99'},'agent':{'id':'012','name':'node-012'}},
         'vulnerability':{'id':CVE['value'],'severity':'High','detected_at':'1970-01-01T00:00:00.100Z'},
         'package':{'name':'demo','version':'1'}}
    with pytest.raises(ValueError):
        intelligence.refresh(c,feed(row,fmt='wazuh-inventory/1'),300)


def test_bilingual_observations():
    for rid in EXPLAIN:
        row=dict(rule_id=rid,agent_name='test-node',src_ip='192.0.2.22',user='training')
        for lang in ['en','ko']:
            summary=humanize.observation(row,lang)
            if rid!='999999':
                assert 'test-node' in summary and summary!=rid
            if rid=='5710':
                assert 'training' in summary and '192.0.2.22' in summary
    assert 'login' not in humanize.observation(dict(rule_id='60103'),'en').lower()


def test_web_connection_never_reuses_another_root(tmp_path,monkeypatch):
    import threading
    from soc import webcore
    monkeypatch.setattr(webcore,'_local',threading.local())
    for n in (1,2):
        path=str(tmp_path/f'events{n}.db')
        db.init_events(path).close()
        monkeypatch.setitem(webcore.cfg,'soc_db',str(tmp_path/f'soc{n}.db'))
        monkeypatch.setitem(webcore.cfg,'events_db',path)
        c=webcore.get_db()
        assert not c.execute('SELECT 1 FROM incidents').fetchone()
        incidents.create(c,'local','manual','test')
    c.close()


@pytest.mark.parametrize('order',[(0,1,2,3,4),(0,4,1,3,2)])
def test_sparse_keeps_known_account_failures_in_the_same_series(lab,order):
    c,add=lab
    labels=['5710','5710','5710','5760','5716']
    times=[0,68,119,177,246]
    uids=[add(i,labels[i],str(i),times[i],
              rule={'id':labels[i],'level':5,'groups':['authentication_failed']}) for i in order]
    correlate.run_once(c)
    assert [r[0] for r in c.execute("SELECT corr_rule FROM incidents")]==['auth_sparse']
    assert {r[0] for r in c.execute('SELECT event_uid FROM evidence')}==set(uids)


def test_file_to_case_replay_priority_preview_and_restart(tmp_path):
    """One file, two hypotheses and a late alert. No external actors."""
    from pathlib import Path
    from soc import config, designer
    from soc.ingest import Tail
    evpath, socpath = str(tmp_path/'events.db'), str(tmp_path/'soc.db')
    ev = db.init_events(evpath)
    c = db.open_soc(socpath,evpath)
    correlate.run_once(c)
    revision = detection.activate(c,detection.BROAD,'operator',0)
    feedfile = tmp_path/'alerts.json'
    lines=[]
    for i,(typ,name,hour,asset) in enumerate([
        ('5716','batch',1,'013'),('5716','batch',2,'013'),('5716','batch',3,'013'),
        ('5710','demo1',5,'012'),('5710','demo3',13,'012'),('5710','demo2',7,'012')]):
        lines.append(json.dumps(dict(id=f'fixture.{i}',timestamp=f'2026-12-20T{hour:02}:00:00Z',
            rule=dict(id=typ,level=5,groups=['authentication_failed']),
            agent=dict(id=asset,name='node-'+asset),
            data=dict(srcip='192.0.2.12',dstuser=name),full_log='notice CVE-2025-10001'))+'\n')
    feedfile.write_text(''.join(lines))
    limits=dict(batch_lines=100,max_read_bytes=1<<20)
    Tail(ev,str(feedfile),'alert',limits).poll()
    correlate.run_once(c)
    assert [r[0] for r in c.execute('SELECT corr_rule FROM incidents')]==['auth_sparse']
    assert [r[0] for r in c.execute('SELECT event_uid FROM evidence ORDER BY event_ts')]==[
        'a:fixture.3','a:fixture.5','a:fixture.4']
    assert [r['id'] for r in detection.evidence_matches(c,1)]==[revision]
    assert c.execute('SELECT count(*) FROM detection_matches').fetchone()[0]==6
    cases=detection.historical(c,1)
    before=c.total_changes
    report=detection.replay(detection.convert(detection.DEFAULT),cases)
    assert report['rows'][0]['context']=='investigate' and report['counts']['unlabelled']==1
    book=designer.load(Path('playbooks/pb-block-ip.yaml').read_text())
    steps=designer.inspect(c,config.load(str(tmp_path/'none.yaml')),book,1,dict(agent_id='000',src_ip=IP['value']))
    assert any(step['error'] for step in steps) and c.total_changes==before
    assert c.execute('SELECT count(*) FROM playbook_runs').fetchone()[0]==0
    intelligence.refresh(c,feed(CVE),300)
    assert incidents.score(c,1,at=300,persist=False)[0]==38
    assert incidents.score(c,1,at=2000,persist=False)[0]==28
    detection.activate(c,detection.DEFAULT,'operator',revision)
    c.close()
    ev.close()
    ev=db.init_events(evpath)
    c=db.open_soc(socpath,evpath)
    Tail(ev,str(feedfile),'alert',limits).poll()
    assert correlate.run_once(c)==0
    assert c.execute('SELECT count(*) FROM incidents').fetchone()[0]==1
    assert c.execute('SELECT count(*) FROM detection_matches').fetchone()[0]==6
    assert c.execute('SELECT body FROM detection_rules WHERE active').fetchone()[0]==detection.DEFAULT
    assert detection.historical(c,1)==cases
    c.close()
    ev.close()
