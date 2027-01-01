"""제품 저장소의 내보내기 계약으로 만든 합성 자료. 실제 API를 호출하지 않는다."""
import csv
import io
import json

import pytest

from soc import db, products

EVE = dict(timestamp="2026-12-05T08:00:00.123456+0900",event_type='alert',flow_id=42,
           src_ip='192.0.2.2',dest_ip='192.0.2.4',http={'url':'?key=private-canary'},
           alert=dict(signature_id=1000123,severity=2,action='allowed',signature='private-canary'))
NFT = '2026-12-05T08:00:00+0900 gw kernel: FAC:P90:D LAB IN=ens1 OUT=ens2 SRC=192.0.2.2 DST=192.0.2.4 PROTO=TCP DPT=22'
LAC = dict(id=4,ts=1796500000.1,actor='private-canary',target='local',action='service.status',status='success',args={'password':'private-canary'})
KSC = dict(id=6,last_seen=1796500000.1,severity='medium',status='needs_review',target='192.0.2.4',
           source_tool='lynis',evidence='private-canary')
REPORT = dict(generator='Kali Security Center 1.7.2',findings=[KSC])


def raw(obj):
    return json.dumps(obj).encode()


@pytest.mark.parametrize('kind,data', [('eve',raw(EVE)),('nft',NFT.encode()),('nft',raw({'entries':[{'raw':NFT}]})),
                                        ('lac',raw({'items':[LAC]})),('ksc',raw(REPORT))])
def test_contract_and_replay(kind,data,tmp_path):
    batch=products.preview(kind,data)
    assert not batch['issues'] and len(batch['rows'])==1
    assert 'private-canary' not in json.dumps(batch)
    c=db.open_soc(str(tmp_path/'soc'))
    assert products.save(c,batch,100)==1
    assert products.save(c,batch,200)==0
    c.close()
    c=db.open_soc(str(tmp_path/'soc'))
    assert c.execute("SELECT collected FROM product_events").fetchone()[0]==100
    assert products.save(c,products.preview(kind,data,'other'),200)==1
    assert sum(s['n'] for s in products.stats(c,300))==2
    c.close()


def test_alternative_forms_and_time():
    batch=products.preview('eve',b'\n'.join([raw(EVE),raw({'event_type':'flow'}),b'{bad',raw(dict(EVE,timestamp='2020'))]))
    assert batch['ignored']==1 and batch['issues']=={'time':1,'format':1}
    assert batch['rows'][0]['occurred']==products.preview('nft',NFT.encode())['rows'][0]['occurred']+123
    assert not products.preview('nft',NFT.replace(':D ',':A ').encode())['rows']
    assert products.preview('nft',NFT.replace(':D ',':R ').encode())['rows'][0]['result']=='reject'
    out=io.StringIO()
    w=csv.DictWriter(out,products.COLUMNS)
    w.writeheader()
    w.writerow(KSC)
    csv_rows=products.preview('ksc',out.getvalue().encode('utf-8-sig'))['rows']
    assert products.preview('ksc',raw(REPORT))['rows']==csv_rows
    changed=products.preview('ksc',raw(dict(REPORT,findings=[dict(KSC,status='resolved')])))
    assert changed['rows'][0]['fingerprint']!=csv_rows[0]['fingerprint']


@pytest.mark.parametrize('fmt,data', [('eve',raw(dict(EVE,timestamp='invalid'))),('eve',b'{"event_type":"alert","event_type":"flow"}'),
                                       ('lac',raw({'items':[{},dict(LAC,id=True)]})),('ksc',raw(dict(REPORT,generator='Kali Security Center 99'))),
                                       ('nft',b'FAC:D'),('eve',b'\xff'),('lac',b'['*5000),('ksc',b'a'*1048577),
                                       ('lac',raw({'version':99,'items':[LAC]})),('eve',b'\n'.join([raw(EVE)]*1001))])
def test_malformed(fmt,data):
    batch=products.preview(fmt,data)
    assert batch['issues'] and not batch['rows']


def test_duplicate_import_updates_receipt_without_inventing_new_events(tmp_path):
    c = db.open_soc(str(tmp_path/'soc.db'))
    batch = products.preview('lac', raw({'items':[LAC]}))
    assert products.save(c, batch, 100) == 1
    assert products.save(c, batch, 200) == 0
    row = next(s for s in products.stats(c, 300) if s['name']=='LAC')
    assert row['n'] == 1 and row['last'] == 100 and row['successful'] == 200
    assert row['recent'] == 1
    c.close()


def test_source_upgrade_is_atomic_and_preserves_legacy(tmp_path):
    import sqlite3
    c = sqlite3.connect(tmp_path/'soc', isolation_level=None)
    c.executescript(db.SOC_SCHEMA)
    c.execute("INSERT INTO connectors(name,type,collect) VALUES ('lab','audit',1)")
    c.execute("INSERT INTO audit(ts,actor,action) VALUES (1,'system','fixture')")
    c.execute("INSERT INTO incidents(title,source,created,created_by,updated) VALUES ('x','manual',1,'fixture',1)")
    c.execute("""INSERT INTO product_events(product,origin,kind,occurred,collected,node,severity,result,detail,
              fingerprint,incident_id) VALUES ('LAC','1 · lab','lac',1,2,'demo1','unknown','success','x','old',1)""")
    c.set_authorizer(lambda op, name, *a: sqlite3.SQLITE_DENY if op==sqlite3.SQLITE_CREATE_INDEX and
                     name=='product_source_v2' else sqlite3.SQLITE_OK)
    with pytest.raises(sqlite3.DatabaseError):
        db._product_upgrade(c)
    c.set_authorizer(lambda *args: sqlite3.SQLITE_OK)
    assert 'source_key' not in {r[1] for r in c.execute("PRAGMA table_info(connectors)")}
    c.close()
    c = db.open_soc(str(tmp_path/'soc'))
    assert c.execute("SELECT source_key,origin,incident_id FROM product_events").fetchone()[:] == (None,'1 · lab',1)
    assert c.execute('SELECT action FROM audit').fetchone()[0]=='fixture'
    key = c.execute("SELECT source_key FROM connectors").fetchone()[0]
    assert len(key)==32
    c.close()
    c = db.open_soc(str(tmp_path/'soc'))
    assert c.execute("SELECT source_key FROM connectors").fetchone()[0]==key
    assert c.execute("SELECT sum(added) FROM product_batches").fetchone()[0]==1
    c.close()


@pytest.mark.parametrize('version',['1.6.1','1.7.0','1.7.1','1.7.2','1.8.0'])
def test_report_versions_and_identity(version):
    report = dict(REPORT, generator='Kali Security Center '+version,
                  findings=[dict(KSC,target='교육-서버',title='우선순위',events=[],analysis={})])
    batch = products.preview('ksc',raw(report),source_key='key')
    assert not batch['issues'] and batch['rows'][0]['node']=='교육-서버'
    assert products.preview('lac',raw(report))['issues']
    assert products.preview('ksc',raw({'items':[LAC]}))['issues']


def test_same_installation_distinct_payload_and_product(tmp_path):
    c = db.open_soc(str(tmp_path/'soc'))
    events = [dict(LAC,id=6,target=n,extra='private-canary') for n in ['demo1','demo2','demo1']]
    a = products.preview('lac', raw(dict(items=events,stats={})), 'lab','key')
    assert products.save(c, a, 100)==2
    assert products.save(c, products.preview('ksc',raw(REPORT),'lab','key'), 101)==1
    assert products.save(c, products.preview('lac',raw(dict(items=events)),'renamed','key'), 102)==0
    assert products.save(c, products.preview('lac',raw(dict(items=events)),'other','key2'), 103)==2
    assert 'private-canary' not in json.dumps(a)
    c.close()


def test_eve_optional_fields_and_mixed_encoding():
    first = dict(EVE)
    del first['flow_id']
    equivalent = dict(first,timestamp='2026-12-04T23:00:00.123456Z')
    events = [raw(first),b'\xff',raw(equivalent),raw(dict(first,timestamp='bad'))]
    batch = products.preview('eve',b'\n'.join(events),source_key='key')
    assert batch['issues']=={'format':1,'time':1}
    assert len(batch['rows'])==2 and batch['rows'][0]['fingerprint']==batch['rows'][1]['fingerprint']


@pytest.mark.parametrize('status',['unsupported','conflict'])
def test_lac_audit_terminal_statuses(status):
    batch=products.preview('lac',raw({'items':[dict(LAC,status=status)]}))
    assert not batch['issues'] and batch['rows'][0]['result']==status


@pytest.mark.parametrize('ts',['2026-12-05T08:00:00.123456+0900','2026-12-05T08:00:00.123+09:00',
                               '2026-12-05T08:00:00-0430','2026-12-05T08:00:00.12345Z'])
def test_stream_stamp_matches_legacy(ts,monkeypatch):
    data=raw(dict(EVE,timestamp=ts))
    got=products.preview('eve',data,'demo','key')
    monkeypatch.setattr(products,'stream_time',lambda _:None)
    assert got['rows'] and got==products.preview('eve',data,'demo','key')
