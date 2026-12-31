"""격리된 수신 폴더, 합성 파일과 임시 soc.db만 쓴다."""
import json
import os
import sqlite3
import subprocess
import sys

import pytest

from soc import db, products, product_inbox as inbox
from .test_products import EVE, NFT, LAC, REPORT, raw

NOW = 1800000000000


def line(i):
    return raw(dict(EVE,flow_id=i))+b'\n'


def setup(tmp_path,kind='eve'):
    d=tmp_path/'in'
    d.mkdir()
    path=str(tmp_path/'soc')
    c=db.open_soc(path)
    c.execute("INSERT INTO connectors(name,type,collect) VALUES('lab',?,1)",(kind,))
    key=c.execute("SELECT source_key FROM connectors").fetchone()[0]
    cfg={'soc_db':path,'product_inboxes':[dict(source_key=key,kind=kind,directory=str(d),enabled=True)]}
    return c,cfg,d


def totals(c):
    return c.execute("SELECT count(*) FROM product_events").fetchone()[0], c.execute(
        "SELECT coalesce(sum(duplicates),0) FROM product_batches").fetchone()[0]


def test_resume_rotation_rewrite_and_pending_line(tmp_path):
    c,cfg,d=setup(tmp_path)
    worker=inbox.Collector(c,cfg)
    p=d/'eve.jsonl'
    p.write_bytes(line(1)+line(2)[:-1])
    worker.cycle(NOW)
    assert totals(c)==(1,0)
    p.write_bytes(line(1)+line(2))
    inbox.Collector(c,cfg).cycle(NOW+4000)
    assert totals(c)==(2,0)
    p.rename(d/'eve.jsonl.1')
    p.write_bytes(line(3)+line(4))
    worker.cycle(NOW+8000)
    assert totals(c)==(4,2)
    p.write_bytes(line(5)+line(4))
    worker.cycle(NOW+12000)
    assert totals(c)==(5,3)
    worker.cycle(NOW+16000)
    assert totals(c)==(5,3)
    assert 'private-canary' not in '\n'.join(c.iterdump())
    c.close()


@pytest.mark.parametrize('kind,name,data',[
    ('nft','fw.log',NFT.encode()+b'\n'),('nft','fw.json',raw({'entries':[{'raw':NFT}]})),
    ('lac','audit.json',raw({'items':[LAC]})),('ksc','findings.json',raw(REPORT))])
def test_finalized_files(tmp_path,kind,name,data):
    c,cfg,d=setup(tmp_path,kind)
    worker=inbox.Collector(c,cfg)
    p=d/name
    (d/'incomplete.part').write_bytes(data)
    p.write_bytes(data)
    worker.cycle(NOW)
    if name.endswith('.json'):
        assert totals(c)==(0,0)
    worker.cycle(NOW+4000)
    worker.cycle(NOW+8000)
    assert totals(c)==(1,0)
    assert p.read_bytes()==data
    assert not inbox.configured({}) and not inbox.configured({'product_inboxes':cfg['product_inboxes']*2})
    c.close()


def test_path_safety_and_backoff(tmp_path):
    c,cfg,d=setup(tmp_path)
    outside=tmp_path/'private.jsonl'
    outside.write_bytes(line(2))
    (d/'symlink.jsonl').symlink_to(outside)
    os.link(outside,d/'hard.jsonl')
    os.mkfifo(d/'pipe.jsonl')
    (d/'normal.jsonl').write_bytes(line(1))
    worker=inbox.Collector(c,cfg)
    worker.cycle(NOW)
    assert totals(c)==(1,0)
    def state():
        return c.execute("SELECT * FROM product_feeds").fetchone()
    assert state()['state']=='unsafe'
    worker.cycle(NOW+1000)
    assert state()['errors']==1
    worker.cycle(NOW+3000)
    assert state()['retry']==NOW+9000
    d.rename(tmp_path/'moved')
    worker.cycle(NOW+9000)
    assert state()['state']=='read'
    d.symlink_to(tmp_path)
    worker.cycle(NOW+30000)
    assert state()['state']=='read' and totals(c)==(1,0)
    d.unlink()
    d.mkdir()
    (d/'ok.jsonl').write_bytes(line(3))
    worker.cycle(NOW+80000)
    assert totals(c)==(2,0) and not state()['attempts']
    assert not inbox.configured({'product_inboxes':[dict(cfg['product_inboxes'][0],directory=str(d)+'/../')]})
    c.close()


@pytest.mark.parametrize('stage',['before-save','after-save','before-offset','after-offset','committed'])
def test_abrupt_exit(tmp_path,stage):
    c,cfg,d=setup(tmp_path)
    (d/'eve.jsonl').write_bytes(line(1)+line(2))
    c.close()
    result=subprocess.run([sys.executable,'-c',"""
import sys,json,os
from soc import db,products,product_inbox as inbox
cfg=json.loads(sys.argv[1])
stage=sys.argv[2]
def cut(mod,fn,name):
    real=getattr(mod,fn)
    def call(*args,**kw):
        if stage=='before-'+name: os._exit(81)
        result=real(*args,**kw)
        if stage=='after-'+name: os._exit(81)
        return result
    setattr(mod,fn,call)
cut(products,'save','save')
cut(inbox,'checkpoint','offset')
c=db.open_soc(cfg['soc_db'])
inbox.Collector(c,cfg).cycle()
os._exit(82)
""",json.dumps(cfg),stage],timeout=30)
    assert result.returncode==(82 if stage=='committed' else 81)
    c=db.open_soc(cfg['soc_db'])
    assert totals(c)==(2 if stage=='committed' else 0,0)
    for _ in range(2):
        inbox.Collector(c,cfg).cycle()
        assert totals(c)==(2,0)
    assert c.execute('SELECT position FROM product_offsets').fetchone()[0]==(d/'eve.jsonl').stat().st_size
    c.close()


def test_writer_lock_full_pause_duplicate_worker(tmp_path,monkeypatch):
    c,cfg,d=setup(tmp_path)
    p=d/'eve.jsonl'
    p.write_bytes(line(1))
    first=inbox.Collector(c,cfg)
    other=db.open_soc(cfg['soc_db'])
    second=inbox.Collector(other,cfg)
    c.execute('PRAGMA busy_timeout=1')
    other.execute('BEGIN IMMEDIATE')
    first.cycle(NOW)
    other.execute('ROLLBACK')
    assert totals(c)==(0,0)
    with monkeypatch.context() as patch:
        def full(*args):
            raise sqlite3.OperationalError('database or disk is full')
        patch.setattr(inbox,'checkpoint',full)
        first.cycle(NOW+5000)
        assert totals(c)==(0,0)
    with monkeypatch.context() as patch:
        real=first._save
        def pause(*args):
            other.execute("UPDATE product_feeds SET paused=1,generation=generation+1")
            real(*args)
        patch.setattr(first,'_save',pause)
        first.cycle(NOW+10000)
        assert totals(c)==(0,0)
    other.execute("UPDATE product_feeds SET paused=0,generation=generation+1")
    def compete(*args):
        second.cycle(NOW+15000)
        real(*args)
    monkeypatch.setattr(first,'_save',compete)
    first.cycle(NOW+15000)
    assert totals(c)==(1,0)
    c.close()
    other.close()


def test_unchanged_replacement_and_mixed_lines(tmp_path):
    c,cfg,d=setup(tmp_path)
    p=d/'eve.jsonl'
    p.write_bytes(line(1))
    worker=inbox.Collector(c,cfg)
    worker.cycle(NOW)
    new=d/'replacement.tmp'
    new.write_bytes(line(1))
    new.replace(p)
    worker.cycle(NOW+10000)
    assert c.execute("SELECT stamp FROM product_offsets").fetchone()[0]==inbox.version(p.stat())
    assert totals(c)==(1,0)
    with p.open('ab') as f:
        f.write(b'bad\n'+line(2))
    worker.cycle(NOW+20000)
    assert totals(c)==(2,0)
    assert c.execute("SELECT reason FROM product_feeds").fetchone()[0]=='format'
    assert c.execute("SELECT sum(failed) FROM product_batches").fetchone()[0]==1
    c.close()


def test_log_extension_is_not_a_json_envelope(tmp_path):
    c,cfg,d=setup(tmp_path,'nft')
    (d/'misnamed.log').write_bytes(raw({'entries':[{'raw':NFT}]})+b'\n')
    worker=inbox.Collector(c,cfg)
    worker.cycle()
    assert totals(c)==(0,0)
    assert c.execute("SELECT state FROM product_feeds").fetchone()[0]=='format'
    c.close()


def test_every_feed_rechecks_product_type(tmp_path):
    c,cfg,d=setup(tmp_path)
    (d/'eve.jsonl').write_bytes(line(1))
    c.execute("UPDATE connectors SET type='LAC'")
    worker=inbox.Collector(c,cfg)
    worker.cycle()
    assert totals(c)==(0,0)
    c.execute("UPDATE connectors SET type='FAC'")
    worker.cycle()
    assert totals(c)==(1,0)
    c.close()


def test_csv_after_partial_write_and_cross_format_replay(tmp_path):
    import csv
    import io
    from .test_products import KSC
    c,cfg,d=setup(tmp_path,'ksc')
    out=io.StringIO()
    writer=csv.DictWriter(out,products.COLUMNS)
    writer.writeheader()
    writer.writerow(dict(KSC,title='한글, English',evidence='private-canary\nsecond line'))
    data=out.getvalue().encode('utf-8-sig')
    p=d/'report.csv'
    p.write_bytes(data[:-2])
    worker=inbox.Collector(c,cfg)
    worker.cycle(NOW)
    worker.cycle(NOW+4000)
    assert totals(c)==(0,0)
    p.write_bytes(data)
    worker.cycle(NOW+8000)
    worker.cycle(NOW+12000)
    assert totals(c)==(1,0)
    (d/'report.json').write_bytes(raw(REPORT))
    worker.cycle(NOW+16000)
    worker.cycle(NOW+20000)
    assert totals(c)==(1,1)
    item=list(products.activity(c,NOW+20000))[0]
    assert item['success']==NOW+20000 and item['fresh']==NOW+12000
    assert item['delayed'] and item['status']=='duplicates'
    assert p.read_bytes()==data and 'private-canary' not in '\n'.join(c.iterdump())
    c.close()


def test_oversize_and_empty_file_recover(tmp_path):
    c,cfg,d=setup(tmp_path,'lac')
    worker=inbox.Collector(c,cfg)
    p=d/'audit.json'
    for i,(data,reason) in enumerate([(b'','format'),(b'x'*(products.MAX_FILE+1),'limit'),
                                      (raw(dict(items=[LAC]*1001)),'limit'),
                                      (raw(dict(items=[LAC])),'watching')]):
        p.write_bytes(data)
        worker.cycle(NOW+i*60000)
        worker.cycle(NOW+i*60000+4000)
        assert c.execute('SELECT state FROM product_feeds').fetchone()[0]==reason
        assert p.read_bytes()==data
    assert totals(c)==(1,0)
    c.close()
