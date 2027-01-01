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


@pytest.mark.parametrize('kind,name',[('eve','hot.jsonl'),('nft','hot.log')])
def test_completed_rows_progress_while_appending(tmp_path,monkeypatch,kind,name):
    c,cfg,d=setup(tmp_path,kind)
    p=d/name
    def event(i):
        return line(i) if kind=='eve' else NFT.replace('P90',f'P{i}').encode()+b'\n'
    p.write_bytes(event(1))
    real=products.preview
    count=1
    def append(*args,**kwargs):
        nonlocal count
        batch=real(*args,**kwargs)
        count+=1
        with p.open('ab') as f:
            f.write(event(count))
        return batch
    w=inbox.Collector(c,cfg)
    with monkeypatch.context() as m:
        m.setattr(products,'preview',append)
        for i in range(1,5):
            w.cycle(NOW+i*3000)
            assert totals(c)==(i,0)
    inbox.Collector(c,cfg).cycle(NOW+15000)
    assert totals(c)==(5,0)
    assert c.execute("SELECT position FROM product_offsets").fetchone()[0]==p.stat().st_size
    c.close()


def test_scan_beyond_limit_and_busy_neighbour(tmp_path):
    c,cfg,d=setup(tmp_path)
    for i in range(1027):
        (d/f'e{i}.jsonl').touch()
    names=os.listdir(d)
    target=d/names[-1]
    target.write_bytes(line(1))
    w=inbox.Collector(c,cfg)
    for i in range(3):
        w.cycle(NOW+i*3000)
    assert totals(c)==(1,0)
    c.close()


def test_single_bad_file_cannot_delay_healthy_stream(tmp_path):
    c,cfg,d=setup(tmp_path)
    (d/'failed.jsonl').write_bytes(b'{bad\n')
    w=inbox.Collector(c,cfg)
    for i in range(1,7):
        with (d/'ok.jsonl').open('ab') as f:
            f.write(line(i))
        w.cycle(NOW+i*3000)
        assert totals(c)==(i,0)
    assert c.execute('SELECT sum(failed) FROM product_batches').fetchone()[0]==1
    c.close()


def test_real_last_check_advances_without_new_events(tmp_path):
    c,cfg,d=setup(tmp_path)
    w=inbox.Collector(c,cfg)
    for i in (0,3000,6000):
        w.cycle(NOW+i)
        assert c.execute('SELECT checked FROM product_feeds').fetchone()[0]==NOW+i
    c.close()


@pytest.mark.parametrize('change',['replace','shrink','rewrite','grow-rewrite','rotate','link'])
def test_change_during_stream_parse(tmp_path,monkeypatch,change):
    c,cfg,d=setup(tmp_path)
    p=d/'hot.jsonl'
    p.write_bytes(line(1)+line(2))
    w=inbox.Collector(c,cfg)
    real=products.preview
    def change_file(*args,**kwargs):
        result=real(*args,**kwargs)
        if change=='replace':
            (d/'new.tmp').write_bytes(line(3))
            (d/'new.tmp').replace(p)
        elif change=='rotate':
            p.rename(d/'hot.jsonl.1')
            p.write_bytes(line(3))
        elif change=='link':
            os.link(p,d/'hard.tmp')
        else:
            p.write_bytes(line(3) if change=='shrink' else line(3)+line(4)+(line(5) if change=='grow-rewrite' else b''))
        return result
    with monkeypatch.context() as m:
        m.setattr(products,'preview',change_file)
        w.cycle(NOW)
    assert totals(c)==(0,0)
    assert not c.execute('SELECT 1 FROM product_offsets').fetchone()
    if change=='link':
        (d/'hard.tmp').unlink()
    w.cycle(NOW+5000)
    assert totals(c)==({'replace':1,'shrink':1,'rewrite':2,'grow-rewrite':3,'rotate':3,'link':2}[change],0)
    c.close()


def test_growth_does_not_authorize_a_changed_middle(tmp_path):
    c,cfg,d=setup(tmp_path)
    p=d/'hot.jsonl'
    p.write_bytes(b''.join(line(i) for i in range(1000,1900)))
    w=inbox.Collector(c,cfg)
    w.cycle(NOW)
    with p.open('r+b') as f:
        f.seek(len(line(1000))*450)
        f.write(line(2000))
        f.seek(0,2)
        f.write(line(2001)+line(2002)[:-1])
    w.cycle(NOW+3000)
    assert totals(c)==(902,899)
    with p.open('ab') as f:
        f.write(b'\n')
    w.cycle(NOW+6000)
    assert totals(c)==(903,899)
    c.close()


@pytest.mark.parametrize('kind,name,data',[('lac','audit.json',raw(dict(items=[LAC]))),
                                            ('ksc','report.json',raw(REPORT))])
def test_document_cannot_grow_during_parse(tmp_path,monkeypatch,kind,name,data):
    c,cfg,d=setup(tmp_path,kind)
    p=d/name
    p.write_bytes(data)
    w=inbox.Collector(c,cfg)
    w.cycle(NOW)
    real=products.preview
    def grow(*args,**kwargs):
        batch=real(*args,**kwargs)
        with p.open('ab') as f:
            f.write(b' ')
        return batch
    with monkeypatch.context() as m:
        m.setattr(products,'preview',grow)
        w.cycle(NOW+3000)
    assert totals(c)==(0,0)
    w.cycle(NOW+6000)
    w.cycle(NOW+9000)
    assert totals(c)==(1,0)
    c.close()


def test_commit_guard_rejects_overwrite_with_growth(tmp_path,monkeypatch):
    c,cfg,d=setup(tmp_path)
    w=inbox.Collector(c,cfg)
    p=d/'hot.jsonl'
    p.write_bytes(line(1))
    w.cycle(NOW)
    with p.open('ab') as f:
        f.write(line(2))
    real=inbox.checkpoint
    def change_at_commit(*args):
        real(*args)
        p.write_bytes(line(3)+line(4)+line(5))
    with monkeypatch.context() as m:
        m.setattr(inbox,'checkpoint',change_at_commit)
        w.cycle(NOW+3000)
    assert totals(c)==(1,0)
    assert c.execute('SELECT position FROM product_offsets').fetchone()[0]==len(line(1))
    w.cycle(NOW+6000)
    assert totals(c)==(4,0)
    c.close()


def test_pages_resume_and_document_stabilizes(tmp_path,monkeypatch):
    c,cfg,d=setup(tmp_path,'lac')
    monkeypatch.setattr(inbox,'MAX_FILES',3)
    for i in range(1,10):
        (d/f'{i}.json').write_bytes(raw(dict(items=[dict(LAC,id=i)])))
    for cycle in range(6):
        inbox.Collector(c,cfg).cycle(NOW+cycle*3000)
    assert totals(c)==(9,0)
    assert c.execute('SELECT count(*) FROM product_wait').fetchone()[0]==0
    c.close()


def test_large_stream_limit_and_independent_feed(tmp_path):
    c,cfg,d=setup(tmp_path)
    (d/'large.jsonl').write_bytes(b'bad\n'+b''.join(line(i) for i in range(1,4201)))
    (d/'small.jsonl').write_bytes(line(5000))
    other=tmp_path/'lac'
    other.mkdir()
    c.execute("INSERT INTO connectors(name,type,collect) VALUES('other','lac',1)")
    key=c.execute("SELECT source_key FROM connectors WHERE name='other'").fetchone()[0]
    cfg['product_inboxes'].append(dict(enabled=True,directory=str(other),kind='lac',source_key=key))
    (other/'audit.json').write_bytes(raw(dict(items=[LAC])))
    w=inbox.Collector(c,cfg)
    for i in range(3):
        w.cycle(NOW+3000*i)
    assert totals(c)==(4202,0)
    assert c.execute("SELECT sum(failed) FROM product_batches").fetchone()[0]==1
    assert c.execute("SELECT count(*) FROM product_events WHERE source_key=?",(key,)).fetchone()[0]==1
    c.close()


def test_active_large_prefix_verified_once_and_mutation_detected(tmp_path,monkeypatch):
    c,cfg,d=setup(tmp_path)
    w=inbox.Collector(c,cfg)
    p=d/'large.jsonl'
    block=b'{"event_type":"flow"}'.ljust(65535)+b'\n'
    p.write_bytes(block*272)  # 17 MiB
    for i in range(6):
        w.cycle(NOW+i*3000)
    offset=p.stat().st_size
    assert c.execute('SELECT position FROM product_offsets').fetchone()[0]==offset
    real=products.preview
    original=inbox.prefix
    reads=[]
    def count(fd,size):
        reads.append(size)
        return original(fd,size)
    def grow(*args,**kwargs):
        batch=real(*args,**kwargs)
        with p.open('ab') as f:
            f.write(line(2))
        return batch
    with p.open('ab') as f:
        f.write(line(1))
    original_checkpoint=inbox.checkpoint
    def grow_during_write(*args):
        original_checkpoint(*args)
        with p.open('ab') as f:
            f.write(line(2))
    with monkeypatch.context() as m:
        m.setattr(products,'preview',grow)
        m.setattr(inbox,'checkpoint',grow_during_write)
        m.setattr(inbox,'prefix',count)
        w.cycle(NOW+21000)
    assert totals(c)==(1,0)
    assert [n for n in reads if n>=offset]==[offset+len(line(1))]
    def edit_middle(*args,**kwargs):
        batch=grow(*args,**kwargs)
        with p.open('r+b') as f:
            f.seek(len(block)*119)
            f.write(line(3)[:-1].ljust(65535)+b'\n')
        return batch
    with monkeypatch.context() as m:
        m.setattr(products,'preview',edit_middle)
        w.cycle(NOW+24000)
    assert totals(c)==(1,0)
    assert c.execute('SELECT position FROM product_offsets').fetchone()[0]==offset+len(line(1))
    for i in range(7):
        w.cycle(NOW+27000+i*3000)
    assert totals(c)[0]==3
    c.close()
