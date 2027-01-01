"""고정 시각과 실제 SQLite로 상태를 검산한다. 처리 속도 시험은 별도다."""
import json
from datetime import datetime, timezone

from soc import product_inbox as inbox
from .test_product_inbox import setup, NOW, totals, line
from .test_products import EVE


def burst(path, tick):
    with path.open('ab') as f:
        for i in range(6000):
            ts = datetime.fromtimestamp(NOW/1000 + tick*3 + i/2000, timezone.utc)
            row = dict(EVE, timestamp=ts.isoformat(timespec='milliseconds'),flow_id=tick*6000+i+1)
            row.pop('http')
            data=json.dumps(row,separators=(',',':')).encode()
            assert len(data)<=259
            f.write(data.ljust(259)+b'\n')


def test_external_pressure(tmp_path,monkeypatch):
    c,cfg,d=setup(tmp_path)
    # 구판과 같은 한도로 고정해 스케줄러 처리량과 상태 판정을 분리한다.
    from types import SimpleNamespace
    monkeypatch.setattr(inbox,'CHUNKS',16)
    monkeypatch.setattr(inbox,'time',SimpleNamespace(monotonic=lambda: 0.))
    monkeypatch.setattr(inbox,'next_allowance',lambda *args:16)
    w=inbox.Collector(c,cfg)
    for i in range(32):
        burst(d/'stream.jsonl',i)
        w.cycle(NOW+3000*(i+1))
    saved=totals(c)
    pending=c.execute('SELECT remaining,since FROM product_wait').fetchone()
    lag=c.execute('SELECT lag FROM product_progress').fetchone()[0]
    age=NOW+96000-pending['since']
    status=next(inbox.pending_inputs(c,w.feeds[0].id))
    assert status['phase']=='overloaded' and status['delta']==520000
    assert status['motion']==NOW+96000
    for i in range(16):
        w.cycle(NOW+99000+i*3000)
        if i==0:
            assert next(inbox.pending_inputs(c,w.feeds[0].id))['phase']=='recovering'
    assert totals(c)==(192000,0)
    assert saved==(128000,0) and pending['remaining']==16640000 and lag==32001
    assert age==93000
    assert not c.execute('SELECT 1 FROM product_wait').fetchone()
    c.close()


def test_pressure_restart_recovery_and_replacement(tmp_path,monkeypatch):
    c,cfg,d=setup(tmp_path)
    monkeypatch.setattr(inbox,'CHUNKS',1)
    p=d/'in.jsonl'
    for i,phase in enumerate(('delayed','delayed','delayed','growing','growing','overloaded')):
        with p.open('ab') as f:
            f.writelines(line(400*i+j+1) for j in range(400))
        w=inbox.Collector(c,cfg)
        w.cycle(NOW+i*3000)
        item=next(inbox.pending_inputs(c,w.feeds[0].id))
        assert item['phase']==phase and item['since']==NOW
    w.cycle(NOW+18000)
    assert next(inbox.pending_inputs(c,w.feeds[0].id))['phase']=='recovering'
    replacement=d/'other.tmp'
    replacement.write_bytes(b'{')
    replacement.replace(p)
    w.cycle(NOW+120000)
    item=next(inbox.pending_inputs(c,w.feeds[0].id))
    assert item['phase']=='partial' and item['since']==item['motion']==NOW+120000
    p.write_bytes(line(9001))
    w.cycle(NOW+123000)
    assert not list(inbox.pending_inputs(c,w.feeds[0].id))
    assert c.execute('SELECT count(*) FROM product_pressure').fetchone()[0]==0
    assert totals(c)==(1751,0)
    c.close()


def test_small_stream_precedes_heavy_without_skipping_cursor(tmp_path):
    import hashlib
    c,cfg,d=setup(tmp_path)
    big,small=sorted([d/'a.jsonl',d/'b.jsonl'],key=lambda p:hashlib.sha256(p.name.encode()).digest())
    big.write_bytes(b''.join(line(i) for i in range(1,2001)))
    small.write_bytes(line(3000))
    w=inbox.Collector(c,cfg)
    w.cycle(NOW)
    assert c.execute('SELECT fingerprint FROM product_events ORDER BY id LIMIT 1').fetchone()[0]==inbox.products.preview(
        'eve',line(3000),'lab',w.feeds[0].key)['rows'][0]['fingerprint']
    assert totals(c)==(2001,0)
    assert c.execute('SELECT cursor FROM product_progress').fetchone()[0]==''
    c.close()


def test_adaptive_ceiling_and_contraction():
    assert inbox.next_allowance(16,.2,.04)==22
    assert inbox.next_allowance(24,.1,.04)==inbox.CHUNKS
    assert inbox.next_allowance(16,.1,.3)==8
    assert inbox.next_allowance(16,1.5,.01)==8
    assert inbox.next_allowance(1,1,1)==4


def test_fast_poll_only_for_processable_backlog(tmp_path,monkeypatch):
    c,cfg,d=setup(tmp_path)
    monkeypatch.setattr(inbox,'CHUNKS',1)
    p=d/'test.jsonl'
    p.write_bytes(b''.join(line(i) for i in range(1,252))+b'{')
    w=inbox.Collector(c,cfg)
    w.cycle(NOW)
    assert w.interval==1
    w.cycle(NOW+1000)
    assert w.interval==3 and totals(c)==(251,0)
    w.cycle(NOW+4000)
    assert w.interval==3
    c.close()


def test_fast_stream_cannot_shorten_document_stabilization(tmp_path,monkeypatch):
    from tests.test_products import raw,LAC
    c,cfg,d=setup(tmp_path,'lac')
    (d/'batch.json').write_bytes(raw(dict(items=[LAC])))
    hot=tmp_path/'hot'
    hot.mkdir()
    (hot/'busy.jsonl').write_bytes(b''.join(line(i) for i in range(1,1300)))
    c.execute("INSERT INTO connectors(name,type,collect) VALUES('other','eve',1)")
    key=c.execute("SELECT source_key FROM connectors WHERE name='other'").fetchone()[0]
    cfg['product_inboxes'].append(dict(enabled=True,directory=str(hot),kind='eve',source_key=key))
    monkeypatch.setattr(inbox,'CHUNKS',1)
    w=inbox.Collector(c,cfg)
    for i in range(4):
        w.cycle(NOW+i*1000)
        assert w.interval==1
        assert c.execute("SELECT count(*) FROM product_events WHERE kind='lac'").fetchone()[0]==int(i==3)
    c.close()


def test_constrained_writes_can_still_catch_up(tmp_path,monkeypatch):
    """1000행으로 제한된 저장에도 대기가 있으면 다음 확인을 1초보다 앞당긴다."""
    c,cfg,d=setup(tmp_path)
    monkeypatch.setattr(inbox,'CHUNKS',4)
    w=inbox.Collector(c,cfg)
    (d/'hot.jsonl').write_bytes(b''.join(line(i) for i in range(1,2501)))
    w.cycle(NOW)
    assert 0.4<=w.interval<2/3
    w.cycle(NOW+500)
    assert 0.4<=w.interval<2/3
    w.cycle(NOW+1000)
    assert w.interval==3 and totals(c)==(2500,0)
    c.close()


def test_retry_does_not_erase_growing_queue(tmp_path,monkeypatch):
    c,cfg,d=setup(tmp_path)
    monkeypatch.setattr(inbox,'CHUNKS',1)
    w=inbox.Collector(c,cfg)
    for i in range(7):
        with (d/'hot.jsonl').open('ab') as f:
            f.writelines(line(i*400+j+1) for j in range(400))
        with monkeypatch.context() as m:
            if i==4:
                def unstable(*args):
                    raise inbox.Unstable
                m.setattr(w,'_save',unstable)
            w.cycle(NOW+i*3000)
    assert next(inbox.pending_inputs(c,w.feeds[0].id))['phase']=='overloaded'
    assert totals(c)==(1500,0)
    c.close()


def test_sawtooth_overload_and_single_burst(tmp_path,monkeypatch):
    """반초마다 소폭 증감해도 장시간 순증가하면 복구 중이 아니다."""
    c,cfg,d=setup(tmp_path)
    monkeypatch.setattr(inbox,'CHUNKS',1)
    monkeypatch.setattr(inbox,'CHUNK_ROWS',2)
    p=d/'saw.jsonl'
    n=0
    def tick(i,amount):
        nonlocal n
        with p.open('ab') as f:
            for _ in range(amount):
                n+=1
                f.write(line(n)[:-1].ljust(320)+b'\n')
        worker=inbox.Collector(c,cfg)
        worker.cycle(NOW+i*500)
        state=next(inbox.pending_inputs(c,worker.feeds[0].id),None)
        return state['phase'] if state else None
    assert tick(0,60)=='delayed'
    for i in range(1,33):
        phase=tick(i,4 if i%2 else 1)
    assert phase=='overloaded'
    for i in range(33,36):
        phase=tick(i,0)
    assert phase=='recovering'
    for i in range(36,75):
        phase=tick(i,0)
    assert phase is None and totals(c)==(n,0)
    for i in range(75,110):
        assert tick(i,50 if i==75 else (3 if i%2 else 1)) not in ('overloaded','growing')
    c.close()


def test_unchanged_completed_inputs_do_not_query_pending_history(tmp_path,monkeypatch):
    c,cfg,d=setup(tmp_path)
    w=inbox.Collector(c,cfg)
    p=d/'one.jsonl'
    p.write_bytes(line(1))
    w.cycle(NOW)
    lookups=[]
    original=inbox.pending_inputs
    def count(*args):
        lookups.append(1)
        return original(*args)
    monkeypatch.setattr(inbox,'pending_inputs',count)
    w.cycle(NOW+3000)
    assert not lookups
    with p.open('ab') as f:
        f.write(line(2))
    w.cycle(NOW+6000)
    assert len(lookups)==1 and totals(c)==(2,0)
    assert c.execute('SELECT checked FROM product_feeds').fetchone()[0]==NOW+6000
    c.close()


def test_fixed_integrity_cost_does_not_collapse_capacity():
    # 110 ms hashing is paid once, even when writing only one row.
    assert inbox.next_allowance(12, .25, .18, .11) > 12
    assert inbox.next_allowance(12, .25, .65, .46) < 12
    assert inbox.next_allowance(12, .25, .36, .10) < 12


def test_wal_reuse_budget_and_durability(tmp_path):
    c, cfg, _ = setup(tmp_path)
    initial = c.execute("PRAGMA synchronous").fetchone()[0]
    inbox.Collector(c, cfg)
    assert 0 < c.execute("PRAGMA journal_size_limit").fetchone()[0] <= 16 << 20
    assert c.execute("PRAGMA synchronous").fetchone()[0] == initial
    c.close()
