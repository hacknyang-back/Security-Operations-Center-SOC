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
    monkeypatch.setattr(inbox,'CHUNKS',16)
    w=inbox.Collector(c,cfg)
    for i in range(32):
        burst(d/'stream.jsonl',i)
        w.cycle(NOW+3000*(i+1))
    saved=totals(c)
    pending=c.execute('SELECT remaining,since FROM product_wait').fetchone()
    lag=c.execute('SELECT lag FROM product_progress').fetchone()[0]
    age=NOW+96000-pending['since']
    print('mock',saved,pending['remaining'],lag,age,age>=90000)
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
