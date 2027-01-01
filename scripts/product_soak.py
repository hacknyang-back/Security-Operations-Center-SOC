"""python -m scripts.product_soak [--seconds 3600] [--continuous]. 임시 DB·합성 자료·루프백 HTTPS만 쓴다."""
import argparse
import json
import os
import re
import secrets
import time
import threading
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx

from scripts.perf import Tree
from soc import auth, db
from tests.test_products import EVE, LAC, NFT, KSC, REPORT, raw

URL = '/integrations/events'


def prepare(tree):
    root = Path(tree.dir)
    db.init_events(str(root/'events.db')).close()
    c = db.open_soc(str(root/'soc.db'))
    feeds = []
    for kind in ('eve','nft','lac','ksc'):
        folder = root/kind
        folder.mkdir()
        c.execute('INSERT INTO connectors(name,type,collect) VALUES(?,?,1)', (kind,kind))
        key = c.execute('SELECT source_key FROM connectors WHERE name=?',(kind,)).fetchone()[0]
        feeds.append(dict(source_key=key, kind=kind, enabled=True, directory=str(folder)))
    return c, feeds


def append(root, i, expected):
    now = datetime.now(timezone.utc)
    eve = dict(EVE,timestamp=now.isoformat(),alert=dict(EVE['alert'],signature_id=i))
    with (root/'eve/in.jsonl').open('ab') as f:
        if i%18==4:
            f.write(b'{bad\n')
        f.write((raw(eve)+b'\n')*(2 if i%12==1 else 1))
    expected.add(('eve','SID '+str(i)))
    if i%6==1:
        p = root/'nft/in.log'
        if p.exists() and i%60==1:
            p.replace(p.with_suffix('.log.1'))
        with p.open('a') as f:
            f.write(now.isoformat(timespec='seconds')+' '+NFT.split(' ',1)[1].replace('P90',f'T{i}')+'\n')
        expected.add(('nft',f'T{i}'))
    if i%12==1:
        for kind, item in [('lac',dict(items=[dict(LAC,id=i,ts=now.timestamp())])),
                           ('ksc',dict(REPORT,findings=[dict(KSC,id=i,last_seen=now.timestamp())]))]:
            p = root/kind/'batch.tmp'
            p.write_bytes(raw(item))
            p.replace(p.with_suffix('.json'))
            expected.add((kind,str(i)))


def stream(root, start, count, stop, generated):
    """다른 시험 파일과 별개로 같은 폴더에 100ms마다 한 줄씩 쓴다."""
    with (root/'eve/hot.jsonl').open('ab',buffering=0) as f:
        for i in range(count):
            if stop.wait(max(0,start+i/10-time.monotonic())):
                return
            sid = 100000+i
            row = dict(EVE,timestamp=datetime.now(timezone.utc).isoformat(),
                       alert=dict(EVE['alert'],signature_id=sid))
            f.write(raw(row)+b'\n')
            generated.add(('eve','SID '+str(sid)))


def run(folder, duration, continuous=False):
    tree = Tree('soak','.',folder,19479)
    root = Path(tree.dir)
    c, feeds = prepare(tree)
    password = secrets.token_urlsafe(20)+'aA1!'
    auth.create_user(c,'observer',password,'admin')
    with open(tree.cfg,'a') as cfg:
        cfg.write('product_inboxes: '+json.dumps(feeds)+'\n')
    expected, generated = set(), set()
    count = max(0,(duration-15)*10) if continuous else 0
    writer,stop = None,threading.Event()
    try:
        tree.start('web')
        proc = tree.proc['web']
        with httpx.Client(base_url=f'https://127.0.0.1:{tree.port}',verify=tree.ca,trust_env=False) as client:
            assert client.post('/login',data=dict(username='observer',password=password)).status_code==303
            page = client.get(URL)
            token = re.search('<meta name="csrf" content="([^"]+)"',page.text)[1]
            start = time.monotonic()
            if count:
                writer = threading.Thread(target=stream,args=(root,start,count,stop,generated))
                writer.start()
            tick = pauses = 0
            last = (start,tree.usage()['web'][0])
            while True:
                time.sleep(max(0,start+min(tick*5,duration)-time.monotonic()))
                elapsed = time.monotonic()-start
                assert proc.poll() is None
                if elapsed < duration-15:
                    append(root,tick+1,expected)
                if tick%120 in (1,3) and (tick%120==3 or elapsed<duration-20):
                    row = c.execute("SELECT * FROM product_feeds WHERE kind='eve'").fetchone()
                    if tick%120==1 or row['paused']:
                        op = 'pause' if tick%120==1 else 'resume'
                        result = client.post(URL+'/control',data=dict(_csrf=token,feed=row['feed'],
                                             generation=row['generation'],operation=op))
                        assert result.status_code==303,result.status_code
                        pauses += int(op=='pause')
                if tick%12==0 or elapsed>=duration:
                    page = client.get(URL)
                    assert page.status_code==200 and 'private-canary' not in page.text
                    cpu,pss,rss = tree.usage()['web']
                    current = time.monotonic()
                    delays = [r[0] for r in c.execute('SELECT collected-occurred FROM product_events ORDER BY 1')]
                    duplicates,errors = c.execute('SELECT sum(duplicates),sum(failed) FROM product_batches').fetchone()
                    print(json.dumps(dict(seconds=round(elapsed,3),pid=proc.pid,pss=round(pss,2),peak=round(rss,2),
                        cpu_pct=round(100*(cpu-last[1])/(current-last[0]),3) if tick else None,cpu_seconds=cpu,
                        handles=len(os.listdir(f'/proc/{proc.pid}/fd')),db=(root/'soc.db').stat().st_size,
                        wal=(root/'soc.db-wal').stat().st_size,events=len(delays),expected=len(expected)+len(generated),
                        dup=duplicates or 0,errors=errors or 0,pauses=pauses,
                        p95_ms=delays[int(.95*len(delays))] if delays else None,max_ms=max(delays,default=0),
                        https_ms=round(page.elapsed.total_seconds()*1000,2))),flush=True)
                    last = current,cpu
                if elapsed>=duration:
                    break
                tick += 1
        if writer:
            writer.join(1)
            assert not writer.is_alive() and len(generated)==count
            expected.update(generated)
        observed = [tuple(r) for r in c.execute('SELECT kind,coalesce(external_id,detail) FROM product_events')]
        assert set(observed)==expected and len(observed)==len(expected), (expected-set(observed),len(observed))
        assert c.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
    finally:
        stop.set()
        if writer:
            writer.join()
        children = list(tree.proc.values())
        tree.stop()
        c.close()
        alive = sum(p.poll() is None for p in children)
        print('remaining',alive,flush=True)
        assert not alive
    print('PASS',duration,flush=True)


if __name__=='__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--seconds',default=3600,type=int)
    parser.add_argument('--continuous',action='store_true')
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        run(tmp,args.seconds,args.continuous)
