"""PYTHONPATH=. python scripts/product_stream.py --eps 500 --seconds 16

임시 EVE 또는 nftables 로그 파일에 별도 프로세스가 실제 시각으로 한 행씩 추가한다.
수집기의 pread 반환 바이트에는 OS 페이지 캐시 적중도 포함한다.
"""
import argparse
import json
import math
import multiprocessing
import os
import resource
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from soc import db, product_inbox as inbox
from tests.test_products import EVE, NFT, raw


def write_events(path, rate, seconds, start, segment_seconds=0):
    # 시험용 생산자만 새 파일을 시작한다. 이전 파일의 위치와 내용은 바꾸지 않는다.
    length = rate*(segment_seconds or seconds)
    for first in range(1,rate*seconds+1,length):
        target = path if first==1 else path.with_name(f'next-{first}{path.suffix}')
        with target.open('ab', buffering=0) as out:
            for n in range(first,min(rate*seconds+1,first+length)):
                time.sleep(max(0,start.value+(n-1)/rate-time.monotonic()))
                now = datetime.now(timezone.utc)
                if path.suffix=='.log':
                    body = NFT.split(' ',1)[1].replace('P90',f'T{n}')
                    out.write((now.strftime('%Y-%m-%dT%H:%M:%S%z')+' '+body+'\n').encode())
                else:
                    row = dict(EVE,timestamp=now.isoformat(),alert=dict(EVE['alert'],signature_id=n))
                    out.write(raw(row)+b'\n')


def run(folder, rate, seconds, prefix_mib, segment_seconds, kind):
    d = Path(folder)/'in'
    d.mkdir()
    p = d/('test.jsonl' if kind=='eve' else 'test.log')
    p.touch()
    c = db.open_soc(str(Path(folder)/'test.db'))
    c.execute("INSERT INTO connectors(name,type,collect) VALUES('stream',?,1)",(kind,))
    key=c.execute("SELECT source_key FROM connectors").fetchone()[0]
    w = inbox.Collector(c,{'product_inboxes':[dict(directory=str(d),source_key=key,kind=kind,enabled=True)]})
    if prefix_mib:
        # 유효한 비경보 행으로 앞부분을 채우고 실제 체크포인트를 만든 뒤 추가 기록 비용만 측정한다.
        block = b'{"event_type":"flow"}'.ljust(65535)+b'\n'
        with p.open('wb') as f:
            for _ in range(prefix_mib*16):
                f.write(block)
        for _ in range(2*prefix_mib):
            w.cycle()
            pos=c.execute('SELECT position FROM product_offsets').fetchone()
            if pos and pos[0]==p.stat().st_size:
                break
        assert pos and pos[0]==p.stat().st_size
    read = prefix_bytes = 0
    original_prefix = inbox.prefix
    def count_prefix(fd,size):
        nonlocal prefix_bytes
        prefix_bytes+=size
        return original_prefix(fd,size)

    original = os.pread
    def count(fd,size,offset):
        nonlocal read
        part = original(fd,size,offset)
        read += len(part)
        return part

    ctx = multiprocessing.get_context('spawn')
    start = ctx.Value('d',time.monotonic()+1)
    proc = ctx.Process(target=write_events,args=(p,rate,seconds,start,segment_seconds))
    proc.start()
    total = rate*seconds
    active = []
    try:
        with patch.object(os,'pread',count), patch.object(inbox,'prefix',count_prefix):
            time.sleep(max(0,start.value-time.monotonic()))
            cpu = time.process_time()
            tick = start.value+3
            while tick < start.value+seconds:
                time.sleep(max(0,tick-time.monotonic()))
                w.cycle()
                state=c.execute('SELECT state FROM product_feeds').fetchone()[0]
                added=c.execute('SELECT count(*) FROM product_events').fetchone()[0]
                active.append([round(time.monotonic()-start.value,3),added,state,proc.is_alive()])
                tick+=3
            proc.join(15)
            assert proc.exitcode==0
            stored=active[-1][1]
            live_elapsed=time.monotonic()-start.value
            live_cpu=100*(time.process_time()-cpu)/(time.monotonic()-start.value)
            live_read=read
            print('active',rate,active,flush=True)
            for _ in range(total//1000+5):
                if c.execute('SELECT count(*) FROM product_events').fetchone()[0]>=total:
                    break
                time.sleep(max(0,tick-time.monotonic()))
                w.cycle()
                tick+=3
            elapsed=time.monotonic()-start.value
            cpu_pct=100*(time.process_time()-cpu)/elapsed
            rss=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss/1024
    finally:
        if proc.is_alive():
            proc.terminate()
        proc.join()
    rows=c.execute('SELECT detail,occurred,collected FROM product_events').fetchall()
    ids={int(r[0].split()[1] if kind=='eve' else r[0][1:]) for r in rows}
    expected=set(range(1,total+1))
    duplicates=c.execute('SELECT coalesce(sum(duplicates),0) FROM product_batches').fetchone()[0]
    delays=sorted(r[2]-r[1] for r in rows)
    print(json.dumps(dict(kind=kind,eps=rate,generated=total,active_stored=stored,backlog=total-stored,
        stored=len(rows),duplicates=duplicates,missing=len(expected-ids),unexpected=len(ids-expected),
        seconds=round(elapsed,3),eps_with_drain=round(len(rows)/elapsed,1),
        active_eps=round(stored/live_elapsed,1),prefix_read=prefix_bytes,prefix_mib=prefix_mib,delays_ms=[delays[math.ceil(len(rows)*q)-1] for q in (.5,.95,.99)] if rows else [],
        cpu_pct=round(cpu_pct,2),active_cpu_pct=round(live_cpu,2),rss_mib=round(rss,2),
        read=read,active_read=live_read,segment_seconds=segment_seconds,
        size=sum(item.stat().st_size for item in d.iterdir()))),flush=True)
    assert ids==expected and len(rows)==total and not duplicates
    c.close()


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--eps',type=int,choices=(10,100,500,1000,1500,2000),default=500)
    parser.add_argument('--seconds',type=int,default=16)
    parser.add_argument('--prefix-mib',type=int,choices=(0,8,16,32,64,128,256),default=0)
    parser.add_argument('--segment-seconds',type=int,choices=(0,15,30,60,120),default=0)
    parser.add_argument('--kind',choices=('eve','nft'),default='eve')
    args=parser.parse_args()
    if args.kind=='nft' and args.prefix_mib:
        parser.error('--prefix-mib requires EVE')
    if not 4<=args.seconds<=600:
        parser.error('4–600 seconds')
    with tempfile.TemporaryDirectory() as folder:
        run(folder,args.eps,args.seconds,args.prefix_mib,args.segment_seconds,args.kind)
