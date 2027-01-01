"""PYTHONPATH=. python scripts/product_rates.py --eps 1500 --seconds 61

Independent synthetic writer, Collector and a loopback web process on one temporary DB.
The measured writer never opens host logs. --control applies the 1fcfb40 row/interval
ceiling to the new worker only for testing pressure and recovery transitions.
"""
import argparse
from contextlib import closing
import json
import math
import multiprocessing
import os
import re
import resource
import shutil
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from scripts.perf import Tree
from soc import auth, db, incidents, product_inbox as inbox
from soc.normalize import INSERT_SQL, normalize
from tests.test_products import EVE, NFT, LAC, REPORT, KSC, raw
from tests.test_web import line


def writer(path, rates, segment, start, progress, ended):
    # Record the actual last written ID. The verification side reads no parser output.
    index = 0
    output = None
    try:
        for second,rate in enumerate(rates):
            if not output or (segment and second%segment==0):
                if output:
                    output.close()
                output = (path/f'part-{second}.jsonl').open('ab',buffering=0) if path.name=='eve' else (
                    path/f'part-{second}.log').open('ab',buffering=0)
            for j in range(rate):
                time.sleep(max(0,start+second+j/rate-time.monotonic()))
                now = datetime.now(timezone.utc)
                index+=1
                if path.name=='eve':
                    row = dict(EVE,timestamp=now.isoformat(),alert=dict(EVE['alert'],signature_id=index))
                    data = raw(row)+b'\n'
                else:
                    body = NFT.split(' ',1)[1].replace('P90',f'T{index}')
                    data = (now.strftime('%Y-%m-%dT%H:%M:%S%z')+' '+body+'\n').encode()
                assert output.write(data)==len(data)
                progress.value=index
    finally:
        if output:
            output.close()
        ended.value=time.monotonic()


def physical():
    return int(re.search(r'^read_bytes: (\d+)',Path('/proc/self/io').read_text(),re.M)[1])


def percentiles(values):
    values = sorted(values)
    return [round(values[math.ceil(q*len(values))-1],2) for q in (.5,.95,.99)] if values else []


class Meter:
    """Measure BEGIN IMMEDIATE return to COMMIT/ROLLBACK return, including the guard."""
    def __init__(self, connection):
        self.c=connection
        self.locks=[]
        self.commits=[]
        self.hash_bytes=self.hash_ms=self.read=self.rolled_ms=self.rolled_read=0
        self.pread=os.pread
        self.prefix=inbox.prefix

    def __getattr__(self,name):
        return getattr(self.c,name)

    def execute(self,sql,*args):
        result=self.c.execute(sql,*args)
        if sql=='BEGIN IMMEDIATE':
            self.began=time.monotonic()
        elif sql in ('COMMIT','ROLLBACK'):
            self.locks.append((time.monotonic()-self.began)*1000)
            if sql=='COMMIT' and getattr(self,'saving',False):
                self.commits.append((time.monotonic(),self.new))
        return result

    def hash(self,fd,n):
        start=time.monotonic()
        self.hash_bytes+=n
        try:
            return self.prefix(fd,n)
        finally:
            self.hash_ms+=(time.monotonic()-start)*1000

    def read_file(self,*args):
        data=self.pread(*args)
        self.read+=len(data)
        return data

    def attach(self,worker):
        save,process=worker._save,worker._file
        def timed_save(*args):
            self.saving=True
            self.new=sum(len(batch['rows']) for batch in args[6])
            try:
                return save(*args)
            finally:
                self.saving=False
        def process_file(*args):
            before,start=self.read,time.monotonic()
            try:
                return process(*args)
            except (inbox.Unstable,OSError):
                self.rolled_read+=self.read-before
                self.rolled_ms+=1000*(time.monotonic()-start)
                raise
        worker._save=timed_save
        worker._file=process_file


def screens(tree,done,samples,errors):
    paths=['/alerts?range=7d','/incidents/1?tab=timeline','/integrations/events']
    try:
        with closing(tree.login('analyst')) as client:
            token=re.search('<meta name="csrf" content="([^"]+)"',client.get('/integrations/events').text)[1]
            linked=0
            while not done.is_set():
                for path in paths:
                    page=client.get(path)
                    assert page.status_code==200
                    samples[path].append(page.elapsed.total_seconds()*1000)
                if linked<10 and len(samples[paths[0]])>=6:
                    r=client.post(f'/integrations/events/{linked+1}/link',data=dict(_csrf=token,incident=1))
                    if r.status_code==303:
                        linked+=1
                        samples['link'].append(r.elapsed.total_seconds()*1000)
                    else:
                        assert r.status_code==409 and not linked
                done.wait(.75)
    except Exception as exc:
        errors.append(type(exc).__name__)


def collect(tree,opts,rates):
    root=Path(tree.dir)
    ev=db.init_events(str(root/'events.db'))
    ev.execute('BEGIN')
    ev.executemany(INSERT_SQL,[normalize(line(i),'alert','t',i,db.now_ms()) for i in range(125)])
    ev.execute('COMMIT')
    ev.close()
    c=db.open_soc(str(root/'soc.db'))
    auth.create_user(c,'analyst','Perf-check-9!','analyst')
    incidents.create(c,'Synthetic','manual','analyst',is_test=1)
    feeds=[]
    kinds=['eve','nft','lac','ksc'] if opts.kind=='mixed' else [opts.kind]
    for kind in kinds:
        (root/kind).mkdir()
        c.execute('INSERT INTO connectors(name,type,collect) VALUES(?,?,1)',(kind,kind))
        key=c.execute('SELECT source_key FROM connectors WHERE name=?',(kind,)).fetchone()[0]
        feeds.append(dict(enabled=True,source_key=key,kind=kind,directory=str(root/kind)))
    meter=Meter(c)
    worker=inbox.Collector(meter,dict(product_inboxes=feeds))
    meter.attach(worker)
    if opts.control:
        inbox.CHUNKS=16
    tree.start('web')
    ui={k:[] for k in ('/alerts?range=7d','/incidents/1?tab=timeline','/integrations/events','link')}
    stop=threading.Event()
    errors=[]
    client=threading.Thread(target=screens,args=(tree,stop,ui,errors))
    ctx=multiprocessing.get_context('spawn')
    sources={}
    ended=[]
    timeline=[]
    known=c.execute("SELECT 1 FROM sqlite_master WHERE name='product_pressure'").fetchone()
    wake=3
    small=0
    client.start()
    try:
        start=time.monotonic()+3
        for kind in kinds:
            if kind in ('eve','nft'):
                count=ctx.RawValue('i',0)
                ended.append(ctx.RawValue('d',0))
                source=ctx.Process(target=writer,args=(root/kind,rates,opts.segment,start,count,ended[-1]))
                source.start()
                sources[kind]=(source,count)
        time.sleep(max(0,start-time.monotonic()))
        cpu=time.process_time()
        blocks=physical()
        pss=wal_peak=0
        target=sum(rates)*len(sources)
        finish=start+len(rates)
        with patch.object(os,'pread',meter.read_file),patch.object(inbox,'prefix',meter.hash):
            tick=start+3
            while True:
                time.sleep(max(0,tick-time.monotonic()))
                before=time.monotonic()
                if before<finish and opts.kind=='mixed' and before-start>=3*(small+1):
                    small+=1
                    ts=time.time()
                    for kind,item in [('lac',dict(items=[dict(LAC,id=small,ts=ts)])),
                                      ('ksc',dict(REPORT,findings=[dict(KSC,id=small,last_seen=ts)]))]:
                        tmp=root/kind/'in.tmp'
                        tmp.write_bytes(raw(item))
                        tmp.replace(root/kind/f'{small}.json')
                    with (root/'eve/small.jsonl').open('ab') as out:
                        out.write(raw(dict(EVE,timestamp=datetime.now(timezone.utc).isoformat(),
                                           alert=dict(EVE['alert'],signature_id=10000000+small)))+b'\n')
                worker.cycle()
                after=time.monotonic()
                tick=before+(wake if opts.control else getattr(worker,'interval',wake))
                tick=max(tick,after+.1)
                pss=max(pss,int(re.search(r'^Pss:\s+(\d+)',Path('/proc/self/smaps_rollup').read_text(),re.M)[1]))
                wal_peak=max(wal_peak,(root/"soc.db-wal").stat().st_size)
                stored=c.execute('SELECT coalesce(sum(added),0) FROM product_batches').fetchone()[0]
                produced=sum(n.value for _,n in sources.values())+small*3
                pending=c.execute('SELECT coalesce(sum(remaining),0) FROM product_wait').fetchone()[0]
                states=[r[0] for r in c.execute('SELECT phase FROM product_pressure')] if known else []
                timeline.append([round(after-start,3),produced,stored,produced-stored,pending,states])
                if after>=finish and stored==target+small*3:
                    break
                if after>finish+max(120,len(rates)*2):
                    raise RuntimeError('drain deadline')
        elapsed=after-start
        physical_bytes=physical()-blocks
        cpu_pct=(time.process_time()-cpu)*100/elapsed
        rss=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss/1024
        for source,_ in sources.values():
            source.join(10)
            assert source.exitcode==0
    finally:
        stop.set()
        client.join()
        for source,_ in sources.values():
            if source.is_alive():
                source.terminate()
            source.join()
    print('checks',json.dumps(timeline),flush=True)
    assert not errors,errors
    delays=[]
    little=[]
    for kind in kinds:
        actual=[]
        for uid,detail,occurred,collected in c.execute('SELECT external_id,detail,occurred,collected FROM product_events WHERE kind=?',(kind,)):
            n=int(uid if kind in ('lac','ksc') else detail.split()[1] if kind=='eve' else detail[1:])
            actual.append(n)
            (little if kind in ('lac','ksc') or n>10000000 else delays).append(collected-occurred)
        expected=set(range(1,1+(sum(rates) if kind in sources else small)))
        if kind=='eve':
            expected.update(range(10000001,10000001+small))
        assert len(actual)==len(expected) and set(actual)==expected
    total=target+small*3
    assert sum(n for _,n in meter.commits)==total
    finish=max(e.value for e in ended)
    live=sum(n for t,n in meter.commits if t<finish)
    duplicates=c.execute('SELECT coalesce(sum(duplicates),0) FROM product_batches').fetchone()[0]
    assert duplicates==0 and c.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
    size=sum(p.stat().st_size for k in kinds for p in (root/k).iterdir())
    live_ticks=[x for x in timeline if x[0]<finish-start]
    slope=(live_ticks[-1][3]-live_ticks[0][3])/max(.001,live_ticks[-1][0]-live_ticks[0][0]) if live_ticks else None
    c.close()
    print(json.dumps(dict(kind=opts.kind,eps=opts.eps,seconds=opts.seconds,segment=opts.segment,
        control=opts.control,pulse=opts.pulse,generated=total,live=live,drain=total-live,stored=stored,
        missing=0,duplicates=duplicates,writer_s=round(finish-start,3),live_eps=round(live/(finish-start),1),elapsed=round(elapsed,3),
        slope=round(slope,2) if slope is not None else None,delays=percentiles(delays),small_ms=percentiles(little),
        cpu=round(cpu_pct,2),rss=round(rss,2),pss=round(pss/1024,2),logical=meter.read,physical=physical_bytes,
        size=size,ratio=round(meter.read/size,2),prefix=meter.hash_bytes,hash_ms=round(meter.hash_ms,1),
        retry_read=meter.rolled_read,retry_ms=round(meter.rolled_ms,1),
        wal_peak=wal_peak,lock_percentiles=percentiles(meter.locks),
        lock_ms=round(sum(meter.locks),1),lock_max=round(max(meter.locks),1),
        screens={k:[len(v),*percentiles(v)] for k,v in ui.items()},load=os.getloadavg()[0])),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--kind',choices=['eve','nft','mixed'],default='eve')
    parser.add_argument('--eps',type=int,choices=[10,100,500,1000,1500,2000],default=1500)
    parser.add_argument('--segment',type=int,choices=[0,15,30],default=0)
    parser.add_argument('--seconds',type=int,default=61)
    parser.add_argument('--pulse',action='store_true',help='alternate high and 100 EPS every 30s')
    parser.add_argument('--control',action='store_true')
    opts=parser.parse_args()
    if not 10<=opts.seconds<=600:
        parser.error('10–600 seconds')
    rates=[100 if opts.pulse and i//30%2 else opts.eps for i in range(opts.seconds)]
    with TemporaryDirectory() as tmp:
        if shutil.disk_usage(tmp).free < (10<<30)+(256<<20)+4000*sum(rates):
            raise SystemExit('디스크 여유 부족')
        tree=Tree('rates','.',tmp,19486)
        try:
            collect(tree,opts,rates)
        finally:
            tree.stop()
