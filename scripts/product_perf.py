"""합성 제품 파일 성능 검증. PYTHONPATH=. python scripts/product_perf.py --rows 10000 --mode auto
판별로 프로젝트 루트에서 같은 --epoch를 지정한다. 미리보기·저장 비용은 --mode manual로 비교한다.
네 수신 폴더를 한 작업자가 함께 확인한다. 3초 타이머 대기 없이 실제 cycle을 호출한다.
"""
import argparse
import itertools
import json
import math
import os
import re
import resource
import shutil
import statistics
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.perf import Tree
from soc import auth, db, incidents, products
from tests.test_products import EVE, NFT, LAC, KSC, REPORT, raw


def lines(kind, start, count, size, epoch):
    for i in range(start,start+count):
        ts = epoch - (i % size)*600000//size
        when = datetime.fromtimestamp(ts,timezone.utc).isoformat()
        if kind=='eve':
            yield raw(dict(EVE,timestamp=when,alert=dict(EVE['alert'],signature_id=i)))+b'\n'
        else:
            yield (when+' '+NFT.split(' ',1)[1].replace('P90',f'T{i}')+'\n').encode()


def fixtures(folder, kind, n, epoch):
    folder.mkdir()
    if kind in ('eve','nft'):
        with (folder/('in.jsonl' if kind=='eve' else 'in.log')).open('wb') as f:
            f.writelines(lines(kind,1,n//10,n//10,epoch))
        return
    size = n*4//10
    for start in range(1,size+1,1000):
        part = [(i,epoch - i*600000//size) for i in range(start,start+1000)]
        if kind=='lac':
            batch = dict(items=[dict(LAC,id=i,ts=ts) for i,ts in part])
        else:
            batch = dict(REPORT,findings=[dict(KSC,id=i,last_seen=ts) for i,ts in part])
        (folder/f'batch-{start}.json').write_bytes(raw(batch))


def files(path):
    for p in sorted(path.iterdir()):
        if p.suffix=='.json':
            yield p.read_bytes()
        else:
            with p.open('rb') as f:
                while chunk:=b''.join(itertools.islice(f,1000)):
                    yield chunk


def pair(values):
    return [round(statistics.median(values),2),round(sorted(values)[math.ceil(.95*len(values))-1],2)]


def measure(root, args):
    n, auto = args.rows, args.mode=='auto'
    if shutil.disk_usage(root).free < (10<<30)+2000*n:
        raise SystemExit('디스크 여유 부족')
    t = Tree('bench','.',root,19481)
    d = Path(t.dir)
    db.init_events(str(d/'events.db')).close()
    c = db.open_soc(str(d/'soc.db'))
    auth.create_user(c,'analyst','Perf-check-9!','analyst')
    iid = incidents.create(c,'Synthetic','manual','analyst',is_test=1)
    feeds = []
    current = 'source_key' in {r[1] for r in c.execute('PRAGMA table_info(connectors)')}
    for kind in ('eve','nft','lac','ksc'):
        fixtures(d/kind,kind,n,args.epoch)
        c.execute('INSERT INTO connectors(name,type,collect) VALUES(?,?,1)',(kind,kind))
        key = c.execute('SELECT source_key FROM connectors WHERE name=?',(kind,)).fetchone()[0] if current else None
        feeds.append(dict(enabled=True,source_key=key,kind=kind,directory=str(d/kind)))
    if auto:
        from soc.product_inbox import Collector
        worker = Collector(c,dict(product_inboxes=feeds))
    def ingest():
        if auto:
            # 한 순회의 시간 예산과 페이지 경계는 실행 환경에 따라 다르다.
            for _ in range(4+n//500):
                worker.cycle()
                if c.execute('SELECT coalesce(sum(added),0) FROM product_batches').fetchone()[0]==n:
                    break
            else:
                raise AssertionError('collection failed to drain')
        else:
            for feed in feeds:
                k = feed['kind']
                for contents in files(d/k):
                    extra = dict(source_key=feed['source_key']) if current else {}
                    batch = products.preview(k,contents,k,**extra)
                    assert not batch['issues']
                    c.execute("BEGIN IMMEDIATE")
                    products.save(c,batch,db.now_ms())
                    c.execute("COMMIT")

    result = dict(rows=n,mode=args.mode,version='new' if current else 'base',epoch=args.epoch,
                  load=os.getloadavg()[0])
    base = '/integrations/events'
    try:
        result['startup_s'] = round(t.start('web'),3)
        client = t.login('analyst')
        def screen(q=''):
            response=client.get(base+q)
            assert response.status_code==200
            return response.elapsed.total_seconds()*1000
        screen()
        stop = threading.Event()
        busy = []
        errors = []
        def query():
            try:
                while not stop.is_set():
                    busy.append(screen())
                    stop.wait(.5)
            except Exception as e:
                errors.append(e)
        task = threading.Thread(target=query)
        task.start()
        start = time.perf_counter()
        try:
            ingest()
            result['ingest_s'] = round(time.perf_counter()-start,3)
        finally:
            stop.set()
            task.join()
        assert not errors,errors
        result['during_ms'] = pair(busy)
        result['samples'] = len(busy)
        result['db_mib'],result['wal_mib'] = [round((d/name).stat().st_size/2**20,2) for name in ('soc.db','soc.db-wal')]
        got = dict(c.execute('SELECT kind,count(*) FROM product_events GROUP BY kind'))
        assert got==dict(eve=n//10,nft=n//10,lac=n*4//10,ksc=n*4//10),got
        if auto:
            elapsed=[]
            for _ in range(5):
                start=time.perf_counter()
                worker.cycle()
                elapsed.append((time.perf_counter()-start)*1000)
            result['unchanged_ms']=pair(elapsed)
        for name,q in [('all',''),('FAC','?product=FAC'),('KSC','?product=KSC'),
                       ('24h','?period=24h'),('7d','?period=7d'),('empty','?method=manual')]:
            if not current and name in ('24h','7d','empty') or not auto and name=='empty':
                continue
            result[name]=pair([screen(q) for _ in range(11)])
        token = re.search('<meta name="csrf" content="([^"]+)"',client.get(base).text)[1]
        links=[]
        for i in range(1,12):
            r=client.post(f'{base}/{i}/link',data=dict(incident=iid,_csrf=token))
            assert r.status_code==303
            links.append(r.elapsed.total_seconds()*1000)
        result['link']=pair(links)
        if auto:
            evt = d/'eve/in.jsonl'
            for name,chunk in [('append100',lines('eve',n+1,100,n,args.epoch)),
                               ('repeat1000',[next(lines('eve',1,1,n//10,args.epoch))]*1000)]:
                with evt.open('ab') as f:
                    f.writelines(chunk)
                start=time.perf_counter()
                worker.cycle()
                result[name]=round((time.perf_counter()-start)*1000,2)
            assert c.execute('SELECT count(*) FROM product_events').fetchone()[0]==n+100
            assert tuple(c.execute('SELECT sum(duplicates),sum(failed) FROM product_batches').fetchone())==(1000,0)
        before=t.usage()['web'][0]
        clock=time.process_time()
        idle=time.monotonic()
        for _ in range(3):
            time.sleep(3)
            if auto:
                worker.cycle()
        cpu,pss,peak=t.usage()['web']
        result['idle_cpu_pct']=round(100*(cpu-before+time.process_time()-clock)/(time.monotonic()-idle),3)
        result['web_pss_peak']=[round(pss,2),round(peak,2)]
        result['writer_peak_mib']=round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss/1024,2)
        client.close()
    finally:
        t.stop()
        c.close()
    c=db.open_soc(str(d/'soc.db'))
    assert c.execute('PRAGMA quick_check').fetchone()[0]=='ok'
    assert c.execute('SELECT count(*) FROM product_events').fetchone()[0]==n+100*auto
    assert c.execute('SELECT count(*) FROM product_events WHERE incident_id=?',(iid,)).fetchone()[0]==11
    if auto:
        Collector(c,dict(product_inboxes=feeds)).cycle()
        assert c.execute('SELECT sum(duplicates) FROM product_batches').fetchone()[0]==1000
    c.close()
    print(json.dumps(result),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--rows',type=int,choices=(10000,100000,1000000),default=10000)
    parser.add_argument('--mode',choices=('auto','manual'),default='auto')
    parser.add_argument('--epoch',type=int,default=int(time.time())-1)
    with TemporaryDirectory() as tmp:
        measure(tmp,parser.parse_args())
