"""관리자가 지정한 로컬 파일만 읽는다. 웹 요청에는 디렉터리나 파일명을 받지 않는다."""
import hashlib
import heapq
import json
import time
import logging
import os
import re
import sqlite3
import stat
import threading
from contextlib import contextmanager
from dataclasses import dataclass

from . import db, products
from .masking import mask

log = logging.getLogger("hnsoc.product_inbox")
EXTENSIONS = {'eve': ('.jsonl', '.json'), 'nft': ('.log', '.json'),
              'lac': ('.json',), 'ksc': ('.json', '.csv')}
POLL_SECONDS = 3
MAX_FILES = 1024
FEED_SECONDS = 1.0
STALL_MS = 90000
CHUNKS = 26
PARSE_SECONDS = .75
SAVE_SECONDS = .15
FEED_BYTES = 8 << 20
WINDOW = 4 << 20
CHUNK_ROWS = 250


@dataclass(frozen=True)
class Feed:
    key: str
    kind: str
    directory: str

    @property
    def id(self):
        return hashlib.sha256(os.fsencode('\0'.join((self.key,self.kind,self.directory)))).hexdigest()


def configured(cfg):
    items = cfg.get('product_inboxes')
    if not isinstance(items,list):
        return []
    feeds = []
    for item in items:
        if not isinstance(item,dict) or item.get('enabled') is not True:
            continue
        key, kind, path = (item.get(field) for field in ('source_key','kind','directory'))
        if (not isinstance(key,str) or not re.fullmatch('[0-9a-f]{32}',key)
                or not isinstance(kind,str) or kind not in EXTENSIONS
                or not isinstance(path,str) or not path.startswith('/') or '\0' in path
                or '..' in path.split('/') or os.path.normpath(path).strip('/')==''):
            log.warning('invalid product inbox configuration')
            continue
        feeds.append(Feed(key,kind,'/'+os.path.normpath(path).lstrip('/')))
    # 하나의 폴더에 두 설치본이 지정되면 어느 쪽에도 귀속하지 않는다.
    from collections import Counter
    paths = Counter(f.directory for f in feeds)
    if len(paths)!=len(feeds):
        log.warning('conflicting product inbox directories')
    return [f for f in feeds if paths[f.directory]==1]


@contextmanager
def directory(path):
    flags = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW
    fd = os.open('/',flags)
    try:
        for component in path.split('/')[1:]:
            if component in ('', '.', '..'):
                raise OSError
            child = os.open(component,flags,dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def version(st):
    return f'{st.st_dev}:{st.st_ino}:{st.st_size}:{st.st_mtime_ns}:{st.st_ctime_ns}'


def regular(st):
    return stat.S_ISREG(st.st_mode) and st.st_nlink==1


@contextmanager
def reader(parent,name,expected,stream):
    fd = os.open(name,os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY,dir_fd=parent)
    try:
        st = os.fstat(fd)
        if not compatible_file(expected,st,stream):
            raise OSError
        yield fd
    finally:
        os.close(fd)


def compatible_file(before, after, stream):
    """새 inode, 링크, 축소, 길이가 같은 변경은 새 순회에서 처음부터 재판정한다."""
    return regular(after) and (version(before)==version(after) or (
        stream and os.path.samestat(before,after) and after.st_size>before.st_size))


class Unstable(Exception):
    """파싱 도중 자료가 바뀌어 이번 스냅샷을 반입할 수 없다."""


class Changed(Exception):
    """이미 다른 작업자가 처리했거나 관리자가 수집을 중지했다."""


def register(c, feed):
    c.execute('INSERT OR IGNORE INTO product_feeds(feed,source_key,kind) VALUES(?,?,?)',
              (feed.id, feed.key, feed.kind))
    c.execute('INSERT OR IGNORE INTO product_progress(feed) VALUES(?)',(feed.id,))


def position(c, fid, file_key):
    row = c.execute('SELECT * FROM product_offsets WHERE feed=? AND file_key=?',(fid,file_key)).fetchone()
    return tuple(row) if row else None


def checkpoint(c, record):
    c.execute('INSERT OR REPLACE INTO product_offsets(feed,file_key,stamp,position,digest,complete,reason) '
              'VALUES(?,?,?,?,?,?,?)', record)


def prefix(fd, size):
    have = hashlib.sha256()
    pos = 0
    while pos < size:
        part = os.pread(fd,min(262144,size-pos),pos)
        if not part:
            raise OSError
        have.update(part)
        pos += len(part)
    return have


def chunk(data, offset=0):
    """완결된 줄만 자른다. 긴 마지막 줄의 중간을 체크포인트로 만들지 않는다."""
    end = offset
    for _ in range(CHUNK_ROWS):
        nl = data.find(b'\n',end)
        if nl < 0 or nl-offset >= products.MAX_FILE:
            break
        end = nl+1
    return data[offset:end]


def trend(pending, now, delta, phase):
    """섞인 증감의 추세만 보완한다. 단일 폭주와 진짜 회복을 구분한다."""
    samples = json.loads(pending['samples']) if pending['samples'] else []
    samples = [[t,b] for t,b in samples[-39:] if 0<now-t<=18000]
    samples.append([pending['observed'],delta])
    changes = [b for _,b in samples]
    # 대기가 한 번에 5% 이상 줄거나 세 번 연속 감소하면 이전 과부하 이력을 끊는다.
    if delta<0 and (-delta*20>=pending['remaining'] or
                    len(changes)>=3 and max(changes[-3:])<0):
        return 'recovering',None
    # 가장 큰 증가분 하나를 빼도 순증가해야 한다. 마지막 한 표본의 작은 감소는 허용한다.
    if sum(changes)>max(changes) and max(changes[-3:])>0:
        span = now-samples[0][0]
        rises = sum(b>0 for b in changes)
        if span>=15000 and rises>=5:
            phase = 'overloaded'
        elif span>=9000 and rises>=3 and phase!='overloaded':
            phase = 'growing'
    return phase,json.dumps(samples,separators=(',',':'))


def pressure(pending, stamp, remaining, progress, now, writing):
    """대기의 시작과 실제로 진행하지 못한 시점을 분리한다. 파일별 관측만 비교한다."""
    same = False
    if pending and pending['stamp']:
        before, after = pending['stamp'].split(':'), stamp.split(':')
        same = (before[:2]==after[:2] and (stamp==pending['stamp'] or int(after[2])>int(before[2]))
                and not progress.get('rewritten') and now>=pending['since'])
    since = pending['since'] if same else now
    motion = now
    delta = interval = rising = None
    growth = 0
    window = None
    phase = 'partial' if writing else ('tail' if progress.get('caught_up') else 'delayed')
    if same and pending['observed'] is not None and now>=pending['observed']:
        interval = now-pending['observed']
        delta = remaining-pending['remaining']
        if not progress.get('advanced') and not (writing and delta>0):
            motion = pending['motion']
        # 순간 폭주·파싱 중 새로 추가된 꼬리·미완성 행은 지속 부하의 증거가 아니다.
        if not writing and not progress.get('caught_up'):
            if delta>0 and interval and progress.get('advanced'):
                growth = min(1000,pending['growth']+1)
                rising = pending['rising_since'] if pending['growth'] else pending['observed']
                if growth>=5 and now-rising>=15000:
                    phase = 'overloaded'
                elif growth>=3 and now-rising>=9000:
                    phase = 'growing'
            elif delta<0 and progress.get('advanced'):
                phase = 'recovering'
            elif progress.get('unstable') and delta>=0 and pending['growth']:
                # 무결성 재검증으로 보류한 순회는 증가 증거로 세지도 지우지도 않는다.
                growth,rising,phase = pending['growth'],pending['rising_since'],pending['phase']
            if interval and progress.get('advanced'):
                phase,window = trend(pending,now,delta,phase)
            elif progress.get('unstable'):
                window = pending['samples']
    return since,(now,motion,delta,interval,growth,rising,phase),window


def pending_inputs(c, fid, key=None):
    return c.execute("""SELECT w.*,p.observed,p.motion,p.delta,p.interval_ms,p.growth,p.rising_since,p.phase,t.samples
                        FROM product_wait w LEFT JOIN product_pressure p USING(feed,file_key)
                        LEFT JOIN product_window t USING(feed,file_key)
                        WHERE w.feed=?""" + (" AND w.file_key=?" if key else ""), (fid,key) if key else (fid,))


def scheduled(parent, page, deadline, budget):
    """해시 순서의 짧은 연속 구간 안에서만 소형 파일을 먼저 처리한다.

    커서는 구간 전체를 마친 뒤에만 전진한다. 크기 힌트와 별개로 열기 전 다시 검사한다.
    """
    def size(item):
        try:
            return os.stat(item[1],dir_fd=parent,follow_symlinks=False).st_size
        except OSError:
            return 0

    index = 0
    while index<len(page):
        if index and (time.monotonic()>=deadline or budget['bytes']>=FEED_BYTES):
            break
        first = page[index]
        index += 1
        if index<len(page) and size(first)>262144:
            limit = min(index+8,len(page))
            while index<limit and size(page[index])<=65536:
                yield page[index],None
                index += 1
        yield first,page[index-1][0]


def next_allowance(count, elapsed, saved, verification=0.):
    """지난 묶음의 파싱과 쓰기 실측치에 따라 조금씩 증감한다. 바이트 상한은 고정."""
    # Prefix verification is independent of batch size. Still bound the
    # total observed lock interval, including verification and commits.
    variable = max(.001, saved-verification)
    factor = min(PARSE_SECONDS/max(elapsed,.001), SAVE_SECONDS/variable,
                 .35/max(saved,.001))
    # 고정 검증 비용 때문에 작은 묶음으로 계속 축소되는 현상을 제한한다.
    floor = 8 if count>=8 and elapsed+saved<.7 else 4
    return min(CHUNKS, max(floor, min(count+6,int(count*factor))))


class Collector:
    def __init__(self, c, cfg):
        self.c = c
        self.feeds = configured(cfg)
        # Dedicated writer: amortize checkpoints for scattered fingerprint pages.
        # Keep FULL durability and the original file/transaction boundaries.
        if self.feeds:
            c.execute("PRAGMA wal_autocheckpoint=2048")
            # Applied on WAL reuse, never truncate active readers' history.
            c.execute("PRAGMA journal_size_limit=16777216")
        self.fixed_clock = False
        self.faults = {}
        self.offline = set()
        self.hashes = {}
        self.allowances = {}
        self.turn = 0
        self.interval = POLL_SECONDS
        self.expedited = False
        self.cycle_end = float('inf')
        self.blocked = {}
        for feed in self.feeds:
            register(c,feed)

    def _save(self, feed, generation, revision, label, previous, record, batches, now, guard):
        c = self.c
        c.execute('BEGIN IMMEDIATE')
        try:
            ok = c.execute("""SELECT 1 FROM product_feeds f JOIN connectors x ON x.source_key=f.source_key
                              WHERE f.feed=? AND f.generation=? AND f.paused=0 AND x.collect=1 AND x.revision=?""",
                           (feed.id,generation,revision)).fetchone()
            if not ok or position(c,*record[:2]) != previous:
                raise Changed
            if not self.fixed_clock:
                now = db.now_ms()
            before = c.execute("SELECT coalesce(max(id),0) FROM product_events").fetchone()[0]
            new = 0
            for batch in batches:
                if batch['rows']:
                    new += products.save(c,batch,now,'auto')
                elif batch['issues']:
                    products.receipt(c,batch,feed.key,label,feed.kind,'auto',now,0)
            if new:
                latest = c.execute('SELECT max(occurred) FROM product_events NOT INDEXED WHERE id>?',(before,)).fetchone()[0]
                c.execute('UPDATE product_progress SET fresh=?,lag=? WHERE feed=?',(now,now-latest,feed.id))
            if batches:
                c.execute('UPDATE product_progress SET advanced=? WHERE feed=?',(now,feed.id))
            checkpoint(c,record)
            guard()
            c.execute("COMMIT")
            return new
        finally:
            db.rollback(c)

    def _file(self, feed, state, source, parent, name, ext, st, key, pending, now, progress, old):
        if not regular(st):
            return 'unsafe'
        stamp = version(st)
        if old and old[2]==stamp and old[5]:
            return old[6]
        stream = feed.kind=='eve' or ext=='.log'
        if not stream:
            # 스트림의 보충 순회는 문서의 기존 확인 간격을 앞당기지 않는다.
            if not pending or pending['stamp']!=stamp:
                progress['rewritten'] = True
                return 'writing'
            if self.expedited and now-pending['since']<POLL_SECONDS*1000:
                return 'writing'
        if not stream and st.st_size>products.MAX_FILE:
            return 'limit'
        label = mask(source['name'])[0]
        with reader(parent,name,st,stream) as fd:
            def check(before):
                current = os.fstat(fd)
                path = os.stat(name,dir_fd=parent,follow_symlinks=False)
                if not compatible_file(before,current,stream) or not compatible_file(current,path,stream):
                    raise Unstable
                return path

            start = old[3] if stream and old and old[3]<=st.st_size else 0
            # 한 번에 읽은 창 안에서만 나눈다. 아직 개행되지 않은 조각은 위치에 넣지 않는다.
            while True:
                size = min(WINDOW,st.st_size-start)
                data = os.pread(fd,size,start)
                if len(data)!=size:
                    raise Unstable
                batches = []
                end = 0
                started = time.monotonic()
                if stream:
                    limit = min(CHUNKS,self.allowances.get(key,16))
                    for _ in range(limit):
                        if batches and time.monotonic()>=progress['parse_until']:
                            break
                        part = chunk(data,end)
                        if not part:
                            break
                        end += len(part)
                        batches.append(products.preview(feed.kind,part,label,feed.key,lines=True))
                else:
                    if (ext=='.csv') != data.removeprefix(b'\xef\xbb\xbf').startswith(b'id,'):
                        return 'format'
                    if ext=='.csv' and not data.endswith((b'\r',b'\n')):
                        return 'writing'
                    if feed.kind=='nft' and not data.removeprefix(b'\xef\xbb\xbf').lstrip().startswith(b'{'):
                        return 'format'
                    end = size
                    batches.append(products.preview(feed.kind,data,label,feed.key,lines=False))
                parsed = time.monotonic()-started
                checked = check(st)
                # 변경된 파일은 크기 증가만으로 예전 바이트를 신뢰할 수 없다.
                # 이전 위치까지 한 번 검증하고 같은 순회의 모든 묶음에 결과를 공유한다.
                cached = self.hashes.get(key)
                # 계속 쓰는 스트림에서는 직전 해시 상태로 후보를 계산하고
                # 커밋 직전 전체 구간을 한 번만 대조한다. 검증 전에는 위치가 공개되지 않는다.
                deferred = (start and end and version(checked)!=stamp
                            and cached and cached[1]==start and cached[2].digest()==old[4])
                if deferred or (start and cached and cached[:2]==(version(checked),start)):
                    digest = cached[2].copy()
                else:
                    digest = prefix(fd,start)
                if start and digest.digest()!=old[4]:
                    start = 0
                    continue
                if not deferred and version(checked)!=stamp and os.pread(fd,end,start)!=data[:end]:
                    raise Unstable
                break

            finish = start+end
            if stream and not end and (size or not start):
                self.hashes[key]=(stamp,start,digest.copy())
                return 'limit' if size>products.MAX_FILE else 'writing'
            reason = old[6] if old and start and (not end or old[2]==stamp) else None
            for batch in batches:
                if not batch['rows'] and not batch['issues'].keys()-{'empty'} and batch['ignored']:
                    batch['issues'].clear()
                reason = next(iter(batch['issues']),reason)
            digest.update(data[:end])
            done = finish==st.st_size
            record = (*key,stamp,finish,digest.digest(),int(done),reason)

            verification = 0.
            def guard():
                nonlocal verification
                checking = time.monotonic()
                # 저장 중 이름 교체·부분 덮어쓰기·링크 변경도 위치와 함께 롤백한다.
                with directory(feed.directory) as live:
                    if not os.path.samestat(os.fstat(parent),os.fstat(live)):
                        raise Unstable
                current = check(checked)
                if deferred or version(current)!=version(checked):
                    if prefix(fd,finish).digest()!=record[4]:
                        self.hashes.pop(key,None)
                        raise Unstable
                    current = check(current)
                progress['remaining'] = current.st_size-finish
                verification = time.monotonic()-checking

            save_started = time.monotonic()
            progress['added'] = self._save(feed,state['generation'],source['revision'],label,old,record,batches,now,guard)
            progress.update(advanced=bool(batches),processed=end,caught_up=done,groups=len(batches),
                            rewritten=bool(old and old[3] and not start))
            if stream:
                self.hashes[key]=(stamp,finish,digest)
                if len(batches)>=4 and (end<size or len(batches)==limit):
                    self.allowances[key] = next_allowance(len(batches),parsed,time.monotonic()-save_started,verification)
            if reason or done:
                return reason or ('reading' if progress['remaining'] else None)
            if size-end>products.MAX_FILE and not chunk(data,end):
                return 'limit'
            return 'reading' if size<st.st_size-start or b'\n' in data[end:] else 'writing'

    def _scan(self, feed, state, source, now):
        """경로를 저장하지 않고 파일명 해시 순서로 1,024개씩 돌아가며 확인한다."""
        c = self.c
        fid = feed.id
        cursor = c.execute('SELECT cursor FROM product_progress WHERE feed=?',(fid,)).fetchone()[0]
        prev_faults = self.faults.get(fid,{})
        faults, issues, observed, waiting = {}, [], set(), []
        pressures, windows = [], []
        processed = added = 0
        last = cursor
        deadline = time.monotonic()+min(FEED_SECONDS,max(.15,self.cycle_end-time.monotonic()))
        budget = {'bytes':0}
        try:
            with directory(feed.directory) as parent, os.scandir(parent) as entries:
                names = ((hashlib.sha256(os.fsencode(e.name)).hexdigest(),e.name) for e in entries
                         if not e.name.startswith('.') and not e.name.endswith(('.tmp','.part')))
                page = heapq.nsmallest(MAX_FILES+1,(pair for pair in names if pair[0]>cursor))
                for (file_key,name),boundary in scheduled(parent,page[:MAX_FILES],deadline,budget):
                    if boundary is not None:
                        last = boundary
                    key = (fid,file_key)
                    observed.add(key)
                    base = re.sub(r'\.\d{1,10}$','',name)
                    ext = os.path.splitext(base)[1].lower()
                    if ext not in EXTENSIONS[feed.kind]:
                        issues.append('format')
                        continue
                    pending = None
                    stamp = None
                    st = None
                    progress = {'parse_until':min(deadline,time.monotonic()+PARSE_SECONDS)}
                    try:
                        st = os.stat(name,dir_fd=parent,follow_symlinks=False)
                        stamp = version(st)
                        prior = prev_faults.get(file_key)
                        if prior and prior[0]==stamp and now<state['retry']:
                            pending = pending_inputs(c,*key).fetchone()
                            result = prior[1]
                        else:
                            old = position(c,*key) if regular(st) else None
                            # 처리 완료한 정상 파일에는 대기 이력이 필요 없다.
                            if old and old[5] and old[2]==stamp and not old[6]:
                                continue
                            pending = pending_inputs(c,*key).fetchone()
                            result = self._file(feed,state,source,parent,name,ext,st,key,pending,now,progress,old)
                    except Unstable:
                        progress['unstable'] = True
                        result = 'writing'
                    except OSError:
                        result = 'read'
                    processed += progress.get('processed',0)
                    budget['bytes'] = processed
                    added += progress.get('added') or 0
                    if result:
                        issues.append(result)
                    # 확인 당시 처리 가능한 행이 남았을 때만 다음 순회를 앞당긴다.
                    # 작성 중 붙은 꼬리·미완성 행·오류만 있는 폴더는 추가 순회를 유발하지 않는다.
                    if (progress.get('advanced') and not progress['caught_up'] and
                            progress['remaining'] and result not in ('writing','limit')):
                        # 쓰기 시간이 길어져 작은 묶음으로 줄인 경우도 따라잡을 여지를 둔다.
                        groups = progress['groups']
                        period = max(.5,groups/10) if groups>=4 else 1.
                        self.interval = min(self.interval,1.,period)
                    elif (progress.get('unstable') and pending and pending['phase'] in
                          ('tail','delayed','growing','overloaded','recovering')):
                        self.interval = min(self.interval,1.)
                    if result and result not in ('writing','reading') and not progress.get('remaining'):
                        faults[file_key] = (stamp,result)
                    if st and (result in ('reading','writing','limit') or progress.get('remaining')):
                        remaining = progress.get('remaining')
                        if remaining is None:
                            saved = position(c,*key)
                            pos = saved[3] if saved and saved[3]<=st.st_size else 0
                            remaining = st.st_size-pos
                        since, sample, window = pressure(pending,stamp,remaining,progress,now,
                                                 result=='writing' and not progress.get('unstable'))
                        waiting.append((*key,stamp,since,remaining))
                        pressures.append((*key,*sample))
                        if window:
                            windows.append((*key,window))
        except OSError:
            self.offline.add(fid)
            return 'read'
        self.offline.discard(fid)
        # 한 순회에서 처리한 범위만 교체한다. 다음 페이지 문서의 완결 대기를 보존한다.
        more = bool(page and last!=page[-1][0])
        c.execute('BEGIN IMMEDIATE')
        try:
            if not c.execute("""UPDATE product_progress SET cursor=?,paged=? WHERE feed=? AND cursor=?
                    AND EXISTS(SELECT 1 FROM product_feeds WHERE feed=? AND paused=0 AND generation=?)""",
                    (last if more else '',int(more or bool(cursor)),fid,cursor,fid,state['generation'])).rowcount:
                raise Changed
            if more:
                c.execute('DELETE FROM product_wait WHERE feed=? AND file_key>? AND file_key<=?',
                          (fid,cursor,last))
            else:
                c.execute('DELETE FROM product_wait WHERE feed=? AND file_key>?',(fid,cursor))
            c.executemany('INSERT INTO product_wait(feed,file_key,stamp,since,remaining) VALUES(?,?,?,?,?)',waiting)
            c.executemany('''INSERT INTO product_pressure(feed,file_key,observed,motion,delta,
                          interval_ms,growth,rising_since,phase) VALUES(?,?,?,?,?,?,?,?,?)''',pressures)
            c.executemany('INSERT INTO product_window(feed,file_key,samples) VALUES(?,?,?)',windows)
            c.execute('''INSERT INTO product_sample(feed,observed,processed,added) VALUES(?,?,?,?)
                         ON CONFLICT(feed) DO UPDATE SET
                         interval_ms=max(0,excluded.observed-observed),observed=excluded.observed,
                         processed=excluded.processed,added=excluded.added''',(fid,now,processed,added))
            c.execute('COMMIT')
        finally:
            db.rollback(c)
        for key in self.hashes.keys() | self.allowances.keys():
            if key[0]==fid and key not in observed:
                self.hashes.pop(key,None)
                self.allowances.pop(key,None)
        self.faults[fid] = faults
        for issue in issues:
            if issue not in ('writing','reading'):
                return issue
        return issues[0] if issues else ('watching' if observed else 'waiting')

    def cycle(self, now=None):
        self.fixed_clock = now is not None
        self.expedited = self.interval<POLL_SECONDS
        self.interval = POLL_SECONDS
        self.cycle_end = time.monotonic()+POLL_SECONDS*.8
        order = self.feeds[self.turn:]+self.feeds[:self.turn]
        self.turn = (self.turn+1)%max(1,len(self.feeds))
        for feed in order:
            tick = db.now_ms() if now is None else now
            tries,until,generation = self.blocked.get(feed.id,(0,0,None))
            if tick<until:
                try:
                    row = self.c.execute('SELECT generation FROM product_feeds WHERE feed=?',(feed.id,)).fetchone()
                except sqlite3.Error:
                    continue
                if row and row[0]==generation:
                    continue
            try:
                self.generation = None
                self.poll(feed,tick)
                self.blocked.pop(feed.id,None)
            except Changed:
                continue
            except (sqlite3.Error, ValueError, OverflowError) as exc:
                db.rollback(self.c)
                until = tick + min(300,2**min(tries+1,9))*1000
                self.blocked[feed.id] = tries+1,until,self.generation
                log.warning('product inbox %.8s unavailable (%s)',feed.id,type(exc).__name__)
                try:
                    self.c.execute("""UPDATE product_feeds SET state='database',reason='database',
                                   errors=errors+1,retry=?,checked=? WHERE feed=? AND generation=? AND paused=0""",
                                   (until,tick,feed.id,self.generation))
                except sqlite3.Error:
                    pass  # 쓰기 불가 시 checked가 갱신되지 않아 화면에서 수집 상태를 보류한다.

    def poll(self, feed, now):
        c = self.c
        state = c.execute("SELECT * FROM product_feeds WHERE feed=?", (feed.id,)).fetchone()
        self.generation = state['generation']
        if state['paused'] or (now<state['retry'] and (state['state']=='database' or feed.id in self.offline)):
            return
        source = c.execute("SELECT * FROM connectors WHERE source_key=? AND collect=1",(feed.key,)).fetchone()
        active = source and products.compatible(source['type'],feed.kind)
        result = self._scan(feed,state,source,now) if active else 'disabled'
        failed = result not in ('watching','waiting','writing','reading','disabled')
        tries = min(state['attempts']+1,7) if failed else 0
        retry = now+min(300,3*2**(tries-1))*1000 if failed else 0
        repeated = failed and state['state']==result and now<state['retry']
        if repeated:
            tries,retry = state['attempts'],state['retry']
        if not self.fixed_clock:
            now = db.now_ms()
        c.execute("""UPDATE product_feeds SET checked=?,state=?,reason=?,attempts=?,retry=?,errors=errors+?
                     WHERE feed=? AND generation=? AND paused=0""",
                  (now,result,result if failed else None,tries,retry,int(failed and not repeated),feed.id,state['generation']))


def start(cfg):
    if not configured(cfg):
        return
    stop = threading.Event()

    def run():
        while not stop.is_set():
            try:
                c = db.open_soc(cfg['soc_db'])
                break
            except sqlite3.Error:
                stop.wait(10)
        else:
            return
        try:
            c.execute("PRAGMA busy_timeout=1000")
            worker = None
            while not stop.is_set():
                started = time.monotonic()
                try:
                    worker = worker or Collector(c,cfg)
                    worker.cycle()
                except sqlite3.Error:
                    db.rollback(c)
                    stop.wait(10)
                interval = worker.interval if worker else POLL_SECONDS
                stop.wait(max(.1,interval-(time.monotonic()-started)))
        finally:
            c.close()

    thread = threading.Thread(target=run,daemon=True,name='product-inbox')
    thread.start()
    return stop,thread
