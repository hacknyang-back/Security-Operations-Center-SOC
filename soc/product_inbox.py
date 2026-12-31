"""관리자가 지정한 로컬 파일만 읽는다. 웹 요청에는 디렉터리나 파일명을 받지 않는다."""
import hashlib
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
CHUNKS = 8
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
def reader(parent,name,expected):
    fd = os.open(name,os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY,dir_fd=parent)
    try:
        st = os.fstat(fd)
        if not regular(st) or version(st)!=expected:
            raise OSError
        yield fd
    finally:
        os.close(fd)


class Changed(Exception):
    """이미 다른 작업자가 처리했거나 관리자가 수집을 중지했다."""


def register(c, feed):
    c.execute('INSERT OR IGNORE INTO product_feeds(feed,source_key,kind) VALUES(?,?,?)',
              (feed.id, feed.key, feed.kind))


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
        part = os.pread(fd,min(65536,size-pos),pos)
        if not part:
            raise OSError
        have.update(part)
        pos += len(part)
    return have


def chunk(data):
    """완결된 줄만 자른다. 긴 마지막 줄의 중간을 체크포인트로 만들지 않는다."""
    end = 0
    for _ in range(CHUNK_ROWS):
        nl = data.find(b'\n',end)
        if nl < 0 or nl >= products.MAX_FILE:
            break
        end = nl+1
    return data[:end]


class Collector:
    def __init__(self, c, cfg):
        self.c = c
        self.feeds = configured(cfg)
        self.fixed_clock = False
        self.seen = {}
        self.hashes = {}
        self.blocked = {}
        for feed in self.feeds:
            register(c,feed)

    def _save(self, feed, generation, revision, label, previous, record, batch, now):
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
            if batch['rows']:
                products.save(c,batch,now,'auto')
            elif batch['issues']:
                products.receipt(c,batch,feed.key,label,feed.kind,'auto',now,0)
            checkpoint(c,record)
            c.execute("COMMIT")
        finally:
            db.rollback(c)

    def _file(self, feed, state, source, parent, name, ext, observed, now):
        st = os.stat(name,dir_fd=parent,follow_symlinks=False)
        if not regular(st):
            return 'unsafe'
        stamp = version(st)
        file_key = hashlib.sha256(os.fsencode(name)).hexdigest()
        key = (feed.id,file_key)
        observed[key] = stamp
        old = position(self.c,*key)
        if old and old[2]==stamp and old[5]:
            return old[6]
        stream = feed.kind=='eve' or ext=='.log'
        if not stream and self.seen.get(key)!=stamp:
            return 'writing'
        if not stream and st.st_size>products.MAX_FILE:
            return 'limit'
        label = mask(source['name'])[0]
        with reader(parent,name,stamp) as fd:
            start, h = 0,hashlib.sha256()
            if stream and old and old[3]<=st.st_size:
                cached = self.hashes.get(key)
                check = cached[2].copy() if cached and cached[:2]==(stamp,old[3]) else prefix(fd,old[3])
                if check.digest()==old[4]:
                    start,h = old[3],check
            if stream and old and start==st.st_size and start:
                # 같은 내용으로 원자 교체되면 새 inode를 기록하되 반입 성공 시각은 바꾸지 않는다.
                self._save(feed,state['generation'],source['revision'],label,old,
                           (*key,stamp,start,h.digest(),1,old[6]),{'rows':[],'issues':{}},now)
                return old[6]
            reason = old[6] if old and start and old[2]==stamp else None
            for _ in range(CHUNKS):
                data = os.pread(fd,min(products.MAX_FILE+1, st.st_size-start),start)
                if stream:
                    part = chunk(data)
                    if not part:
                        if len(data)>products.MAX_FILE:
                            return 'limit'
                        if data or not start:
                            return 'writing'
                        return reason
                else:
                    part = data
                    if (ext=='.csv') != data.removeprefix(b'\xef\xbb\xbf').startswith(b'id,'):
                        return 'format'
                    if ext=='.csv' and not data.endswith((b'\r',b'\n')):
                        return 'writing'
                    if feed.kind=='nft' and not data.removeprefix(b'\xef\xbb\xbf').lstrip().startswith(b'{'):
                        return 'format'
                batch = products.preview(feed.kind,part,label,feed.key,lines=stream)
                if not batch['rows'] and not batch['issues'].keys()-{'empty'} and batch['ignored']:
                    batch['issues'].clear()
                reason = next(iter(batch['issues']),reason)
                if version(os.fstat(fd))!=stamp or version(os.stat(name,dir_fd=parent,follow_symlinks=False))!=stamp:
                    return 'writing'
                h.update(part)
                start += len(part)
                done = start==st.st_size
                record = (*key,stamp,start,h.digest(),int(done),reason)
                self._save(feed,state['generation'],source['revision'],label,old,record,batch,now)
                old = record
                if done:
                    self.hashes.pop(key,None)
                    return reason
                self.hashes[key] = (stamp,start,h.copy())
            return 'reading'

    def _scan(self, feed, state, source, now):
        observed = {}
        issues = []
        try:
            with directory(feed.directory) as parent, os.scandir(parent) as entries:
                for n, entry in enumerate(entries):
                    if n >= MAX_FILES:
                        return 'capacity'
                    name = entry.name
                    if name.startswith('.') or name.endswith(('.tmp','.part')):
                        continue
                    base = re.sub(r'\.\d{1,10}$','',name)
                    ext = os.path.splitext(base)[1].lower()
                    if ext not in EXTENSIONS[feed.kind]:
                        issues.append('format')
                        continue
                    try:
                        result = self._file(feed,state,source,parent,name,ext,observed,now)
                    except OSError:
                        result = 'read'
                    if result:
                        issues.append(result)
        except OSError:
            return 'read'
        finally:
            for cache in (self.seen,self.hashes):
                for key in list(cache):
                    if key[0]==feed.id and key not in observed:
                        del cache[key]
            self.seen.update(observed)
        for issue in issues:
            if issue not in ('writing','reading'):
                return issue
        return issues[0] if issues else ('watching' if observed else 'waiting')

    def cycle(self, now=None):
        self.fixed_clock = now is not None
        for feed in self.feeds:
            tick = db.now_ms() if now is None else now
            tries,until = self.blocked.get(feed.id,(0,0))
            if tick<until:
                continue
            try:
                self.poll(feed,tick)
                self.blocked.pop(feed.id,None)
            except Changed:
                continue
            except (sqlite3.Error, ValueError, OverflowError) as exc:
                db.rollback(self.c)
                until = tick + min(300,2**min(tries+1,9))*1000
                self.blocked[feed.id] = tries+1,until
                log.warning('product inbox %.8s unavailable (%s)',feed.id,type(exc).__name__)
                try:
                    self.c.execute("""UPDATE product_feeds SET state='database',reason='database',
                                   errors=errors+1,retry=?,checked=? WHERE feed=?""",(until,tick,feed.id))
                except sqlite3.Error:
                    pass  # 쓰기 불가 시 checked가 갱신되지 않아 화면에서 수집 상태를 보류한다.

    def poll(self, feed, now):
        c = self.c
        state = c.execute("SELECT * FROM product_feeds WHERE feed=?", (feed.id,)).fetchone()
        if state['paused'] or now<state['retry']:
            return
        source = c.execute("SELECT * FROM connectors WHERE source_key=? AND collect=1",(feed.key,)).fetchone()
        active = source and products.compatible(source['type'],feed.kind)
        result = self._scan(feed,state,source,now) if active else 'disabled'
        failed = result not in ('watching','waiting','writing','reading','disabled')
        tries = min(state['attempts']+1,7) if failed else 0
        retry = now+min(300,3*2**(tries-1))*1000 if failed else 0
        if not failed and result==state['state'] and now-(state['checked'] or 0)<60000:
            return
        c.execute("""UPDATE product_feeds SET checked=?,state=?,reason=?,attempts=?,retry=?,errors=errors+?
                     WHERE feed=? AND generation=? AND paused=0""",
                  (now,result,result if failed else None,tries,retry,int(failed),feed.id,state['generation']))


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
                try:
                    worker = worker or Collector(c,cfg)
                    worker.cycle()
                except sqlite3.Error:
                    db.rollback(c)
                    stop.wait(10)
                stop.wait(POLL_SECONDS)
        finally:
            c.close()

    thread = threading.Thread(target=run,daemon=True,name='product-inbox')
    thread.start()
    return stop,thread
