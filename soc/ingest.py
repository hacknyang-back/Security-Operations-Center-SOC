"""hnsoc-ingest: Wazuh alerts.json / archives.json을 tail하여 events.db에 반입한다.

- 체크포인트(path, inode, offset, 첫 줄 해시)는 이벤트 INSERT와 같은 트랜잭션에 저장 → kill -9 후 누락·중복 0
- 회전: 실행 중에는 열린 fd로 이전 inode를 끝까지 읽고, 재시작 시에는 회전 디렉터리에서 inode/첫 줄 해시로 찾는다(.gz 포함).
  그 뒤로 통째로 지나간 날의 파일도 날짜 순서로 모두 읽은 다음 지금 파일로 넘어간다. 진행 위치는 읽는 동안에도 체크포인트에 남는다
- 역압: 주기당 max_read_bytes만 읽는다(메모리 큐 상한). 남은 양은 lag_bytes로 노출
"""
import glob
import gzip
import hashlib
import json
import logging
import os
import re
import signal
import sqlite3
import time
import zlib

from . import alert_hours, config, db, maskcheck
from .normalize import INSERT_SQL, normalize

log = logging.getLogger("hnsoc.ingest")
HEAD_MAX = 65536
MAX_LINE = 16 << 20             # 줄 끝이 이만큼 가도 없으면 줄이 아니다(Wazuh의 한 줄은 64 KB 안팎). 그 구간은 건너뛰고 기록한다
MARK = 2048                     # 마지막으로 읽은 자리 바로 앞의 바이트 수(줄 끝은 서로 비슷해서 시각과 번호까지 들어가게 넉넉히). 다시 읽을 때 견줘서, 잘렸다가 전보다 길게 자란 파일을 알아챈다
READ_STEP = 256 * 1024          # 회전된 파일을 읽는 단위: 압축이 중간에 깨졌어도 그 앞까지는 살린다
STATUS_SECONDS, IDLE_STATUS_SECONDS = 2, 6  # 상태 기록 주기(들어오는 것이 없으면 뜸하게). 화면은 15초 넘게 갱신이 없으면 지연으로 본다
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
# Wazuh 회전 파일: <연도>/<월>/ossec-alerts-22.json, 크기로 나뉘면 ossec-alerts-22-001.json, 하루 지나면 .gz
ROTATED = re.compile(r"/(\d{4})/([A-Z][a-z]{2})/ossec-\w+-(\d{2})(?:-(\d+))?\.json(?:\.gz)?$")
UNREADABLE = (OSError, EOFError, zlib.error)  # 없는 파일·권한, 잘린 gzip, 깨진 압축


def head_hash_of(f):
    """파일 정체성: 첫 줄의 sha256 (rename·gzip 후에도 유지됨). 첫 줄이 아직 완성되지 않았으면 None. 첫 줄이 끝없이 길면 앞 HEAD_MAX 바이트로 정한다."""
    f.seek(0)
    return head_hash_bytes(f.readline(HEAD_MAX))  # 잘린 gzip도 가능한 첫 줄까지 읽는다


def head_hash_bytes(data):
    first, newline, _ = data[:HEAD_MAX].partition(b"\n")
    return hashlib.sha256(first).hexdigest()[:16] if newline or len(first) == HEAD_MAX else None


def blank(b):
    """한 글자만 되풀이되는 덩어리인가. 바깥 프로그램이 파일을 잘라 앞이 NUL로 채워지면 이틀 치 파일의 첫머리가 똑같다: 이런 것으로는 파일을 알아볼 수 없다."""
    return len(set(b.rstrip(b"\n"))) <= 1


def tail_of(b):
    return f"{len(b)}:{hashlib.sha256(b).hexdigest()[:16]}"


def prefix_of(f, live):
    """f의 내용이 지금 파일의 앞부분과 같은가(오늘 파일의 사본). 첫 줄이 같은 다른 날의 파일은 뒤가 다르다."""
    at = 0
    f.seek(0)
    while b := f.read(READ_STEP):
        if os.pread(live.fileno(), len(b), at) != b:
            return False
        at += len(b)
    return True


def loadtest_active(cfg, now_ms):
    """부하 시험 모드: 운영자가 만든 표식 파일(만료 epoch 초)이 유효할 때만 HNSOC-LOADTEST 표식을 인정한다."""
    if cfg.get("loadtest") is True:  # bench.py 전용(별도 DB)
        return True
    try:
        with open(cfg["loadtest_flag"]) as f:
            return float(f.read().strip()) * 1000 > now_ms
    except (KeyError, OSError, ValueError):
        return False


class Tail:
    def __init__(self, conn, path, kind, cfg):
        self.c, self.path, self.kind = conn, path, kind
        self.batch = cfg["batch_lines"]
        self.max_read = cfg["max_read_bytes"]
        self.cfg = cfg
        self.f = None
        self.inode = self.head = None
        self.offset, self.mark = 0, b""
        self.total = self.errors = 0
        self.last_event_ts = None
        self.last_ingest_at = None
        self.state = "waiting"
        self.missed = []             # 지금 파일보다 먼저 읽을 회전된 파일들 [(경로, 시작 위치)]
        self.again = {}              # 그 가운데 이미 읽었을지도 모르는 파일 {경로(.gz 없이): 깨진 줄의 기록을 찾아볼 시각}
        self.old, self.old_buf = None, b""  # 읽고 있는 회전된 파일과, 아직 줄이 끝나지 않은 꼬리
        self.finished = False        # 실행 중 회전에서 이전 파일을 끝까지 읽었다
        r = self.c.execute("SELECT total, errors, last_ingest_at, last_event_ts FROM ingest_status WHERE path=?", (path,)).fetchone()
        if r:
            self.total, self.errors, self.last_ingest_at, self.last_event_ts = r

    # ---- 열기·회전 처리 -------------------------------------------------
    def _open(self):
        try:
            f = open(self.path, "rb")
        except OSError as e:
            self.state = f"cannot open: {e.strerror}"
            return False
        try:
            st, head = os.fstat(f.fileno()), head_hash_of(f)
            ck = self.c.execute("SELECT inode, offset, head_hash, updated FROM checkpoints WHERE path=?", (self.path,)).fetchone()
            offset, missed = 0, []
            if ck:
                if st.st_size >= ck["offset"] and self._is_read(ck, st.st_ino, head, f):
                    offset = ck["offset"]
                else:
                    missed = self._missed_files(ck, st.st_ino, head, f)  # 중단된 동안 회전됨 → 그 사이의 파일부터
            else:
                self._save_checkpoint(st.st_ino, 0, None)      # 아직 빈 파일이라도 '여기부터 본다'고 적는다: 첫 줄이 쓰인 뒤 읽기 전에 날이 바뀌어도 찾아 읽는다
        except BaseException:
            f.close()
            raise
        self.f, self.inode, self.head, self.offset, self.missed = f, st.st_ino, head, offset, missed
        self.mark = os.pread(f.fileno(), min(MARK, offset), max(0, offset - MARK))
        self.state, self.finished = "ok", False
        return True

    def _rotated_files(self):
        """날짜 폴더의 회전 파일을 오래된 것부터. 압축하는 동안에는 .json과 쓰다 만 .gz가 함께 있으므로 .json을 고른다."""
        found = {}
        for p in glob.glob(os.path.join(os.path.dirname(self.path), "[0-9]*", "*", "*.json*")):
            m = ROTATED.search(p)
            if m and m[2] in MONTHS:
                key = (int(m[1]), MONTHS.index(m[2]), int(m[3]), int(m[4] or 0))
                if key not in found or not p.endswith(".gz"):
                    found[key] = p
        return [found[k] for k in sorted(found)]

    def _is_read(self, ck, inode, head, f):
        """체크포인트가 가리키는 파일인가. 맞으면 True, 아니면 False, 내용만으로 알아볼 수 없으면 None.
        보통은 첫 줄로 안다(시각과 번호가 들어 있다). 첫머리가 똑같은 덩어리이거나 끝나지 않은 줄 하나뿐이면 마지막으로 읽은 자리의 바로 앞까지 견준다.
        inode는 지운 파일의 번호가 새 파일에 다시 쓰이므로 다른 것이 없을 때만 본다. 한 줄도 읽지 않은 체크포인트는 아무 파일도 가리키지 않는다: 그 시각 뒤에 쓰인 파일을 모두 읽는다."""
        if not ck["head_hash"] and not ck["offset"] or ck["head_hash"] and ck["head_hash"] != head:
            return False
        if ck["head_hash"]:
            f.seek(0)
            if not blank(f.read(HEAD_MAX).partition(b"\n")[0]):
                return True
        r = self.c.execute("SELECT value FROM meta WHERE key=?", (f"tail:{self.path}",)).fetchone()
        at, _, tail = (r[0] if r else "").rpartition("|")
        if tail and at == f"{ck['offset']}|{ck['head_hash']}":      # 아니면 이것을 모르는 예전 판이 그 뒤로 읽었다
            n = int(tail.split(":")[0])
            try:
                f.seek(ck["offset"] - n)
                got = f.read(n)
            except UNREADABLE:
                got = b""
            if len(got) == n and tail_of(got) != tail:
                return False
            if len(got) == n and not blank(got):
                return True
        return None if ck["head_hash"] else ck["inode"] == inode

    def _missed_files(self, ck, live_inode, live_head, live):
        """체크포인트가 가리키는 파일의 남은 부분과 그 뒤의 파일들. 오늘 파일은 날짜 폴더에도 하드링크로 있으므로 뺀다."""
        files, start, unreadable, sure = [], None, [], False
        second = (ck["updated"] or 0) // 1000 * 1000
        updated = second - 1000      # 커널은 파일의 시각을 몇 ms 늦게 적는다: 초가 바뀔 때 쓰인 줄은 체크포인트보다 앞선 것으로 보인다
        maybe = self._is_read(ck, live_inode, live_head, live) is None      # 알아볼 수 없는 후보가 있다: 처음부터 다 읽는다. 이미 저장한 로그는 번호로 걸러진다
        for p in map(self._present, self._rotated_files()):
            try:
                st = os.stat(p)
                if st.st_ino == live_inode:
                    continue
                if not sure:
                    with self._opener(p) as f:
                        head = head_hash_of(f)
                        if live_head and head == live_head and prefix_of(f, live):
                            continue
                        same = self._is_read(ck, st.st_ino, head, f)
                    if same:
                        files, start, sure = [], ck["offset"], True   # 이보다 오래된 파일은 이미 읽었다
                    elif same is None and start is None and st.st_mtime * 1000 >= updated - 86400_000:
                        files, start = [x for x in files if x[1] * 1000 >= updated], 0      # 그 앞이라도 체크포인트 뒤에 쓰인 것은 읽지 않은 것이다
                files.append((p, st.st_mtime))
            except UNREADABLE as e:
                log.warning("rotated candidate %s: %s", p, e)
                unreadable.append(os.path.basename(p))
                if start is not None:
                    files.append((p, 0))  # 그 뒤의 파일이면 읽을 차례에 오류로 남는다
        if start is None:
            if not maybe and not self.finished and (ck["offset"] > 0 or ck["head_hash"]):
                self._error(ck["offset"], "rotated file not found; events after checkpoint may be lost"
                            + (f" (unreadable: {', '.join(unreadable[-3:])})" if unreadable else ""), "")
            files = [(p, mtime) for p, mtime in files if mtime * 1000 >= updated]  # 찾지 못해도 그 뒤에 쓰인 파일은 읽는다
        # 이미 읽었을지도 모르는 파일: 체크포인트와 같은 때에 끝났거나, 알아볼 수 없는 것. 로그는 번호로 걸러지지만 깨진 줄에는 번호가 없다. 파일 하나에는 하루 치가 들어 있다
        self.again = {} if sure else {p.removesuffix(".gz"): int(mtime * 1000) - 86400_000 for p, mtime in files if start == 0 or int(mtime) * 1000 <= second}
        if maybe and not sure:
            self.again[self.path] = updated - 86400_000
        return [(p, (start or 0) if i == 0 else 0) for i, (p, _) in enumerate(files)]

    @staticmethod
    def _present(p):
        """목록을 만든 뒤 Wazuh가 압축했으면 .json 대신 .gz(다 쓴 뒤에 .json을 지운다)."""
        return p if p.endswith(".gz") or os.path.exists(p) or not os.path.exists(p + ".gz") else p + ".gz"

    @staticmethod
    def _opener(p):
        return gzip.open(p, "rb") if p.endswith(".gz") else open(p, "rb")

    def _poll_missed(self):
        """회전된 파일을 한 주기 분량만 읽는다. 며칠 치가 밀려 있어도 다른 로그와 상태 기록이 멈추지 않는다."""
        path, offset = self.missed[0]
        if self.old is None:
            path = self._present(path)
        before, end, bad = self.total, False, None
        try:
            if self.old is None:
                f = self._opener(path)
                try:
                    self.old_id = (os.fstat(f.fileno()).st_ino, head_hash_of(f))
                    f.seek(offset)
                    if (f.tell() if path.endswith(".gz") else os.fstat(f.fileno()).st_size) < offset:      # 회전되기 전에 잘렸다
                        self._error(offset, "file truncated or rewritten; reading again from 0, lines written before that may be lost", "")
                        offset = 0
                        f.seek(0)
                except BaseException:
                    f.close()
                    raise
                self.old, self.old_buf = f, b""
            while len(self.old_buf) < self.max_read or b"\n" not in self.old_buf and len(self.old_buf) < MAX_LINE:
                more = self.old.read(min(READ_STEP, self.max_read))
                if not more:
                    end = True
                    break
                self.old_buf += more
        except UNREADABLE as e:
            end, bad = True, e
        if self.old_buf:
            endless = len(self.old_buf) >= MAX_LINE and b"\n" not in self.old_buf
            if endless:
                self._error(offset, f"line longer than {MAX_LINE >> 20} MiB skipped ({len(self.old_buf)} bytes)", "")
                self._save_checkpoint(self.old_id[0], offset + len(self.old_buf), self.old_id[1], self.old_buf[-MARK:])
            new = offset + len(self.old_buf) if endless else self._ingest_chunk(self.old_buf, offset, self.old_id[1], final=end and not bad, inode=self.old_id[0],
                                                                               again=self.again.get(path.removesuffix(".gz")))
            self.old_buf = self.old_buf[new - offset:]
            offset = new
            self.missed[0] = (path, offset)
        if bad:
            self._error(offset, f"rotated file unreadable, rest skipped: {os.path.basename(path)}: {type(bad).__name__}: {bad}"[:300], "")
        if end:
            log.info("read rotated %s up to offset %d", path, offset)
            if self.old:
                self.old.close()
            self.old, self.old_buf = None, b""
            self.missed.pop(0)   # 체크포인트는 다 읽은 이 파일에 둔다: 새 파일의 첫 줄을 읽기 전에 꺼진 채 하루가 지나도 다음 날부터 이어 읽는다
        return self.total - before

    def _save_checkpoint(self, inode, offset, head, tail=b""):
        self.c.execute("INSERT OR REPLACE INTO checkpoints VALUES (?,?,?,?,?)", (self.path, inode, offset, head, db.now_ms()))
        self.c.execute("INSERT OR REPLACE INTO meta VALUES (?,?)", (f"tail:{self.path}", f"{offset}|{head}|{tail_of(tail)}" if tail else ""))

    # ---- 읽기·반입 -------------------------------------------------------
    def poll(self):
        """한 주기 처리. 반환: 반입한 줄 수."""
        if not self.f and not self._open():
            return 0
        if self.missed:
            return self._poll_missed()
        want, back = self.max_read, len(self.mark)
        # A skipped oversized line can leave exactly the same NUL tail after
        # copytruncate. Verify its first line as well, without buffered seeks.
        ambiguous = back and blank(self.mark)
        while True:
            # 읽은 자리는 줄을 읽은 뒤에 견준다: 먼저 견주면 그 사이에 잘린 것을 모른다. 한 번에 읽어 나누지 않는 것은 8 MB를 한 벌 더 두지 않으려는 것이다
            data = os.pread(self.f.fileno(), want, self.offset)      # f.read()는 버퍼에 남은 잘리기 전의 내용을 돌려줄 수 있다
            if (os.pread(self.f.fileno(), back, self.offset - back) != self.mark or
                    ambiguous and self.head and head_hash_bytes(os.pread(self.f.fileno(), HEAD_MAX, 0)) != self.head):      # 같은 파일(inode)인데 읽은 자리의 내용이 다르다: 잘렸거나(copytruncate) 새로 쓰였다
                self._error(self.offset, "file truncated or rewritten; reading again from 0, lines written before that may be lost", "")
                self.offset, self.mark, self.head = 0, b"", None
                old, self.f = self.f, open(os.dup(self.f.fileno()), "rb")      # 버퍼를 버린다: 그대로 두면 첫 줄(파일의 정체)을 잘리기 전의 것으로 읽는다
                old.close()
                return 0
            if b"\n" in data or len(data) < want or want >= MAX_LINE:
                break
            want = min(want * 2, MAX_LINE)  # max_read보다 긴 한 줄: 줄 끝이 보일 때까지만 확장
        before, start = self.total, self.offset
        if start == 0:
            # While draining older files, the new file may have been rewritten
            # without changing inode. Bind the UID to the bytes we actually read.
            self.head = head_hash_bytes(data)
        if len(data) >= MAX_LINE and b"\n" not in data:
            self._skip(len(data))
        elif data:
            if self.head is None and start:
                self.head = head_hash_bytes(os.pread(self.f.fileno(), HEAD_MAX, 0))
            try:
                self.offset = self._ingest_chunk(data, self.offset, self.head, again=self.again.get(self.path))
            finally:      # 도중에 DB 오류가 나도 저장된 데까지는 나아갔다
                self.mark = (self.mark + data[max(0, self.offset - start - MARK):self.offset - start])[-MARK:]
        if self.offset == start:  # 진전 없음(빈 읽기, 또는 개행 없는 꼬리뿐): 회전됐는지 확인
            self._check_rotation()
        return self.total - before

    def _skip(self, n):
        self._error(self.offset, f"line longer than {MAX_LINE >> 20} MiB skipped ({n} bytes)", "")
        self.offset += n
        self.mark = os.pread(self.f.fileno(), min(MARK, self.offset), max(0, self.offset - MARK))
        self._save_checkpoint(self.inode, self.offset, self.head, self.mark)

    def _check_rotation(self):
        try:
            st = os.stat(self.path)
        except OSError:
            st = None
        size = os.fstat(self.f.fileno()).st_size
        if st and st.st_ino == self.inode:      # 잘린 것은 poll이 읽은 자리를 견줘 알아챈다
            return
        # inode 변경 = 회전. 이전 fd에 남은 것(개행 없는 마지막 줄 포함)을 끝까지 읽고 새 파일로.
        if size > self.offset:
            self.offset = self._ingest_chunk(os.pread(self.f.fileno(), size - self.offset, self.offset), self.offset, self.head, final=True)
        log.info("rotation detected on %s (inode %s), reopening", self.path, self.inode)
        self.f.close()
        self.f, self.finished = None, True  # 체크포인트는 다 읽은 이전 파일을 가리킨다: 다시 열 때 그 뒤로 지나간 파일이 있으면 그것부터 읽는다

    def _ingest_chunk(self, data, base, file_id, final=False, inode=None, again=None):
        """data의 완성된 줄을 batch 단위 트랜잭션으로 반입하고 새 offset을 돌려준다. inode를 주면 회전된 파일이다(지금 파일의 위치는 그대로).
        again을 주면 이미 읽었을지도 모르는 파일이다: 그 시각 뒤에 같은 자리의 같은 깨진 줄을 적었으면 또 적지 않는다."""
        end = len(data) if final else data.rfind(b"\n") + 1  # 개행 없는 꼬리는 다음 주기에
        pos = 0
        while pos < end:
            rows, errs, n, start, inserted = [], [], 0, pos, 0
            now = db.now_ms()
            test_ok = loadtest_active(self.cfg, now)
            while pos < end and n < self.batch:
                nl = data.find(b"\n", pos, end)
                nxt = end if nl < 0 else nl + 1
                raw = data[pos:nl if nl >= 0 else end]
                if raw.strip():
                    try:
                        rows.append(normalize(raw.decode("utf-8", "replace"), self.kind, file_id, base + pos, now, test_ok))
                    except (ValueError, TypeError, AttributeError, RecursionError) as e:  # 손상 줄: 원문 보존 후 계속
                        errs.append((now, self.path, base + pos, str(e)[:300], raw.decode("utf-8", "replace")[:20000]))
                    n += 1
                pos = nxt
            if errs and again is not None:
                said = {(r[0], r[1]) for r in self.c.execute("SELECT offset, line FROM ingest_errors WHERE line!='' AND ts>=? AND path=? AND offset BETWEEN ? AND ?",
                                                             (again, self.path, errs[0][2], errs[-1][2]))}
                errs = [e for e in errs if (e[2], e[4]) not in said]
            before = self.total, self.errors, self.last_event_ts, self.last_ingest_at
            self.c.execute("BEGIN IMMEDIATE")
            try:
                inserted = self.c.executemany(INSERT_SQL, rows).rowcount if rows else 0
                if inserted < len(rows):
                    inserted += self._same_id_other_line(rows)
                if inserted:
                    maskcheck.new_rows(self.c)
                if errs:
                    self.c.executemany("INSERT INTO ingest_errors(ts,path,offset,error,line) VALUES (?,?,?,?,?)", errs)
                self.total += inserted
                self.errors += len(errs)
                if inserted:
                    # 마지막 줄이 재반입이면 이번 트랜잭션에서 실제 추가한 마지막 행을 쓴다.
                    self.last_event_ts = rows[-1][2] if inserted == len(rows) else self.c.execute(
                        "SELECT ts FROM events ORDER BY id DESC LIMIT 1").fetchone()[0]
                    self.last_ingest_at = now
                self._save_checkpoint(inode or self.inode, base + pos, file_id, data[max(0, pos - MARK):pos])
                self._status_row(lag=None)
                self.c.execute("COMMIT")
                if inode is None:
                    self.offset = base + pos
            except BaseException:
                self.total, self.errors, self.last_event_ts, self.last_ingest_at = before
                db.rollback(self.c)
                raise
            if pos == start:
                break
        return base + pos

    def _same_id_other_line(self, rows):
        """번호가 같아 들어가지 않은 줄 가운데 내용이 다른 것을 넣는다. Wazuh의 경보 번호는 '초.alerts.log의 위치'라서 그 파일을 끄거나 돌리면 겹친다.
        똑같은 줄은 다시 읽은 것이므로 넣지 않는다."""
        extra = []
        for r in rows:
            have = self.c.execute("SELECT raw FROM events WHERE uid=?", (r[0],)).fetchone()
            if have and have[0] != r[-1]:
                extra.append((f"{r[0]}~{hashlib.sha256(r[-1].encode()).hexdigest()[:12]}", *r[1:]))
        return self.c.executemany(INSERT_SQL, extra).rowcount if extra else 0

    # ---- 상태 노출 -------------------------------------------------------
    def _error(self, offset, msg, line):
        self.errors += 1
        self.c.execute("INSERT INTO ingest_errors(ts,path,offset,error,line) VALUES (?,?,?,?,?)",
                       (db.now_ms(), self.path, offset, msg, line))
        log.warning("%s @%s: %s", self.path, offset, msg)

    def _status_row(self, lag, eps=None):
        self.c.execute(
            "INSERT INTO ingest_status(path,kind,state,last_ingest_at,last_event_ts,lag_bytes,eps,total,errors,updated)"
            " VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT(path) DO UPDATE SET state=excluded.state,"
            " last_ingest_at=excluded.last_ingest_at, last_event_ts=excluded.last_event_ts,"
            " lag_bytes=coalesce(excluded.lag_bytes, lag_bytes), eps=coalesce(excluded.eps, eps),"
            " total=excluded.total, errors=excluded.errors, updated=excluded.updated",
            (self.path, self.kind, self.state, self.last_ingest_at, self.last_event_ts, lag, eps,
             self.total, self.errors, db.now_ms()))

    def _commit_status(self, eps=None):
        lag = 0
        if self.f:
            try:
                lag = max(0, os.fstat(self.f.fileno()).st_size - self.offset)
                for p, offset in self.missed:  # 압축된 파일은 압축된 크기로 센다(풀어 봐야 아는 값을 지어내지 않는다)
                    lag += os.path.getsize(p) if p.endswith(".gz") else max(0, os.path.getsize(p) - offset)
            except OSError:
                pass
        self._status_row(lag, eps)


def retention(c, soc_db_path, cfg):
    """보존 삭제: 시간 범위 배치 DELETE(트리거가 FTS 동기화) → incremental_vacuum → WAL TRUNCATE."""
    days = dict(cfg["retention"])
    try:  # UI에서 바꾼 값이 있으면 우선 (soc.db는 읽기 전용으로만 연다)
        s = sqlite3.connect(f"file:{soc_db_path}?mode=ro", uri=True, timeout=5)
        row = s.execute("SELECT value FROM settings WHERE key='retention'").fetchone()
        s.close()
        if row:
            days.update({k: int(v) for k, v in dict(json.loads(row[0])).items() if k in days})
    except (sqlite3.Error, ValueError, TypeError) as e:
        log.warning("retention setting ignored, using %s: %s", days, e)
    deleted = 0
    for kind, key in (("event", "event_days"), ("alert", "alert_days")):
        cutoff = db.now_ms() - int(days[key]) * 86400_000
        while True:
            cur = c.execute("DELETE FROM events WHERE id IN (SELECT id FROM events WHERE kind=? AND ts<? LIMIT 2000)",
                            (kind, cutoff))
            deleted += cur.rowcount
            if cur.rowcount < 2000:
                break
            time.sleep(0.05)  # 검색 응답 지연을 줄이기 위해 배치 사이에 양보
    maskcheck.after_retention(c)
    c.execute("DELETE FROM ingest_errors WHERE ts<?", (db.now_ms() - 30 * 86400_000,))
    c.execute("DELETE FROM source_hours WHERE hour<?", (db.now_ms() // 3600_000 - db.SOURCE_HOURS_DAYS * 24,))
    if deleted and min(int(days[k]) for k in ("event_days", "alert_days")) < 1:  # 화면이 세는 24시간 안의 로그까지 지웠다(soc.yaml에만 적을 수 있는 값)
        c.execute("BEGIN IMMEDIATE")
        try:
            db.recount_source_hours(c)
            c.execute("COMMIT")
        except BaseException:
            db.rollback(c)
            raise
    if deleted:
        c.execute("PRAGMA incremental_vacuum(20000)").fetchall()
        c.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
        log.info("retention deleted %d rows (%s)", deleted, days)
    return deleted


def status_due(elapsed, idle):
    return elapsed >= (IDLE_STATUS_SECONDS if idle else STATUS_SECONDS)


def run(cfg=None, once=False):
    cfg = cfg or config.load()
    icfg = {**cfg["ingest"], "loadtest_flag": os.path.join(cfg["data_dir"], "loadtest.until")}
    os.makedirs(cfg["data_dir"], exist_ok=True)
    c = db.init_events(cfg["events_db"], icfg["fts_tokenizer"])
    logs = cfg["wazuh"]["logs_dir"]
    tails = [Tail(c, os.path.join(logs, "alerts", "alerts.json"), "alert", icfg),
             Tail(c, os.path.join(logs, "archives", "archives.json"), "event", icfg)]
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))
    last_status = last_ret = time.monotonic()
    next_hours = 0
    counts = [0] * len(tails)
    log.info("ingest started: %s", [t.path for t in tails])
    while not stop:
        n = 0
        for i, t in enumerate(tails):
            try:
                got = t.poll()
            except sqlite3.OperationalError as e:  # 잠금 등 일시 오류: 체크포인트부터 다시
                log.error("%s: %s", t.path, e)
                got = 0
            counts[i] += got
            n += got
        now = time.monotonic()
        try:
            if status_due(now - last_status, idle=not any(counts)):
                c.execute("BEGIN IMMEDIATE")  # 두 줄을 한 번에 기록
                try:
                    for i, t in enumerate(tails):
                        t._commit_status(eps=round(counts[i] / (now - last_status), 1))
                    c.execute("COMMIT")
                except BaseException:
                    db.rollback(c)
                    raise
                counts = [0] * len(tails)
                last_status = now
            if now - last_ret >= 600:
                last_ret = now
                retention(c, cfg["soc_db"], cfg)
        except sqlite3.OperationalError as e:  # 잠금·디스크 가득 참: 반입기를 죽이지 않고 다음 주기에 다시
            log.error("housekeeping: %s", e)
        left = 0
        if n == 0 and not once:   # 한가할 때만: 업데이트 전에 반입한 줄에 가릴 것이 있는지 조금씩 확인한다
            try:
                left = maskcheck.backfill(c) or maskcheck.fill_shown(c)
                if maskcheck.pending(c):      # 예전 판으로 되돌렸다 온 동안 쌓인, 확인하지 않은 줄
                    c.execute("BEGIN IMMEDIATE")
                    try:
                        left += maskcheck.new_rows(c)
                        c.execute("COMMIT")
                    except BaseException:
                        db.rollback(c)
                        raise
            except sqlite3.OperationalError as e:
                log.error("mask check: %s", e)
        if now >= next_hours and (n == 0 or now - last_status < 0.1):
            try:
                if once and n == 0:
                    while alert_hours.fill(c, db.now_ms()):
                        pass
                elif not once and not left:
                    left = alert_hours.fill(c, db.now_ms(), 1 if n else 12)
                    if not left:
                        next_hours = now + 30
            except sqlite3.OperationalError as e:
                log.error("alert hours: %s", e)
        if once:
            if n == 0:
                break
        elif n == 0:
            time.sleep(min(icfg["poll_seconds"], 0.2) if left else icfg["poll_seconds"])
    try:
        for t in tails:
            t._commit_status(eps=0)
    except sqlite3.OperationalError as e:
        log.error("final status: %s", e)
    c.close()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    run()
