"""설치와 업데이트 때 hnsoc 권한으로만 실행한다. 데이터 파일의 그룹 읽기 권한을 제거한다."""
import os
import stat
import sys
from pathlib import Path


def restrict(data):
    for name in ("soc.db", "events.db"):
        for suffix in ("", "-wal", "-shm", "-journal"):
            path = data / (name + suffix)
            try:
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            except FileNotFoundError:
                continue
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid():
                    raise ValueError(f"DB 파일 종류·연결·소유자를 확인하세요: {path.name}")
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)


if __name__ == "__main__":
    restrict(Path(sys.argv[1]))
