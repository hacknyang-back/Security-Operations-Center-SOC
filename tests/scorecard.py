#!/usr/bin/env python3
"""정답을 먼저 적은 이야기 수천 개로 채점한다(stories.py). 우리 코드의 몫만 잰다. 만들어 낸 경보이므로 Wazuh의 탐지율이 아니다.

  .venv/bin/python tests/scorecard.py --n 3000 --json 결과.json                 # 지금 코드
  .venv/bin/python tests/scorecard.py --n 3000 --tree /tmp/old --json 옛.json    # 다른 판을 같은 이야기로
  .venv/bin/python tests/scorecard.py --seed 1234                               # 이야기 하나를 자세히
  .venv/bin/python tests/scorecard.py --table 옛.json 새.json                    # 표로 견주기"""
import argparse
import collections
import json
import logging
import multiprocessing
import os
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
NOW = 1_798_000_000_000      # 이야기의 '지금'. 고정해야 같은 번호가 언제나 같은 이야기다


def one(seed):
    import stories
    folder = tempfile.mkdtemp(prefix="hnsoc-story-", dir="/dev/shm" if os.access("/dev/shm", os.W_OK) else None)
    try:
        s = stories.make(seed, NOW)
        return seed, stories.run(s, folder), None
    except Exception as e:      # 이야기 하나가 제품을 멈추게 했다: 그것도 점수다
        import traceback
        return seed, None, f"{type(e).__name__}: {e}\n{traceback.format_exc()[-1500:]}"
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def setup(tree):
    sys.path[:0] = [tree, HERE]
    logging.disable(logging.CRITICAL)
    # 제품이 보는 '지금'도 이야기의 지금으로 맞춘다: 24시간 집계처럼 지금을 기준으로 하는 값이 돌리는 날에 따라 달라지지 않게
    import time as t
    start, real = t.time(), t.time
    t.time = lambda: NOW / 1000 + (real() - start)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--n", type=int, default=300)
    ap.add_argument("--first", type=int, default=0)
    ap.add_argument("--seed", type=int)
    ap.add_argument("--tree", default=os.path.dirname(HERE))
    ap.add_argument("--workers", type=int, default=os.cpu_count())
    ap.add_argument("--json")
    ap.add_argument("--table", nargs="+")
    a = ap.parse_args()
    if a.table:
        return table([json.load(open(p)) for p in a.table])
    tree = os.path.abspath(a.tree)
    if a.seed is not None:
        setup(tree)
        _, got, err = one(a.seed)
        print(err or json.dumps({"n": {k: v for k, v in got["n"].items() if v}, "wrong": got["wrong"][:40], "traits": sorted(got["traits"])}, ensure_ascii=False, indent=1))
        return
    t0, total, crashed, examples = time.time(), {k: collections.Counter() for k in ("n", "kinds", "traits", "false")}, [], collections.defaultdict(list)
    with multiprocessing.get_context("spawn").Pool(a.workers, setup, (tree,)) as pool:
        for seed, got, err in pool.imap_unordered(one, range(a.first, a.first + a.n), chunksize=8):
            if err:
                crashed.append((seed, err))
                continue
            for k in ("n", "kinds", "traits", "false"):
                total[k].update(got[k])
            for w in got["wrong"]:
                key = w[0] if w[0] != "잘못 울림" else "잘못 울림 " + w[1].split()[0]
                if len(examples[key]) < 5 and seed not in examples[key]:
                    examples[key].append(seed)
    version = next(line.split('"')[1] for line in open(f"{tree}/soc/config.py") if line.startswith("VERSION"))
    out = {"version": version, "stories": a.n, "first": a.first, "seconds": round(time.time() - t0), "crashed": sorted(crashed)[:10], "crashed_n": len(crashed), "n": dict(sorted(total["n"].items())),
           "kinds": {k: {b: n for (x, b), n in sorted(total["kinds"].items()) if x == k} for k in sorted({k for k, _ in total["kinds"]})}, "traits": dict(total["traits"].most_common()), "false": dict(total["false"].most_common()), "examples": examples}
    text = json.dumps(out, ensure_ascii=False, indent=1)
    if a.json:
        os.makedirs(os.path.dirname(os.path.abspath(a.json)), exist_ok=True)
        open(a.json, "w").write(text + "\n")
    print(text)


ROWS = [("보낸 줄", None), ("잃은 줄", "보낸 줄"), ("겹친 줄", "보낸 줄"), ("깨진 줄", None), ("기록된 깨진 줄", "깨진 줄"), ("칸", None), ("틀린 칸", "칸"), ("공격", None), ("놓친 공격", "공격"), ("잘못 울린 사건", None), ("그 가운데 가를 수 없는 것", None),
        ("더 쪼갠 사건", None), ("섞인 사건", None), ("공격의 경보", None), ("사건에 빠진 경보", "공격의 경보"), ("남의 증거", None), ("딸린 줄", None), ("못 찾은 딸린 줄", "딸린 줄"), ("붙인 관련 로그", None), ("상관없는 관련 로그", None),
        ("검색", None), ("틀린 검색", "검색"), ("점수", None), ("틀린 점수", "점수")]


def table(runs):
    print("| | " + " | ".join(f"{r['version']} ({r['stories']:,}개)" for r in runs) + " |\n|" + "---|" * (len(runs) + 1))
    for k, _ in ROWS:
        print(f"| {k} | " + " | ".join(f"{r['n'].get(k, 0):,}" for r in runs) + " |")
    print("| 멈춘 이야기 | " + " | ".join(str(r["crashed_n"]) for r in runs) + " |\n")
    print("| 공격의 종류 (공격 수 / 놓침 / 쪼갬 / 증거가 빠짐) | " + " | ".join(r["version"] for r in runs) + " |\n|" + "---|" * (len(runs) + 1))
    for k in sorted({k for r in runs for k in r["kinds"]}):
        print(f"| {k} | " + " | ".join(" / ".join(str(r["kinds"].get(k, {}).get(x, 0)) for x in ("공격", "놓침", "쪼갬", "증거가 빠짐")) for r in runs) + " |")
    print("\n| 잘못 울린 이야기 | " + " | ".join(r["version"] for r in runs) + " |\n|" + "---|" * (len(runs) + 1))
    for k in sorted({k for r in runs for k in r["false"]}, key=lambda k: -max(r["false"].get(k, 0) for r in runs)):
        print(f"| {k} | " + " | ".join(str(r["false"].get(k, 0)) for r in runs) + " |")


if __name__ == "__main__":
    main()
