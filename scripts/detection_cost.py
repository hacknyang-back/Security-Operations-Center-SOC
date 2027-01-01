"""python -m scripts.detection_cost. Measure active rule evaluation and commits in isolated DBs."""
import json
import statistics
import tempfile
import time
from pathlib import Path

from soc import db, detection, store
from soc.normalize import INSERT_SQL, normalize


def trial(count):
    with tempfile.TemporaryDirectory() as root:
        path = str(Path(root, 'events.db'))
        ev = db.init_events(path)
        c = db.open_soc(str(Path(root, 'soc.db')), path)
        try:
            ev.execute('BEGIN')
            for i in range(2000):
                alert = dict(timestamp='2027-01-01T00:00:00+0000', id=f'cost.{i}',
                             rule=dict(id='5710' if i % 4 == 0 else '5716', level=5))
                ev.execute(INSERT_SQL, normalize(json.dumps(alert), 'alert', 'fixture', i, 0))
            ev.execute('COMMIT')
            for i in range(count):
                detection.activate(c, detection.DEFAULT.replace('SSH review', f'R{i}'), 'lab', 0)
            rows = store.alerts_after(c, 0)
            start = time.perf_counter()
            detection.apply(c, rows)
            elapsed = time.perf_counter()-start
            assert c.execute('SELECT count(*) FROM detection_matches').fetchone()[0] == 500*count
            return round(elapsed*1000, 2)
        finally:
            ev.close()
            c.close()


if __name__ == '__main__':
    for count in (0, 1, 4, 16):
        times = [trial(count) for _ in range(5)]
        print(count, 'rules, 2000 alerts, 25% hits, ms', times, 'median', statistics.median(times))
