"""한 경로의 정상 신호가 다른 경로의 장애를 숨기지 않는지 확인한다."""
from types import SimpleNamespace

from soc import db


def test_lab_requires_both_current_paths(monkeypatch):
    from soc.routes import system
    from soc import ai
    monkeypatch.setattr(ai,'settings',lambda c: {'provider':'none'})
    monkeypatch.setitem(system.state,'wazuh',None)
    now = db.now_ms()
    paths = [dict(kind='alert', state='ok', updated=now, last_ingest_at=now, lag_bytes=0)]
    monkeypatch.setattr(system.store, 'ingest_status',lambda c:paths)
    assert not system.lab_checks(None)['ingest'][0]
    paths.append(dict(paths[0],kind='event',updated=now-60000))
    assert not system.lab_checks(None)['ingest'][0]
    paths[-1].update(updated=now)
    assert system.lab_checks(None)['ingest'][0]


def test_live_failed_reader_has_no_zero_delay(monkeypatch):
    from soc.routes import ops
    now = db.now_ms()
    monkeypatch.setattr(ops.store,'ingest_status',lambda c:[dict(state='error',lag_bytes=0,updated=now,last_event_ts=None)])
    monkeypatch.setattr(ops.store,'live',lambda *a:([],0))
    monkeypatch.setattr(ops,'topbar_health',lambda *a,**k:{'ingest':'warn'})
    ctx = SimpleNamespace(request=SimpleNamespace(query_params={'after':'1'}),db=None,can=lambda p:True)
    assert ops.api_live(ctx)['lag_s'] is None


def test_one_unknown_node_is_not_all_clear():
    from soc.routes.ops import collection_anomalies
    w = SimpleNamespace(status='ok',agents=[dict(id='001',name='A',status='active'),dict(id='002',name='B',status='unknown')])
    result=collection_anomalies(w,[dict(agent_id='001',n1h=1)],[],None,'ok')
    assert any('B' in row[1] and '확인 불가' in row[1] for row in result)


def test_live_does_not_use_healthy_stream_to_time_queued_stream(monkeypatch):
    from soc.routes import ops
    now = db.now_ms()
    slow = dict(state='ok', lag_bytes=500, updated=now, last_event_ts=now-70000, last_ingest_at=now)
    current = dict(slow, lag_bytes=0, last_event_ts=now)
    monkeypatch.setattr(ops.store, 'ingest_status', lambda c: [slow, current])
    monkeypatch.setattr(ops.store, 'live', lambda *a: ([], 0))
    monkeypatch.setattr(ops, 'now_ms', lambda: now)
    ctx = SimpleNamespace(request=SimpleNamespace(query_params={'after':'1'}), db=None, can=lambda p:True)
    assert ops.api_live(ctx)['lag_s'] == 70
    slow['last_event_ts'] = None
    assert ops.api_live(ctx)['lag_s'] is None
    slow.update(lag_bytes=0, last_ingest_at=None)
    current.update(last_ingest_at=None)
    assert ops.api_live(ctx)['lag_s'] is None


def test_lab_stale_receipt_is_not_ready(monkeypatch):
    from soc.routes import system
    from soc import ai
    monkeypatch.setattr(ai, 'settings', lambda c: {'provider':'none'})
    monkeypatch.setitem(system.state, 'wazuh', None)
    now = db.now_ms()
    paths = [dict(kind=k, state='ok', updated=now, last_ingest_at=now-7200000)
             for k in ('alert', 'event')]
    monkeypatch.setattr(system.store, 'ingest_status', lambda c: paths)
    assert not system.lab_checks(None)['ingest'][0]
