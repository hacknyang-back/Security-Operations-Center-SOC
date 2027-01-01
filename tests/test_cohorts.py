"""Synthetic labels independent of the story generator."""
import pytest

from soc import correlate
from tests.test_related import ADDR, FAIL, OK, LOGIN, broken_into, lab


def groups(c, attached):
    correlate.run_once(c)
    return {r[1]: set(attached(r[0])) for r in c.execute('SELECT id,corr_rule FROM incidents')}


def test_competing_origins(lab):
    c, log, enrich, attached = lab
    broken_into(log, user='ops')
    log('001', 12, ['rootcheck'], rule='510', user=None, level=12)
    hop = log('002', 13, OK, ip=ADDR['001'], user='ops', **LOGIN)
    g = groups(c, attached)
    assert hop in g['auth_fail_then_success']
    assert hop not in g['high_severity']
    high = c.execute("SELECT id FROM incidents WHERE corr_rule='high_severity'").fetchone()[0]
    enrich(high)
    assert hop not in attached(high)


def test_long_simple_path_and_cycle(lab, monkeypatch):
    c, log, _, attached = lab
    broken_into(log)
    for n in range(5, 8):
        monkeypatch.setitem(ADDR, f'00{n}', f'10.0.0.{n}')
    chain = []
    for n in range(1, 6):
        chain.append(log(f'00{n+1}', 11+22*n, OK, ip=ADDR[f'00{n}'], **LOGIN))
        correlate.run_once(c)
    cycle = log('002', 125, OK, ip=ADDR['006'], **LOGIN)
    change = log('007', 126, OK, ip=ADDR['006'], user='other', **LOGIN)
    saved = groups(c, attached)['auth_fail_then_success']
    assert set(chain) <= saved
    assert saved.isdisjoint([cycle, change])


def test_distinct_source_and_single_origin(lab):
    c, log, _, attached = lab
    one = {log('001', m, FAIL, ip='192.0.2.17') for m in [0, .5, 1]}
    spread = {log('001', 2+i/10, FAIL, ip=f'192.0.2.{i+30}') for i in range(14)}
    one.add(log('001', 6, OK, ip='192.0.2.17', **LOGIN))
    assert groups(c, attached) == {'auth_many_sources':spread, 'auth_fail_then_success':one}


@pytest.mark.parametrize('reverse', [False, True])
def test_slow_distributed_and_burst(lab, reverse):
    c, log, _, attached = lab
    times = [0,9,21,31,44,52,60,71,86,97,106,119,130,142,156,175,182,196]
    slow = {log('001', times[i], FAIL, ip=f'192.0.2.{i+1}') for i in
            (reversed(range(len(times))) if reverse else range(len(times)))}
    spread = {log('001', 198+i/10, FAIL, ip=f'198.51.100.{i+1}') for i in range(16)}
    assert groups(c, attached) == {'auth_distributed':slow, 'auth_many_sources':spread}


@pytest.mark.parametrize('condition', ['periodic','success','different','few'])
def test_no_distributed_signal(lab, condition):
    c, log, _, attached = lab
    if condition == 'success':
        log('001', 20, OK, ip='192.0.2.222', **LOGIN)
    for i in range(9 if condition == 'few' else 18):
        log('001', 10*i + (0 if condition=='periodic' else i%3*3), FAIL,
            ip=f'192.0.2.{i+1}', user=str(i) if condition=='different' else 'root')
    assert groups(c, attached) == {}


@pytest.mark.parametrize('count,expected', [(5, False), (7, True)])
def test_many_unknown_accounts_with_jitter(lab, count, expected):
    c, log, _, attached = lab
    samples = {log('001', 60*i+(i%2)*6, FAIL, ip='192.0.2.7', user=f'tmp{i%count}', rule='5710')
               for i in range(12)}
    assert groups(c, attached) == ({'auth_sparse':samples} if expected else {})


def test_distributed_ignores_other_accounts_from_repeating_source(lab):
    c, log, _, attached = lab
    samples = {log('001', 10*i+i%3*3, FAIL, ip=f'192.0.2.{i+1}') for i in range(16)}
    log('001', 170, FAIL, ip='192.0.2.100', user='backup')
    log('001', 180, FAIL, ip='192.0.2.100')
    log('001', 350, FAIL, ip='192.0.2.101')
    assert groups(c, attached)=={'auth_distributed':samples}
