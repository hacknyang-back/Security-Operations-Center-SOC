"""Frozen, synthetic Wazuh alert outcomes. No live authentication or external lookups."""
import json
import pytest
from soc import auth, correlate, db, incidents, humanize
from soc.normalize import INSERT_SQL, normalize

# Labels are fixed independently of the detector. Times are minutes since midnight.
# case, rules, accounts, minutes, agent IDs, expected outcome
HOLDOUT = [
    ("weekly-job", ["5716"]*4, ["batch"]*4, [0,120,240,360], ["012"]*4, "hold"),
    ("renamed-job", ["5710"]*4, ["old"]*4, [0,120,240,360], ["012"]*4, "hold"),
    ("irregular", ["5710"]*4, list("abcd"), [0,51,273,355], ["012"]*4, "investigate"),
    ("delayed", ["5710"]*3, list("bac"), [121,0,302], ["012"]*3, "investigate"),
    ("unrelated", ["5710"]*3, list("abc"), [0,76,301], ["012","013","014"], "clear"),
    ("regular-many", ["5710"]*3, list("abc"), [0,90,180], ["012"]*3, "hold"),
    ("insufficient", ["5710"]*2, list("ab"), [0,42], ["012"]*2, "hold"),
    ("one-success", ["5715"], ["user"], [0], ["012"], "clear"),
    ("boundary", ["5710"]*3, list("abc"), [0,42,1441], ["012"]*3, "hold"),
    ("mixed", ["5710","5716","5710"], list("xyz"), [0,61,219], ["012"]*3, "hold"),
]
EXPLAIN = ["5710","5716","5715","550","60122","19008","100200","86601","23503","23504","60103","999999"]

@pytest.fixture
def lab(tmp_path):
    path = str(tmp_path/"events.db")
    ev = db.init_events(path)
    c = db.open_soc(str(tmp_path/"soc.db"),path)
    correlate.run_once(c)
    def add(n=0, rid="5710", account="synthetic", minutes=0, agent="012", **kw):
        j = dict(id=f"sim.{n}", agent=dict(id=agent,name="node-"+agent),
                 timestamp=f"2026-12-{20+minutes//1440:02}T{minutes//60%24:02}:{minutes%60:02}:00+0000",
                 rule=dict(id=rid,level=5,groups=["authentication_failed"] if rid in ("5710","5716") else []),
                 data=dict(srcip="192.0.2.12",dstuser=account),full_log="notice CVE-2025-10001")
        j.update(kw)
        row=normalize(json.dumps(j),"alert","synthetic",n,db.now_ms())
        ev.execute(INSERT_SQL,row)
        return row[0]
    yield c,add
    c.close()
    ev.close()


@pytest.mark.parametrize("check",[None,"passed","failed"])
def test_reference_is_not_a_confirmed_finding(lab,check):
    c,add=lab
    iid=incidents.create(c,"reference","manual","test")
    uid=add(data={"sca":{"check":{"result":check}}} if check else {})
    incidents.add_evidence(c,iid,[uid],"test")
    assert incidents.score(c,iid)[0] == 20
