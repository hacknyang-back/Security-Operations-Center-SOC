"""Pinned offline contracts. Pass read-only FAC and LAC Git roots, never a runtime DB."""
import argparse
import ast
import json
import subprocess
import tempfile
from pathlib import Path

from soc import db, product_inbox, products
from tests.test_products import EVE, NFT, raw

FAC = '342a5ca7429c5f5d896fbafcc9cd77478e69e67542ee3637ad58fd06534ddcda'
LAC = '2fea3941454dc90d654022511119abbcc6883e56e148bad4e81199602f411d0d'


def module(root, commit, path):
    text = subprocess.check_output(['git','--no-replace-objects','-C',str(root),'show',commit+':'+path])
    return ast.parse(text.decode(),filename=path)


def selected(tree,names):
    defs=[]
    for node in ast.walk(tree):
        if isinstance(node,ast.FunctionDef) and node.name in names:
            node.decorator_list = []
            defs.append(node)
    if len(defs)!=len(names) or {n.name for n in defs}!=names:
        raise ValueError('missing or ambiguous definition')
    return '\n'.join(ast.unparse(n) for n in defs)


def isolated(source):
    """Only the fixture program crosses stdin. No working tree, home, network or inherited secrets."""
    import sys
    # Fail closed if unprivileged user namespaces aren't supported.
    argv=['bwrap','--unshare-all','--die-with-parent','--new-session','--clearenv',
          '--ro-bind','/usr','/usr','--symlink','usr/lib','/lib','--symlink','usr/lib64','/lib64',
          '--dev','/dev','--tmpfs','/fixture','--chdir','/fixture',
          '--ro-bind',str(Path(sys.executable).resolve()),'/python',
          '/python','-I','-B','-S','-']
    limits="""from __future__ import annotations
import resource
resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
resource.setrlimit(resource.RLIMIT_CPU,(5,5))
resource.setrlimit(resource.RLIMIT_FSIZE,(4194304,4194304))
"""
    with tempfile.TemporaryFile() as out:
        subprocess.run(argv,input=(limits+source).encode(),stdout=out,check=True,timeout=12)
        out.seek(0)
        return json.loads(out.read(4194304))


def fac_files(root):
    system = module(root,FAC,'backend/fac/engine/system.py')
    regex = next(n for n in system.body if isinstance(n,ast.Assign) and
                 getattr(n.targets[0],'id',None)=='_LOG_RE')
    ids = module(root,FAC,'backend/fac/engine/ids.py')
    payload,seen=isolated(f"""import json, re, ipaddress
from types import SimpleNamespace
{ast.unparse(regex)}
{selected(system,{'_addr','parse_fw_log','get_fw_log'})}
{selected(ids,{'parse_eve'})}
runner=SimpleNamespace(which=lambda *a:True,
    run=lambda *a,**kw:SimpleNamespace(stdout={NFT!r}+'\\n',ok=True))
print(json.dumps([get_fw_log(),parse_eve([{json.dumps(EVE)!r}])[0]]))
""")
    assert payload['entries'][0]['raw']==NFT
    assert seen['sid']==EVE['alert']['signature_id'] and seen['src']==EVE['src_ip']
    return [('nft','firewall.json',raw(payload),1),('eve','eve.jsonl',raw(EVE)+b'\n',1)]


def lac_files(root):
    models = module(root,LAC,'lac/core/models.py')
    audit = module(root,LAC,'lac/core/audit.py')
    for tree in (models,audit):
        tree.body=[n for n in tree.body if not (isinstance(n,ast.ImportFrom) and
                   (n.level or n.module=='__future__'))]
    app=module(root,LAC,'lac/web/app.py')
    payload,count=isolated(f"""from pathlib import Path
from types import SimpleNamespace
import json
{ast.unparse(models)}
{ast.unparse(audit)}
log=AuditLog(Path('/fixture/synthetic.db'))
for status in STATUSES:
    result=ActionResult('service.status',status,args={{'key':'private-canary'}})
    log.record(result,'demo','synthetic','test',[])
st=SimpleNamespace(audit=log)
Depends=lambda *a:None
require=None
{selected(app,{'audit_list'})}
print(json.dumps([audit_list(),len(STATUSES)]))
""")
    assert len(payload['items'])==count and count>0
    return [('lac','audit.json',raw(payload),count)]


def run(args):
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        cases = fac_files(args.fac)+lac_files(args.lac)
        c=db.open_soc(str(root/'soc.db'))
        for kind,name,data,count in cases:
            d=root/kind
            d.mkdir()
            (d/name).write_bytes(data)
            c.execute('INSERT INTO connectors(name,type,collect) VALUES(?,?,1)',(kind,kind))
            key=c.execute('SELECT source_key FROM connectors WHERE name=?',(kind,)).fetchone()[0]
            preview=products.preview(kind,data,kind,key)
            assert len(preview['rows'])==count and not preview['issues']
            worker=product_inbox.Collector(c,dict(product_inboxes=[
                dict(kind=kind,source_key=key,directory=str(d),enabled=True)]))
            for _ in range(3):
                worker.cycle()
            assert c.execute('SELECT count(*) FROM product_events WHERE kind=?',(kind,)).fetchone()[0]==count
            assert (d/name).read_bytes()==data
            assert 'private-canary' not in '\n'.join(c.iterdump())
            print(kind,count,'PASS')
        c.close()


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--fac',required=True)
    parser.add_argument('--lac',required=True)
    run(parser.parse_args())
