"""Pinned offline contracts. Pass read-only FAC and LAC Git roots, never a runtime DB."""
import argparse
import ast
import ipaddress
import json
import re
import subprocess
import tempfile
from pathlib import Path
from types import SimpleNamespace

from soc import db, product_inbox, products
from tests.test_products import EVE, NFT, raw

FAC = '342a5ca7429c5f5d896fbafcc9cd77478e69e67542ee3637ad58fd06534ddcda'
LAC = '2fea3941454dc90d654022511119abbcc6883e56e148bad4e81199602f411d0d'


def module(root, commit, path):
    text = subprocess.check_output(['git','--no-replace-objects','-C',str(root),'show',commit+':'+path])
    return ast.parse(text.decode(),filename=path)


def selected(tree,names,scope):
    # Only named definitions from the pinned blobs. Do not import product entrypoints.
    for node in ast.walk(tree):
        if isinstance(node,ast.FunctionDef) and node.name in names:
            node.decorator_list = []
            exec(compile(ast.Module([node],[]),'<pinned definition>','exec'),scope)
    assert names<=scope.keys()


def fac_files(root):
    scope = dict(json=json,ipaddress=ipaddress,re=re)
    system = module(root,FAC,'backend/fac/engine/system.py')
    regex = next(n for n in system.body if isinstance(n,ast.Assign) and
                 getattr(n.targets[0],'id',None)=='_LOG_RE')
    exec(compile(ast.Module([regex],[]),'<FAC log pattern>','exec'),scope)
    selected(system,{'_addr','parse_fw_log','get_fw_log'},scope)
    # Synthetic text only. The real runner is never imported.
    scope['runner'] = SimpleNamespace(which=lambda *a:True,
        run=lambda *a,**kw:SimpleNamespace(stdout=NFT+'\n',ok=True))
    payload = scope['get_fw_log']()
    assert payload['entries'][0]['raw']==NFT
    ids = module(root,FAC,'backend/fac/engine/ids.py')
    selected(ids,{'parse_eve'},scope)
    # FAC consumes EVE. Compare its interpretation of the same synthetic Suricata line.
    seen = scope['parse_eve']([json.dumps(EVE)])[0]
    assert seen['sid']==EVE['alert']['signature_id'] and seen['src']==EVE['src_ip']
    return [('nft','firewall.json',raw(payload),1),('eve','eve.jsonl',raw(EVE)+b'\n',1)]


def lac_files(root,folder):
    models = module(root,LAC,'lac/core/models.py')
    audit = module(root,LAC,'lac/core/audit.py')
    # The relative import is the only dependency of audit.py on the product package.
    scope = dict(__name__='__main__')
    exec(compile(models,'<LAC models>','exec'),scope)
    audit.body = [n for n in audit.body if not (isinstance(n,ast.ImportFrom) and n.level)]
    exec(compile(audit,'<LAC audit>','exec'),scope)
    log = scope['AuditLog'](folder/'synthetic.db')
    for status in scope['STATUSES']:
        result = scope['ActionResult']('service.status',status,args={'key':'private-canary'})
        log.record(result,'demo','synthetic','test',[])
    scope.update(st=SimpleNamespace(audit=log),Depends=lambda *a:None,require=None)
    selected(module(root,LAC,'lac/web/app.py'),{'audit_list'},scope)
    payload=scope['audit_list']()
    assert len(payload['items'])==len(scope['STATUSES'])
    return [('lac','audit.json',raw(payload),len(payload['items']))]


def run(args):
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        cases = fac_files(args.fac)+lac_files(args.lac,root)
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
