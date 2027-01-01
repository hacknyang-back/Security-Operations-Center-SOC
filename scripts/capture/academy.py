"""프로젝트 루트에서 python -m scripts.capture.academy [chromium|firefox|webkit] [--views]. 임시 DB만 사용한다."""
import json
import os
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory

from scripts.perf import Tree
from soc import auth, db, incidents
from soc.normalize import INSERT_SQL, normalize
from tests.test_web import line


def run(tmp, engine):
    tree = Tree('ui', '.', tmp, 19478)
    ev = db.init_events(tree.dir+'/events.db')
    c = db.open_soc(tree.dir+'/soc.db', tree.dir+'/events.db')
    password = secrets.token_urlsafe(16)+'aA1!'
    for name, role in [('learner','viewer'), ('tutor','admin'), ('other','viewer')]:
        auth.create_user(c, name, password, role)
    auth.set_setting(c, 'lab:learner', ['01a.2'])
    rows = [normalize(line(i), 'alert', 't', i, db.now_ms()) for i in range(125)]
    ev.execute('BEGIN')
    ev.executemany(INSERT_SQL, rows)
    ev.execute('COMMIT')
    iid = incidents.create(c, 'Fixture', 'manual', 'tutor')
    incidents.add_evidence(c, iid, [r[0] for r in rows[:5]], 'tutor')
    inbox = os.path.join(tmp,'inbox')
    if '--views' in sys.argv:
        os.mkdir(inbox)
        c.execute("INSERT INTO connectors(name,type,collect) VALUES('Example','lac',1)")
        key = c.execute('SELECT source_key FROM connectors WHERE name=?',('Example',)).fetchone()[0]
        with open(tree.cfg,'a') as f:
            f.write('product_inboxes: '+json.dumps([dict(enabled=True,source_key=key,kind='lac',directory=inbox)])+'\n')
    c.close()
    ev.close()
    try:
        tree.start('web')
        command = ['node', 'scripts/capture/academy.js', engine]
        data = None
        if "--detection" in sys.argv:
            command.append("--detection")
        if '--views' in sys.argv:
            from tests.test_products import EVE, NFT, LAC, REPORT
            command.append('--views')
            data = json.dumps(dict(eve=json.dumps(EVE), nft=NFT,
                                   lac=json.dumps({'items':[LAC]}), ksc=json.dumps(REPORT)))
        subprocess.run(command, env=dict(os.environ, PW=password, INBOX=inbox), input=data, text=True, check=True)
    finally:
        tree.stop()


if __name__ == '__main__':
    with TemporaryDirectory() as folder:
        run(folder, sys.argv[1] if len(sys.argv)>1 and sys.argv[1]!='--views' else 'chromium')
