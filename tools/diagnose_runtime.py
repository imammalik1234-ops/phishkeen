"""Print stable development diagnostics without mail, keys or session material."""
import json
from phishkeen import docker, record

value = record()
code = """
import json,sqlite3
c=sqlite3.connect('/state/phishkeen.sqlite3')
runs=[]
for row in c.execute('SELECT payload FROM runs ORDER BY rowid DESC LIMIT 5'):
    run=json.loads(row[0]);runs.append({k:run[k] for k in ('id','state','started_at','worker_generation','coverage')})
snapshots=[]
for row in c.execute('SELECT payload FROM snapshots ORDER BY rowid DESC LIMIT 5'):
    report=json.loads(row[0]);snapshots.append({'run_id':report['run_id'],'state':report['run_state'],'coverage':report['coverage']})
print(json.dumps({'runs':runs,'snapshots':snapshots,'diagnostics':[dict(zip(('id','code','created_at'),r)) for r in c.execute('SELECT id,code,created_at FROM diagnostics ORDER BY rowid DESC LIMIT 10')]}))
"""
print(json.dumps(json.loads(docker("exec", "-i", value["application"], "python", "-B", "-", data=code.encode())),indent=2))
