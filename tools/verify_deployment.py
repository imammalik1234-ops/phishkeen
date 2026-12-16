"""Verify running source/dependency identity and private-state integrity, without content."""
import argparse
import hashlib
import json
from phishkeen import ROOT, docker, inspect, record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', required=True, type=lambda p: ROOT / p)
    args = parser.parse_args()
    if args.report.exists(): raise RuntimeError('REPORT_EXISTS')
    value = record()
    sources = [p for name in ('phishkeen_app','phishkeen_runtime','phishkeen_parser','phishkeen_analysis','phishkeen_input','phishkeen_contracts')
               for p in (ROOT/name).rglob('*') if p.is_file() and p.suffix in {'.py','.css','.js','.svg'} and '__pycache__' not in p.parts]
    sources += list((ROOT/'docs/contracts/v1').glob('*.json')) + [ROOT/'requirements-app.lock']
    expected = {str(p.relative_to(ROOT)).replace('\\','/'):hashlib.sha256(p.read_bytes()).hexdigest() for p in sources}
    locked = dict(line.split('==') for line in (ROOT/'requirements-app.lock').read_text().splitlines() if line and not line.startswith('#'))
    program = '''
import hashlib,importlib.metadata,json,os,sqlite3,stat,sys
from pathlib import Path
request=json.load(sys.stdin)
sources={name:hashlib.sha256((Path('/app')/name).read_bytes()).hexdigest() for name in request['sources']}
db=sqlite3.connect('file:/state/phishkeen.sqlite3?mode=ro',uri=True)
print(json.dumps({'sources':sources,'versions':{name:importlib.metadata.version(name) for name in request['locked']},
 'uid':os.getuid(),'state_mode':oct(stat.S_IMODE(os.stat('/state').st_mode)),
 'operator_mode':oct(stat.S_IMODE(os.stat('/state/pairing.sock').st_mode)),
 'legacy_code_file_present':Path('/state/pairing.code').exists(),
 'sqlite_integrity':db.execute('PRAGMA integrity_check').fetchone()[0],
 'foreign_key_errors':len(db.execute('PRAGMA foreign_key_check').fetchall())}))
'''
    reply = json.loads(docker('exec','-i',value['application'],'python','-B','-c',program,data=json.dumps({'sources':expected,'locked':locked}).encode()))
    if reply.pop('sources') != expected or reply['versions'] != locked: raise RuntimeError('DEPLOYMENT_MISMATCH')
    if not (reply['uid'] == 10001 and reply['state_mode'] == '0o700' and reply['operator_mode'] == '0o600'
            and not reply['legacy_code_file_present'] and reply['sqlite_integrity'] == 'ok' and reply['foreign_key_errors'] == 0):
        raise RuntimeError('STATE_CONTROL_MISMATCH')
    containers = {}
    for role in ('application','ingress'):
        container = inspect(value[role])
        if not (container['State']['Running'] and container['Image'] == value['image'] and container['HostConfig']['LogConfig']['Type'] == 'none'):
            raise RuntimeError('CONTAINER_MISMATCH')
        containers[role] = {'running':True,'image':container['Image'],'log_driver':'none'}
    output = {'all_passed':True,'image':value['image'],'installation':value['instance'], 'sources_match':True,
              'source_files_verified':len(expected),'source_sha256':expected,'locked_dependencies_match':True,'containers':containers,**reply}
    args.report.parent.mkdir(parents=True,exist_ok=True)
    with args.report.open('x') as stream: json.dump(output,stream,indent=2);stream.write('\n')
    print(json.dumps({k:v for k,v in output.items() if k not in {'source_sha256','versions'}}))


if __name__ == '__main__': main()
