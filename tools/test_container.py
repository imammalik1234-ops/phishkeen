"""Run unchanged regression deadlines with public sources on Linux-native storage.

No host mounts, installation volumes, Docker socket, credentials or network are
provided to the test container. Existing locked image dependencies are reused.
"""
import argparse
import io
import json
from pathlib import Path
import subprocess
import tarfile
import re
import sys

from audit_git_checkpoint import inspect as audit
ROOT = Path(__file__).resolve().parents[1]


BOOTSTRAP = r'''
import io,json,os,subprocess,sys,tarfile
archive=sys.stdin.buffer.read()
with tarfile.open(fileobj=io.BytesIO(archive)) as stream:
    stream.extractall('/qa/source',filter='data')
os.chdir('/qa/source')
environment=dict(os.environ,PYTHONPATH='/qa/source',PYTHONDONTWRITEBYTECODE='1')
result=subprocess.run([sys.executable,'-B','tools/test_all.py','--report','result.json'],env=environment,capture_output=True,text=True)
path='/qa/source/result.json'
if not os.path.exists(path):
    print(json.dumps({'bootstrap_failed':True,'exit_code':result.returncode}))
    sys.exit(1)
report=json.load(open(path))
report['qualification_environment']={'storage':'Linux-native private tmpfs','network':'none','host_mounts':False,'installation_volumes':False,'deadlines_changed':False}
print(json.dumps(report))
sys.exit(result.returncode)
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', required=True, type=Path)
    args = parser.parse_args()
    if args.report.exists(): raise RuntimeError('REPORT_EXISTS')
    names = subprocess.check_output(['git','ls-files','--cached','--others','--exclude-standard','-z'], cwd=ROOT).split(b'\0')
    names = sorted(set(n.decode() for n in names if n))
    assessment = audit(names, staged=False)
    if assessment['problems']: raise RuntimeError('PUBLIC_SOURCE_AUDIT_FAILED')
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode='w') as stream:
        for name in names:
            path = ROOT / name
            if path.is_symlink() or not path.is_file() or '..' in Path(name).parts: raise RuntimeError('SOURCE_PATH_INVALID')
            # Reports are preserved on the host; they are not regression inputs.
            if name.startswith('reports/'): continue
            stream.add(path, arcname=name, recursive=False)
    image = json.loads((ROOT / '.runtime/installation.json').read_text())['image']
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', image): raise RuntimeError('IMAGE_INVALID')
    prefix = ['wsl.exe','-d','Ubuntu','--'] if sys.platform == 'win32' else []
    command = prefix + ['docker','--context','rootless','run','--rm','-i','--network','none','--read-only',
               '--cap-drop','ALL','--security-opt','no-new-privileges','--user','10001:20002',
               '--memory','768m','--memory-swap','768m','--pids-limit','64','--cpus','2',
               '--tmpfs','/tmp:rw,nosuid,nodev,size=128m,mode=1777',
               '--tmpfs','/qa:rw,nosuid,nodev,size=384m,uid=10001,gid=20002,mode=0700',
               image,'python','-B','-c',BOOTSTRAP]
    result = subprocess.run(command, input=archive.getvalue(), capture_output=True, timeout=1800)
    try: report = json.loads(result.stdout)
    except (ValueError, UnicodeError):
        # The bootstrap has no credentials/state; its bounded stderr is safe.
        print(result.stderr.decode('utf-8', 'replace')[:3000], file=sys.stderr)
        raise RuntimeError('CONTAINER_TEST_FAILED') from None
    report['qualification_image'] = image
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open('x') as stream: json.dump(report, stream, indent=2);stream.write('\n')
    for suite in report.get('suites', []):
        print(f"{suite['suite']}: {suite['tests']} tests, exit {suite['exit_code']}", flush=True)
        if suite['exit_code']: print(suite['stderr'], flush=True)
    print(json.dumps({'total_tests':report.get('total_tests'), 'exit_code':result.returncode,'report':str(args.report)}))
    raise SystemExit(result.returncode)


if __name__ == '__main__': main()
