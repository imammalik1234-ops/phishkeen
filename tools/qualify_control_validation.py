"""Measure full-schema and discriminated IPC validation under worker controls.

Synthetic control envelopes only; no investigation volume, credential or network.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
PROGRAM = r'''
import json,time
from phishkeen_contracts.validation import identifier,validate,validator
message={'schema_version':'1.0.0','protocol_version':'1.0.0','type':'heartbeat',
 'message_id':identifier('message'),'application_epoch':identifier('epoch'),'worker_generation':identifier('generation'),
 'sequence':1,'investigation_id':identifier('investigation'),'run_id':identifier('run'),'lease_id':identifier('lease'),
 'payload':{'elapsed_ms':1},'auth_tag':'0'*64}
reference=validator('WorkerMessage')
assert reference.is_valid(message)
validate('WorkerMessage',message)
result={}
for name in ('reference','discriminated'):
    wall=time.monotonic();cpu=time.process_time()
    for _ in range(100):
        if name=='reference': assert next(reference.iter_errors(message),None) is None
        else: validate('WorkerMessage',message)
    result[name]={'wall_seconds':time.monotonic()-wall,'cpu_seconds':time.process_time()-cpu}
result['cpu_ratio']=result['discriminated']['cpu_seconds']/result['reference']['cpu_seconds']
result['iterations']=100
result['all_passed']=result['cpu_ratio']<0.5
print(json.dumps(result))
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', required=True, type=Path)
    args = parser.parse_args()
    if args.report.exists(): raise RuntimeError('REPORT_EXISTS')
    image = json.loads((ROOT / '.runtime/installation.json').read_text())['image']
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', image): raise RuntimeError('IMAGE_INVALID')
    prefix = ['wsl.exe', '-d', 'Ubuntu', '--'] if sys.platform == 'win32' else []
    seccomp_path = ROOT / 'poc/day1-architecture-validation/seccomp/no-ip.json'
    seccomp = ('/mnt/' + ROOT.drive[0].lower() + seccomp_path.as_posix()[2:]
               if sys.platform == 'win32' else str(seccomp_path))
    command = prefix + ['docker', '--context', 'rootless', 'run', '--rm', '-i', '--network', 'none',
        '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
        '--security-opt', 'seccomp=' + seccomp, '--user', '10002:20002', '--memory', '512m',
        '--memory-swap', '512m', '--pids-limit', '32', '--cpus', '0.5', image, 'python', '-B', '-']
    result = subprocess.run(command, input=PROGRAM.encode(), capture_output=True, timeout=60)
    if result.returncode: raise RuntimeError('CONTROL_VALIDATION_PROBE_FAILED')
    report = json.loads(result.stdout)
    report.update(image=image, fixture_only=True, network='none', persistent_mounts=False,
                  cpus=0.5, memory_bytes=536870912, pids=32)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open('x') as stream:
        json.dump(report, stream, indent=2)
        stream.write('\n')
    print(json.dumps(report))
    return int(not report['all_passed'])


if __name__ == '__main__':
    raise SystemExit(main())
