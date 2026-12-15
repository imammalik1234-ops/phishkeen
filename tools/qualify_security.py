"""Actual private-controller rejection and untrusted-worker qualification."""
import argparse
import json
from pathlib import Path
import time

from phishkeen import LOCAL,ROOT,SECCOMP,docker,record,start,stop
from phishkeen_contracts.validation import identifier,require
from phishkeen_runtime.controller import Docker,Policy
from qualify_faults import Driver
from qualify_runtime import FIXTURE,api,run

PROGRESS={}
REPORT=None
IMAGE=None

PROBE=r'''
import json,socket
from pathlib import Path
from phishkeen_contracts.validation import identifier
from phishkeen_runtime.channel import Channel
from phishkeen_runtime.controller_protocol import ControllerClient,mac,receive,send
key=Path('/credentials/control.key').read_bytes();epoch=identifier('epoch');path='/control/controller.sock'
def denied(callback):
    try:callback();return False
    except Exception:return True
bad_key=denied(lambda:ControllerClient(path,b'0'*32,epoch).request('status'))
def connected():
    sock=socket.socket(socket.AF_UNIX);sock.settimeout(10);sock.connect(path)
    channel=Channel(sock);challenge=receive(channel)
    return sock,channel,challenge
sock,channel,challenge=connected()
request=challenge|{'operation':'status','application_epoch':epoch,'investigation_id':None,'run_id':None,'generation':None}
request=request|{'auth':mac(request,key)}
send(channel,request);response=receive(channel);sock.close()
assert response['ok']
sock,channel,challenge=connected();send(channel,request)
replay=denied(lambda:receive(channel));sock.close()
sock,channel,challenge=connected()
request=challenge|{'operation':'status','application_epoch':epoch,'investigation_id':None,'run_id':None,'generation':None,'image':'arbitrary-image'}
send(channel,request|{'auth':mac(request,key)})
unknown=denied(lambda:receive(channel));sock.close()
print(json.dumps({'invalid_key_denied':bad_key,'replayed_nonce_denied':replay,'arbitrary_image_field_denied':unknown}))
'''


def main():
    global PROGRESS,REPORT,IMAGE
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report',type=Path,required=True)
    parser.add_argument('--restart',action='store_true')
    args=parser.parse_args()
    require(not args.report.exists(),'REPORT_EXISTS')
    REPORT=args.report
    if args.restart:
        stop(record());start((LOCAL/'image.id').read_text().strip())
    driver=Driver();driver.pair();value=record()
    IMAGE=value['image']
    rejected=json.loads(docker('exec','-i',value['application'],'python','-B','-',data=PROBE.encode()))
    PROGRESS=rejected
    require(all(rejected.values()),'CONTROLLER_AUTHORIZATION')
    inv=driver.create()
    queued=api(driver.client,'GET','/api/v1/runs/'+inv['current_run_id'])
    policy=Policy(value['image'],value['volumes']['ipc'],str(SECCOMP),value['instance'])
    runtime=Docker(policy);generation=identifier('generation');container=runtime.create(generation)
    wrong={'application_epoch':queued['application_epoch'],'investigation_id':inv['id'],'run_id':queued['id'],
        'worker_generation':generation,'lease_id':identifier('lease'),'image_digest':value['image'],
        'key_id':'synthetic-wrong-key','key':bytes(range(32)).hex()}
    process=None
    try:
        process=runtime.provision(container,wrong)
        deadline=time.monotonic()+15
        while not runtime.inspect(container)['State']['Running']:
            require(time.monotonic()<deadline,'INVALID_WORKER_STARTUP');time.sleep(0.05)
        while True:
            result=docker('exec',container,'python','-B','-c',"print(any(len(p)>5 and p[5]=='03' for p in (line.split() for line in open('/proc/net/unix'))))")
            if result=='True':break
            require(time.monotonic()<deadline,'INVALID_WORKER_CONNECTION');time.sleep(0.1)
        driver.queue(inv)
        failed=driver.wait(queued['id'],{'failed'})
        require(failed['started_at'] is None,'INVALID_WORKER_DISPATCHED')
        report=api(driver.client,'GET','/api/v1/runs/'+queued['id']+'/report')
        require(len(report['graph']['evidence'])==1 and report['assessment']['concern']=='undetermined','INVALID_WORKER_EVIDENCE')
        rejected['unregistered_worker_rejected']=True
    finally:
        runtime.remove(container)
        if process:process.wait(timeout=10)
    # Verify ordinary analysis still works after the rejected peer.
    inv,run_value,report,seconds=run(driver.client,FIXTURE)
    require(report['run_state']=='completed','POST_REJECTION_WORKFLOW')
    rejected['valid_workflow_after_rejection']=True
    settings=api(driver.client,'GET','/api/v1/settings')
    settings=api(driver.client,'PATCH','/api/v1/settings',{'schema_version':'1.0.0','expected_revision':settings['revision'],'preserved_evidence_retention_days':1})
    preserved=api(driver.client,'POST','/api/v1/investigations',{'schema_version':'1.0.0','input_kind':'eml','preserve_evidence':True,'profile_id':'static-threat-v1'})
    # Isolate policy changes from multipart transfer cost under the unchanged
    # analysis budget. The ordinary multipart workflow above is checked separately.
    api(driver.client,'PUT','/api/v1/investigations/'+preserved['id']+'/input',b'From: fixture@example.test\r\nSubject: preservation policy fixture\r\n\r\nInert body.\r\n',raw=True)
    require(api(driver.client,'GET','/api/v1/runs/'+preserved['current_run_id'])['state'] not in {'completed','partial','failed'},'POLICY_CHANGE_TOO_LATE')
    api(driver.client,'PATCH','/api/v1/settings',{'schema_version':'1.0.0','expected_revision':settings['revision'],'preserved_evidence_retention_days':None})
    complete=driver.wait(preserved['current_run_id'],{'completed'})
    frozen=api(driver.client,'GET','/api/v1/runs/'+complete['id']+'/report')
    require(frozen['graph']['objects'][0]['retention']=='preserved_original','FROZEN_PRESERVATION_POLICY')
    rejected['frozen_preservation_policy']=True
    again=api(driver.client,'POST','/api/v1/investigations/'+preserved['id']+'/reanalyze',{'schema_version':'1.0.0','profile_id':'static-threat-v1'})
    driver.wait(again['id'],{'completed'})
    require(api(driver.client,'GET','/api/v1/runs/'+complete['id']+'/report')['snapshot_sha256']==frozen['snapshot_sha256'],'REANALYSIS_MUTATED_SNAPSHOT')
    rejected['preserved_source_reanalysis']=True
    denied=driver.client.post('/api/v1/investigations',json={'schema_version':'1.0.0','input_kind':'eml','preserve_evidence':True,'profile_id':'static-threat-v1'})
    require(denied.status_code==409,'UNSET_NEW_PRESERVATION_ENABLED')
    rejected['unset_new_preservation_disabled']=True
    output={'image':value['image'],'scenarios':rejected,'all_passed':True,'valid_workflow_after_rejection':True,
            'valid_workflow_seconds':seconds,'run_id':run_value['id'],'snapshot_sha256':report['snapshot_sha256'],'fixture_only':True}
    with args.report.open('x') as stream:json.dump(output,stream,indent=2);stream.write('\n')
    print(json.dumps({'passed':True,'scenarios':len(rejected),'report':str(args.report)},indent=2))


if __name__=='__main__':
    try:main()
    except Exception as error:
        code=getattr(error,'code',type(error).__name__)
        if REPORT is not None and not REPORT.exists():
            with REPORT.open('x') as stream:json.dump({'image':IMAGE,'all_passed':False,'scenarios':PROGRESS,'error':code,'fixture_only':True},stream,indent=2);stream.write('\n')
        print(code,flush=True)
        raise SystemExit(1) from None
