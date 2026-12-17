"""Inspect extracted private guest hives and hashes, never save any hive."""
from pathlib import Path
import sys,json,hashlib
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import PLAN,utc_now
from offline_hive7 import Hive

RUN=PLAN/'ejecuciones/20261128-I486-advanced-first';OUT=RUN/'r11-first-reboot'

def value(kind,data):
    r={'type':kind,'hex':data.hex()}
    if kind in [1,2,7]:r['text']=data.decode('utf-16le').rstrip('\0')
    return r

def inspect(path):
    digest=hashlib.sha256(path.read_bytes()).hexdigest()
    with Hive(path) as h:snapshot=h.snapshot()
    assert hashlib.sha256(path.read_bytes()).hexdigest()==digest
    objects={g:{'type':value(*o['type']),'elements':{k:value(*v) for k,v in o['elements'].items()}} for g,o in snapshot.items()}
    loaders=[]
    for g,o in snapshot.items():
        if int.from_bytes(o['type'][1],'little') not in [0x10200003,0x20200003]:continue
        chosen={k:objects[g]['elements'].get(k) for k in ['12000002','12000004','14000006','16000048','16000049',
            '22000011','22000012','25000020','25000021','25000061','26000010']}
        loaders.append({'guid':g,'selected':chosen})
    return {'path':str(path),'sha256':digest,'objects':objects,'loaders':loaders,'read_only':True}

def main():
    report={'generated_utc':utc_now(),'status':'read_only_audit','guest_disk_modified':False,
        'host_bcd_or_registry_modified':False,'screen_status':'0xc0000428','screen_file':'\\Windows\\System32\\nt486krn.exe',
        'hives':[inspect(OUT/'p1-0-BCD'),inspect(OUT/'p1-6-BCD-Template')]}
    expected={'p1-1-bootmgr':'807a90a8a7550bec842b0a696ada4cefaca244335f412603d2fd38d6b1494065',
        'p1-2-winload.exe':'20a55137d10345b470c19054174414ac6a9499be719b76e487fefac17e6c77e0',
        'p1-4-nt486krn.exe':'2ba028c4d69765ef49943cf1515657365301e27c21f1e540742a4e481439bbb7',
        'p1-5-hal486.dll':'5256b3e5452da0b1919009f1c749d38215a9d35f64e0cfb7d1525a1623f8ef19',
        'p1-7-bootmgr':'807a90a8a7550bec842b0a696ada4cefaca244335f412603d2fd38d6b1494065'}
    report['hashes']={}
    for name,digest in expected.items():
        actual=hashlib.sha256((OUT/name).read_bytes()).hexdigest();assert actual==digest
        report['hashes'][name]={'sha256':actual,'expected_candidate_match':True}
    errors=(OUT/'p1-9-setuperr.log').read_bytes();assert not errors
    report['setuperr_bytes']=len(errors)
    log=(OUT/'p1-8-setupact.log').read_text(encoding='utf-8-sig',errors='replace')
    needles=['Callback_MoveBootFiles','Callback_CopyBootFiles','Reboot','reboot','Restart','restart','Install_WimApply','Install_Apply']
    report['selected_log_lines']=[line for line in log.splitlines() if any(n in line for n in needles) and not any(k in line.lower() for k in ['productkey','product key','password'])][-45:]
    (OUT/'audit.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps({'status':report['status'],'hives':[{'path':h['path'],'loaders':h['loaders']} for h in report['hives']],
        'all_five_candidate_hashes_match':True,'setuperr_bytes':0,'selected_log_lines':report['selected_log_lines']}),flush=True)

if __name__=='__main__':main()
