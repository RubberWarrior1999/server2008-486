"""Summarize copied OOBE logs and offline hives without changing the guest."""
from common import *
from guest_hive import Hive

proof=json.loads((ROOT/'trial-process.json').read_text())
trial=Path(proof['trial_dir']).resolve()
assert trial in [(ROOT/name).resolve() for name in ['retry','trial-rc4','trial-apc-trace','trial-rc5']]
folder = trial/f"logs-oobe-{proof['pid']}"
def value(hive, key, name):
    try:
        kind, data = hive.get(key, name)
    except OSError as error:
        return {'unavailable': error.winerror}
    if kind == 4:
        return int.from_bytes(data, 'little')
    if kind in (1, 2):
        return data.decode('utf-16-le').rstrip('\0')
    return {'type': kind, 'bytes': len(data)}

with Hive(folder/'p1-8-SYSTEM') as hive:
    flags = {name: value(hive, 'Setup', name) for name in
             ['SystemSetupInProgress', 'OOBEInProgress', 'SetupPhase', 'SetupType']}
    flags['ChildCompletion_setup.exe'] = value(hive, 'Setup\\Status\\ChildCompletion', 'setup.exe')
    flags['GeneralizationState'] = value(hive, 'Setup\\Status\\SysprepStatus', 'GeneralizationState')
with Hive(folder/'p1-9-SOFTWARE') as hive:
    flags['ImageState'] = value(hive, 'Microsoft\\Windows\\CurrentVersion\\Setup\\State', 'ImageState')

data = (folder/'p1-2-setupact.log').read_bytes()
textlog = data.decode('utf-16') if data.startswith(b'\xff\xfe') else data.decode('utf-8', errors='replace')
safe_lines = [line for line in textlog.splitlines() if any(word in line.lower() for word in
              ['mandatory tasks', 'exiting', 'winsat', 'oobe complete', 'image_state_complete'])]
observation = json.loads((REPORTS/'install-latest.json').read_text())
names = observation.get('processes', [])
result = {'utc': now(), 'copied_snapshot_utc': json.loads((folder/'read-report.json').read_text())['observed_utc'],
          'hives_read_only': True, 'snapshot_atomic': False, 'setup_flags': flags,
          'milestones': safe_lines[-12:], 'process_observation_utc': observation.get('utc'),
          'OOBE_processes': [name for name in names if name in ['windeploy.exe', 'oobeldr.exe', 'msoobe.exe', 'WinSAT.exe']],
          'desktop_processes': [name for name in names if name in ['explorer.exe', 'userinit.exe', 'LogonUI.exe']],
          'bugcheck': observation.get('bugcheck'), 'full_installation_complete':
          flags['ImageState'] == 'IMAGE_STATE_COMPLETE' and flags['OOBEInProgress'] == 0 and flags['SystemSetupInProgress'] == 0}
report('oobe-latest.json', result)
with (REPORTS/'oobe-history.jsonl').open('a', encoding='utf-8') as stream:
    stream.write(json.dumps(result)+'\n')
print(json.dumps(result))
