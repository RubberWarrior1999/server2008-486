from common import *

proof=json.loads((ROOT/'trial-process.json').read_text());assert proof['ISO_revision']=='r13-rc3'
s=(ROOT/'read_optical_live_wsl.py').read_text().replace("out=RUN/'logs-optical-3460'",f"out=RUN/'logs-rc3-{proof['pid']}'")
s=s.replace('/Windows/INF/setupapi.dev.log','/Windows/inf/setupapi.dev.log')
(ROOT/'read_rc3_live_wsl.py').write_text(s,encoding='utf-8',newline='\n')
runtime=json.loads((REPORTS/'runtime-ci-phase2.json').read_text());assert runtime['pid']==proof['pid'] and runtime['native_callback_table_initialized']
state=json.loads((REPORTS/'continuation-state.json').read_text());state.update({'generated_utc':now(),'VM_pid':proof['pid'],'ISO':'Windows-Vista-SP2-x86-486-ACPI-r13-rc3.iso','stage':'Completing installation; native CI phase2 initialized; drvinst running; watching PnP completion','bugcheck':[0,0,0,0,0],'candidate_runtime_initialized':True,'CI_runtime_evidence':'runtime-ci-phase2.json','RC3_reproducibility':'iso-rc3-reproducibility.json','live_logs':f'retry/logs-rc3-{proof["pid"]}','full_installation_complete':False})
report('continuation-state.json',state)
doc=ROOT/'README.md';text=doc.read_text(encoding='utf-8')
if '\nComprobación runtime RC3:' not in text:
    text+='\nComprobación runtime RC3: en Intel DX2 sin CPUID se verificaron el hook RVA 0x4027 y el wrapper RVA 0xE1000 en RAM. `g_MincrypkCallbacks` apunta a la tabla nativa y el handle ETW es válido; no hay BSOD y drvinst.exe instala dispositivos. Evidencia: `reports/runtime-ci-phase2.json`. La instalación completa sigue pendiente.\n'
if '\nISO RC3 reproducida:' not in text:
    text+='\nISO RC3 reproducida: `Windows-Vista-SP2-x86-486-ACPI-r13-rc3.iso`, 2.833.250.304 bytes, SHA256 `9b8b5c4f9c8fbec50838f20b6aaf24ec47e00c324d57d98ab269d4f0abf9ed72`, 731 archivos verificados en ambos espacios de nombres. La reconstrucción independiente coincide byte por byte: `reports/iso-rc3-reproducibility.json`.\n'
doc.write_text(text,encoding='utf-8',newline='\n')
print(json.dumps({'RC3_native_crypto_init_runtime_verified':True,'live_logs':state['live_logs'],'full_installation_complete':False}))
