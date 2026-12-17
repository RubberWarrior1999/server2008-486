"""Specialize the checked offline writer for file-only RC4 changes on its clone."""
from common import *
text=(ROOT/'apply_ci_retry_wsl.py').read_text(encoding='utf-8')
text=text.replace("disk=ROOT/'retry/disk.img';output=ROOT/'reports/retry-ci-phase2-applied.json'", "disk=ROOT/'trial-rc4/disk.img';output=ROOT/'reports/rc4-trial-applied.json'")
start=text.index("    clone=json.loads(")
end=text.index("    plan=json.loads(",start)
text=text[:start]+"    stopped=json.loads((ROOT/'reports/rc4-trial-cloned.json').read_text());assert stopped['prior_vm_stopped'] and stopped['source_and_copy_identical']\n"+text[end:]
text=text.replace("ROOT/'retry-ci-phase2-plan.json'", "ROOT/'rc4-trial-plan.json'")
text=text.replace("'original_checkpoint_modified':False", "'original_checkpoint_modified':False,'source_OOBE_disk_modified':False,'accounts_and_hives_modified':False")
text=text.replace(".before-r13-ci-phase2", ".before-r13-rc4")
# No SYSTEM/SOFTWARE/SAM/SECURITY writes are permitted in this revision.
marker="assert disk.stat().st_size==21474754560"
text=text.replace(marker,marker+"\n    assert all(row['kind'] in ['driver_virtual_extent','WinSAT_MMX_guard'] and row['guest_path'].lower().endswith(('.sys','.exe')) for row in plan['writes'])")
(ROOT/'apply_rc4_trial_wsl.py').write_text(text,encoding='utf-8',newline='\n')
print('Prepared file-only RC4 disk writer')
