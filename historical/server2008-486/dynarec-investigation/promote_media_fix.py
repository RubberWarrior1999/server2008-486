"""Expose the exact tested ISO as an r2 RC without duplicating its NTFS data."""
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from build_support import *

def main():
    verification=json.loads((ROOT/'r2/followup-validation.json').read_text(encoding='utf-8'))
    assert verification.get('corrected_dynarec_product_key_validated') is True
    assert verification.get('corrected_dynarec_next_page') in ('License','Disk selection')
    assert verification['diagnostic_guest_kernel_in_candidate_ISO'] is False
    media=json.loads((ROOT/'dynarec-investigation/media-fix/media-fix-ISO.json').read_text())
    assert media['status']=='pass' and media['verified_files']==795
    assert media['sha256']==verification['ISO_sha256']
    source=pinned_file(media['ISO'],media['sha256'])
    target=WORK/'Windows-Server-2008-SP2-x86-Enterprise-486-Pentium-ACPI-r2-rc1.iso'
    if target.exists():assert target.samefile(source)
    else:os.link(source,target)
    assert target.samefile(source) and digest(target)==media['sha256']
    result={'status':'RC_boot_and_Next_validated_full_installation_pending','ISO':str(target),
        'sha256':media['sha256'],'bytes':target.stat().st_size,'same_tested_file':str(source),
        'NTFS_hardlink_no_duplicate_data':True,'host_emulator':'emulator-legacy/86Box.exe',
        'host_sha256':verification['host_executable_sha256'],'full_installation_validated':False}
    (ROOT/'r2/rc-release.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(result,indent=2))
if __name__=='__main__':main()
