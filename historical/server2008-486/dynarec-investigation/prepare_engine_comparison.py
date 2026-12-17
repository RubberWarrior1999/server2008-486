"""Extract a private stock 86Box 6.0 source and retain the UMC IDE correction."""
from pathlib import Path
import sys,tarfile,re
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from build_support import *
HERE=Path(__file__).resolve().parent/'engine-comparison'
def main():
    HERE.mkdir(exist_ok=True);archive=WORK/'86box-ezra-local/86box-v6.0-source.tar.gz'
    source=HERE/'86Box-6.0'
    if not source.exists():
        with tarfile.open(archive,'r:gz') as tar:
            for member in tar.getmembers():
                target=(HERE/member.name).resolve()
                assert target.is_relative_to(HERE.resolve())
            tar.extractall(HERE,filter='data')
    path=source/'src/chipset/umc_8886.c';raw=path.read_bytes()
    before=b'        if (dev->ide_id == 0x673a) {\n            dev->pci_conf_sb[1][0x40] = 0x00;'
    # pci_conf_sb starts four bytes into umc_8886_t. Binary device offsets
    # 0x12 and 0x10d therefore mean PCI indexes 0x0e and 0x09.
    after=b'        if (dev->ide_id == 0x673a) {\n            /* Preserve the already tested UM8886BF IDE Windows enumeration fix. */\n            dev->pci_conf_sb[0][0x0e] = 0x80;\n            dev->pci_conf_sb[1][0x09] = 0x00;\n            dev->pci_conf_sb[1][0x40] = 0x00;'
    previous=after.replace(b'[0][0x0e]',b'[0][0x12]').replace(b'[1][0x09]',b'[1][0x0d]')
    if previous in raw:
        assert raw.count(previous)==1
        raw=raw.replace(previous,after);path.write_bytes(raw)
    if after not in raw:
        assert raw.count(before)==1;path.write_bytes(raw.replace(before,after))
    path=source/'src/cpu/808x.c';raw=path.read_bytes()
    if b'i808x_bus_access' not in raw:
        assert b'access(int num, UNUSED(int bits))' in raw
        raw=re.sub(rb'\baccess(?=\s*\()',b'i808x_bus_access',raw);path.write_bytes(raw)
    cmake=source/'CMakeLists.txt';raw=cmake.read_text(encoding='utf-8')
    raw=raw.replace('target_link_libraries(86Box PRIVATE setupapi)','target_link_libraries(86Box setupapi)')
    raw=raw.replace('target_link_libraries(86Box setupapi)','target_link_libraries(86Box setupapi winmm)')
    extra='\n# Private Windows dependency fix with RTMIDI disabled.\nif(WIN32)\n    target_link_libraries(86Box setupapi winmm)\nendif()\n'
    if extra not in raw:raw+=extra
    cmake.write_text(raw,encoding='utf-8')
    (HERE/'source-identity.json').write_text(json.dumps({'archive':str(archive),'archive_sha256':digest(archive),'source':str(source),'UMC_BF_only_reset_changes':{'pci_conf_sb[0][0x0e]':'0x80','pci_conf_sb[1][0x09]':'0x00'},'compiler_compatibility_changes':['Rename file-local 808x access() helper and its calls to i808x_bus_access; avoids new MinGW CRT access() declaration collision, no semantic change','Link SetupAPI and WinMM explicitly with RTMIDI disabled'],'engine':'6.0 release source; actual NEW_DYNAREC choice recorded per executable','source_projects_not_modified':True},indent=2)+'\n',encoding='utf-8')
    print(str(source))
if __name__=='__main__':main()
