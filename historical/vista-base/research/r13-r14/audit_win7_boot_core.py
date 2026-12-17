"""Read-only cross-check of the retained Win7 release ACPI boot core."""
from common import *
import pycdlib

source=WORKSPACE/'Windows7-SP1-x86-486-Pentium-ACPI-r6-rc2-direct-drivers.iso'
iso=pycdlib.PyCdlib();iso.open(str(source))
try:
    with iso.open_file_from_iso(joliet_path='/boot/ACPIBOOT.IMG') as f:core=f.read(1048576)
finally:iso.close()
vista=(ROOT/'media/iso-root/boot/ACPIBOOT.IMG').read_bytes()[:1048576]
result={'source':str(source),'read_only':True,'Win7_prepartition_boot_region_sha256':sha(core),'Vista_r12_prepartition_boot_region_sha256':sha(vista),'old_boot_regions_identical':core==vista,'Win7_ISO_modified':False,'native_no_CPUID_desktop_is_not_a_fresh_ISO_boot_test':True,'recommendation':'When preparing the Win7 auxiliary boot disk, port the legacy no-CR4 relocator fix and preserve Win7 GRLDR, menu and CPU selector.'}
report('Win7-boot-core-cross-check.json',result);print(json.dumps(result))
