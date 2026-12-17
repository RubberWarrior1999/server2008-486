"""Use the verified media builder with the r9 boundary-retry component set."""
import build_media_r8 as builder
from common import WORKSPACE
builder.REVISION='r9';builder.PARENT='r8'
builder.WORK=builder.RUN/'media-r9'
builder.OUTPUT=WORKSPACE/'Windows-Vista-SP2-x86-486-ACPI-r9.iso'
builder.FIX_REPORT='pit-r9-components.json';builder.FIX_STATUS='pit_r9_components_tested'
builder.SCOPE='r8 clock preserved plus bounded re-read of ambiguous mode-3 zero/OUT boundary in HAL, Winload and BOOTMGR. Kernel/NTDLL unchanged; compact boot WIM with both images and boot index 2.'
if __name__=='__main__':builder.main()
