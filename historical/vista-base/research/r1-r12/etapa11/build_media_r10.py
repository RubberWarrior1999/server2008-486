"""Build r10 with all tested mode-2 retry consumers and compact boot WIM."""
import build_media_r8 as builder
from common import WORKSPACE
builder.REVISION='r10';builder.PARENT='r9'
builder.WORK=builder.RUN/'media-r10'
builder.OUTPUT=WORKSPACE/'Windows-Vista-SP2-x86-486-ACPI-r10.iso'
builder.FIX_REPORT='pit-r10-components.json';builder.FIX_STATUS='pit_r10_components_tested'
builder.SCOPE='r9 clock preserved plus bounded retry for mode-2 zero/reload+1 on PIT2 and HAL-owned PIT0, in HAL/Winload/BOOTMGR. Kernel/NTDLL unchanged; compact two-image boot WIM, boot index2.'
if __name__=='__main__':builder.main()
