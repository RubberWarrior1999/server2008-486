"""Integrate tested Winload signature-status filtering into selected source copies."""
import build_media_r8 as builder
from common import WORKSPACE
builder.REVISION='r12';builder.PARENT='r11'
builder.WORK=builder.RUN/'media-r12'
builder.OUTPUT=WORKSPACE/'Windows-Vista-SP2-x86-486-ACPI-r12.iso'
builder.FIX_REPORT='loader-signature-r12-components.json'
builder.FIX_STATUS='loader_r12_signature_filter_tested'
builder.SCOPE='r11 retained, including repaired BOOTMGR envelope. Experimental Winload filters only INVALID_IMAGE_HASH status at its original failure-filter routine; other statuses and format/checksum paths retained. No Test Mode. Both boot images and installed/source Winload copies updated; compact boot WIM keeps boot index 2. Full clean-install validation pending.'
if __name__=='__main__':builder.main()
