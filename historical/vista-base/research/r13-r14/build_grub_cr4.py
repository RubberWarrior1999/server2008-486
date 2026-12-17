"""Legacy, BIOS/non-PAE GRUB relocator fix. Does not patch Windows or emulator."""
from prepare_media import *
import shutil,subprocess

def main():
    module=VISTA/'tools/root/usr/lib/grub/i386-pc';out=ROOT/'grub-i386-pc'
    if not out.exists():shutil.copytree(module,out)
    raw=(module/'relocator.mod').read_bytes();pattern=bytes.fromhex('0f20e083e0df0f22e0')
    offset=1030;assert raw[offset:offset+9]==pattern
    # The i386 BIOS profile never enables PAE, has <4GiB RAM and cannot enter
    # a PAE OS. Omitting the redundant CR4.PAE clear avoids #UD on early 486.
    patched=raw[:offset]+b'\x90'*9+raw[offset+9:];(out/'relocator.mod').write_bytes(patched)
    cfg=ROOT/'grub-entry.cfg';cfg.write_text('configfile (hd0,msdos1)/G2VISTA\n',encoding='ascii')
    root='/mnt/c/Users/user/Downloads/vista-486-r13'
    script=f'''#!/bin/bash
set -euo pipefail
export LD_LIBRARY_PATH=/mnt/c/Users/user/Downloads/vista-overdrive-acpi/tools/root/usr/lib/x86_64-linux-gnu
/mnt/c/Users/user/Downloads/vista-overdrive-acpi/tools/root/usr/bin/grub-mkimage -d {root}/grub-i386-pc -O i386-pc -p '(hd0,msdos1)' -c {root}/grub-entry.cfg -o {root}/bin/grub-no-cr4.core biosdisk part_msdos fat normal acpi mmap lsacpi ntldr echo sleep halt reboot chain search search_fs_file test hexdump lsmmap memrw configfile
'''
    (ROOT/'build-grub-cr4.sh').write_text(script,newline='\n')
    report('grub-cr4-patch.json',{'source':str(module/'relocator.mod'),'source_sha256':sha(raw),'file_offset':offset,'text_section_offset':offset-0x34,'before':pattern.hex(),'after':(b'\x90'*9).hex(),'patched_sha256':sha(patched),'runtime_fault_address':'0x8092','profile':'i386 BIOS, RAM below4GiB, PAE never enabled; no x86_64/PAE boot','native_PAE_handoff_supported':False,'boot_validated':False})

if __name__=='__main__':main()
