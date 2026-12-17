#!/bin/bash
set -euo pipefail
export LD_LIBRARY_PATH=/mnt/c/Users/user/Downloads/vista-overdrive-acpi/tools/root/usr/lib/x86_64-linux-gnu
/mnt/c/Users/user/Downloads/vista-overdrive-acpi/tools/root/usr/bin/grub-mkimage -d /mnt/c/Users/user/Downloads/vista-486-r13/grub-i386-pc -O i386-pc -p '(hd0,msdos1)' -c /mnt/c/Users/user/Downloads/vista-486-r13/grub-entry.cfg -o /mnt/c/Users/user/Downloads/vista-486-r13/bin/grub-no-cr4.core biosdisk part_msdos fat normal acpi mmap lsacpi ntldr echo sleep halt reboot chain search search_fs_file test hexdump lsmmap memrw configfile
