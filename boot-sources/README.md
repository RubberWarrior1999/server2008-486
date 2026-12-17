# Frozen boot assets and corresponding sources

The portable ISO builder preserves the historical optical GRUB/ACPI/GRUB4DOS chain byte for byte. It does not compile or upgrade a bootloader on Bob's machine. The exact compressed assets and output hashes are in [../recovery/ASSETS.json](../recovery/ASSETS.json).

The GNU GRUB base is the Ubuntu `grub2` **2.14-2ubuntu2** package set. The retained package changelog was checked, and the embedded `/IORW` module matches the package's original `iorw.mod` SHA-256 `b4269f0ba5b21e7b1585e108b6f9086fb6ba6ea476b6d17a47c6a2e833cba388`. The custom non-PAE relocator change and CPU selector are separate recorded modifications.

Corresponding upstream source is available from the following public servers, with exact sizes and SHA-256 pinned in [upstream.lock.json](upstream.lock.json):

- [GNU GRUB 2.14 upstream source](https://archive.ubuntu.com/ubuntu/pool/main/g/grub2/grub2_2.14.orig.tar.xz).
- [Ubuntu 2.14-2ubuntu2 packaging, patches and build rules](https://archive.ubuntu.com/ubuntu/pool/main/g/grub2/grub2_2.14-2ubuntu2.debian.tar.xz).
- [GRUB4DOS 0.4.4 release source](https://downloads.sourceforge.net/project/grub4dos/GRUB4DOS/grub4dos%200.4.4/grub4dos-0.4.4-src.zip).

To download and verify those sources without using any original project folder:

```powershell
python scripts/fetch_boot_sources.py --directory D:\Sources\server2008-boot
```

This source download is separate from the ISO build dependencies. GNU GRUB retains [GPL-3-or-later](COPYING-GRUB2); GRUB4DOS retains [GPL-2-or-later](COPYING-GRUB4DOS). Original author notices remain in those upstream sources. No upstream author contact metadata is copied into the repository's own source files.

Our changes and build parameters are published here:

- [Relocator modification and GRUB core build command](../historical/vista-base/research/r13-r14/build_grub_cr4.py), including the exact `grub-mkimage` module list and nine-byte replacement at relocator offset `0x406`.
- [Core embedding](../historical/vista-base/research/r13-r14/embed_grub_cr4.py).
- [GRUB4DOS checktype selector patch](../historical/vista-base/research/r13-r14/grub_cpu_selector.py), [router generator](../historical/vista-base/research/r13-r14/cpu_route.py), and [bootstrap assembly/integration](../historical/vista-base/research/r13-r14/build_cpu_bootstrap.py).
- The exact [G2VISTA configuration](G2VISTA.txt) and [Server menu](MENU.LST.txt) from the frozen boot image. G2VISTA includes the board-specific ACPI/FACS seed and checks. Its inherited Vista wording is historical; the Server menu identifies the target correctly.

These historical GRUB rebuild scripts describe the original Linux build and retain old local path names. They are reviewable source/build records, not dependencies of `build_iso.py`. An exact bootloader rebuild needs the pinned upstream/package tools and adaptation of those workspace roots; the ISO builder instead reconstructs the already frozen and hash-verified boot image shipped as a compressed asset.

Do not replace the HOT-433A tables, PIT handling, CR4 guard or family/OverDrive selector as part of an unrelated setup fix. Physical hardware and other boards remain unvalidated.
