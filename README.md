# Windows Server 2008 on 486 / Pentium OverDrive

Portable ISO reconstruction, research sources and technical handoff for **Windows Server 2008 Enterprise Full SP2 x86 (6.0.6002.18005)** on an emulated 486-class platform. Latest historical media revision: **r2 RC1**.

**Installation is unfinished.** The Pentium OverDrive running the interpreter completed the first stage and booted the second stage. OOBE, desktop, final reboot and Server roles were not validated. The no-CPUID DX2 reached disk selection without a usable installation disk; it did not demonstrate stage two.

Start here: **[Technical handoff for Bob](HANDOFF-FOR-BOB.md)**. Contributions are welcome through pull requests; see [CONTRIBUTING.md](CONTRIBUTING.md).

## What is available

| Material | Location |
| --- | --- |
| Current status and next acceptance steps | [CURRENT-STATE.md](CURRENT-STATE.md) |
| Consolidated Spanish investigation, failures and offsets | [documentacion/INVESTIGACION.md](documentacion/INVESTIGACION.md) |
| Clean-checkout ISO build commands and exact input | [REPRODUCING.md](REPRODUCING.md) |
| Server media generators, integration and diagnostics | [historical/server2008-486](historical/server2008-486) |
| Inherited Vista patch generators and manifests | [historical/vista-base](historical/vista-base) |
| CPU/VM configurations used in the experiments | [historical/configuraciones-historicas](historical/configuraciones-historicas) |
| Host-side 86Box correction and exact source identities | [emulator](emulator) |
| Portable recovery builder source and resource manifest | [recovery](recovery) |
| Selected historical validation reports | [evidencias](evidencias) |
| Archive provenance and explicit privacy/packaging derivatives | [SOURCE-PROVENANCE.json](SOURCE-PROVENANCE.json) |

The guest ISO and host emulator have **separate fixes**. The host correction concerns CMPXCHG8B page-fault restart handling; it is not a Windows LSASS patch. The r2 guest correction fixes native-profile installation-media lookup.

## Generate the ISO from an original

The checkout includes all 58 reconstruction assets. On Windows x64 with 64-bit Python 3.11+, run:

```powershell
python -B build_iso.py --original "D:\ISO\en_windows_server_2008_with_sp2_x86_dvd_342333.iso" --output "D:\Tests\Server2008-r2.iso" --work-dir "D:\Tests\server2008-build-r2"
```

The builder checks the original identity and prepares pinned wimlib/pycdlib downloads automatically. It requires no folders from the author's PC, Vista/Windows 7 project, private recovery kit, compiler, WSL or administrator session. Output/work paths must be new and outside the repo; allow at least 15 GiB. See **[REPRODUCING.md](REPRODUCING.md)** for the exact source hash, offline mode, outputs and validation limits.

No Windows ISO, full Microsoft executable, installed HDD, RAM dump, account hive, ROM or prebuilt emulator is included. Component changes are compressed deltas against exact originals. Our launchers and the frozen GRUB/ACPI/blank-helper resources are included as compressed assets; their identities and licenses are documented.

The historical sources retain old paths for research, but the root `build_iso.py` uses the portable recovery engine. A new full Server-original build has not been rerun for this packaging update because the original ISO was not found; dependency preparation, assets and contract checks are independently testable.

All old Server VM disks and generated ISOs were intentionally removed after recovery verification. **There is no installed checkpoint to resume.** Continuing requires a blank target disk and a new installation.

## Scope that must be preserved

GRUB optical ACPI boot for the tested HOT-433A platform; PIT/clock handling; direct CX8/CAS64 patches and guarded fallback; CPU-family selection including no CPUID and the Pentium OverDrive exception. The tested 486 contract is UP, non-PAE, ordinary RAM and FPU present. The work does not establish SMP, MMIO or hardware-wide atomicity support.

Product validation was retained. No universal account, blank password policy or Server role configuration was imported from Vista/Windows 7. Historical CI observations do not establish signature enforcement.

Own original research code is offered under [MIT](LICENSE). Third-party 86Box files retain their [GPL license](emulator/COPYING); see [NOTICE.md](NOTICE.md). No Windows license is conveyed.
