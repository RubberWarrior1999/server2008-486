# Windows Server 2008 on 486 / Pentium OverDrive

Research sources and technical handoff for **Windows Server 2008 Enterprise Full SP2 x86 (6.0.6002.18005)** on an emulated 486-class platform. Latest historical media revision: **r2 RC1**.

**Installation is unfinished.** The Pentium OverDrive running the interpreter completed the first stage and booted the second stage. OOBE, desktop, final reboot and Server roles were not validated. The no-CPUID DX2 reached disk selection without a usable installation disk; it did not demonstrate stage two.

Start here: **[Technical handoff for Bob](HANDOFF-FOR-BOB.md)**. Contributions are welcome through pull requests; see [CONTRIBUTING.md](CONTRIBUTING.md).

## What is available

| Material | Location |
| --- | --- |
| Current status and next acceptance steps | [CURRENT-STATE.md](CURRENT-STATE.md) |
| Consolidated Spanish investigation, failures and offsets | [documentacion/INVESTIGACION.md](documentacion/INVESTIGACION.md) |
| Public source / complete local recovery distinction | [REPRODUCING.md](REPRODUCING.md) |
| Server media generators, integration and diagnostics | [historical/server2008-486](historical/server2008-486) |
| Inherited Vista patch generators and manifests | [historical/vista-base](historical/vista-base) |
| CPU/VM configurations used in the experiments | [historical/configuraciones-historicas](historical/configuraciones-historicas) |
| Host-side 86Box correction and exact source identities | [emulator](emulator) |
| Portable recovery builder source and resource manifest | [recovery](recovery) |
| Selected historical validation reports | [evidencias](evidencias) |
| Archive provenance and explicit privacy/packaging derivatives | [SOURCE-PROVENANCE.json](SOURCE-PROVENANCE.json) |

The guest ISO and host emulator have **separate fixes**. The host correction concerns CMPXCHG8B page-fault restart handling; it is not a Windows LSASS patch. The r2 guest correction fixes native-profile installation-media lookup.

## Reproduction limits

This is a **source and evidence repository**, not a ready-to-run ISO kit. It contains no Windows ISO, installed HDD, RAM dump, Windows executable, ROM, prebuilt emulator, recovery binary asset or compressed component delta. The exact original Windows media must be supplied separately. See [REPRODUCING.md](REPRODUCING.md) before using any build script.

Historical scripts retain their original workspace paths and dependencies. They are published for review and porting, not presented as a one-command clean-checkout build. A separately retained, locally verified recovery package can reconstruct the media; its required assets and tools are not all distributed here.

All old Server VM disks and generated ISOs were intentionally removed after recovery verification. **There is no installed checkpoint to resume.** Continuing requires a blank target disk and a new installation.

## Scope that must be preserved

GRUB optical ACPI boot for the tested HOT-433A platform; PIT/clock handling; direct CX8/CAS64 patches and guarded fallback; CPU-family selection including no CPUID and the Pentium OverDrive exception. The tested 486 contract is UP, non-PAE, ordinary RAM and FPU present. The work does not establish SMP, MMIO or hardware-wide atomicity support.

Product validation was retained. No universal account, blank password policy or Server role configuration was imported from Vista/Windows 7. Historical CI observations do not establish signature enforcement.

Own original research code is offered under [MIT](LICENSE). Third-party 86Box files retain their [GPL license](emulator/COPYING); see [NOTICE.md](NOTICE.md). No Windows license is conveyed.
