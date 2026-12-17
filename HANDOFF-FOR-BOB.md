# Technical handoff for Bob Pony

## The result to continue

Target: Windows Server 2008 **Enterprise Full SP2 x86**, 6.0.6002.18005. This is a Vista-era NT 6.0 port, rather than Windows Server 2008 R2.

The P24T interpreter run completed file expansion / first-stage setup and booted the second-stage “Please wait while Windows sets up your computer” screen. The experiment ended before a complete installation was established. The last media revision was **r2 RC1**. No installed disk survives: the recovery package was verified and the large experiment files were deliberately deleted on December 3, 2026.

| CPU / execution engine | Observed result |
| --- | --- |
| Intel 486DX2 without CPUID | Setup reached disk selection; only the 256 MiB helper was present, so there was no usable Windows target |
| Pentium OverDrive 83.333 MHz, interpreter | Stage one complete; second-stage boot observed |
| P24T, original dynarec | LSASS failed; a CMPXCHG8B fault-restart defect was reproduced separately |
| P24T, corrected legacy dynarec | Passed LSASS/Next, product validation, EULA, disks and installation start |
| P24T, corrected new dynarec + corrected UMC | Passed validation, EULA, disks and installation start |

These observations do not prove OOBE, desktop, final reboot, roles, physical hardware or long-term stability. Reconstruction and emulator microtests are separate evidence.

## Guest media: retain these decisions

The inherited platform is Shuttle HOT-433A, `hot433a_v451pg`, internal FPU, 256 MiB, S3 Trio64 PCI and IDE. ACPI tables are board-specific. Optical El Torito HDD emulation launches GRUB; preserve this route until an alternative has been tested against the same cases. One exact early CR4 access sequence in the ACPI relocator was replaced at file offset `0x406`:

```text
0F 20 E0 83 E0 DF 0F 22 E0  ->  90 90 90 90 90 90 90 90 90
```

That offset applies only to the recorded module identity, not arbitrary GRUB builds.

The selector first tests whether CPUID is available, then leaf 1 and CPU family:

| Detection | Route |
| --- | --- |
| No CPUID, no usable leaf 1, or family <= 4 | Patched 486 components / `sources` WIMs |
| Family >= 5 | Native profile / `NATIVEX` WIMs |
| `GenuineIntel`, family 5, model 3, any stepping | Pentium OverDrive exception; native profile with its HAL/PM adapter |

The selector is not based on stepping alone. The native profile preserves the original kernel, NTDLL, CI and CAS drivers, but still has boot admission changes, a pre-P6 microcode guard and the P24T clock adapter. It is not an entirely stock boot chain. Changing CPU after installation does not replace the installed profile files.

The 486 profile has **55 direct kernel CAS64 sites**, **150 direct sites in 14 drivers**, four direct NTDLL heap CAS sites, and a resident guarded fallback. Vista's 15-driver/180-site count must not be claimed for Server: `ecache.sys` is absent here. Another 102 candidates across 15 driver identities were not directly transformed. Keep the fallback's admission/rejection checks; the scan does not prove every site is reachable code.

Preserve the UP/non-PAE/ordinary-RAM restriction, interrupt state, memory permissions, alignment admission, MDL/SEH behavior and exception semantics. Software CAS here is not a claim of SMP/bus/MMIO atomicity. The whole-image pageable MSRPC dispatcher was excluded. Private kernel/HAL aliases are `nt486krn.exe` and `hal486.dll`.

Retain the paired PIT and clock changes: the inherited QPC contract uses **1,193,182 Hz**, with a synthetic **100 MHz** clock on the 486 path. The P24T native HAL/PM route uses PIT-calibrated TSC reads. Do not replace the clock simply because another platform boots.

The CI initialization ordering change precedes PE-worker/catalog-lock work, preserving real failure returns; there is no APC-counter reset workaround. CI was observed disabled in the P24T test, so enforcement must not be inferred from a successful boot.

Server's SAM, SECURITY, SOFTWARE, account/product/role policies were preserved. SYSTEM was changed only for diagnostic AutoReboot behavior. WinSAT was absent and was not imported. No PIDGENX patch was made.

## r2 guest fix: native installation-media lookup

The native WinPE boots `NATIVEX/boot.wim`, while Setup's media-description lookup still expected the `Sources` boot-WIM XML. The r2 change is confined to `sources/winsetup.dll` in **native boot.wim index 2**. The returned Setup directory remains `D:\Sources` in the recorded test.

| Identity / location | Value |
| --- | --- |
| Original SHA-256 | `36211bdb05d787231c47a9bb823055ede7fa34450389c790fdecbf89d1acaa9d` |
| Patched SHA-256 | `bc553a0ace2e434f312afd1813d3bf356b3ff3543c6534f0d1c904782e12c9e0` |
| Operand site RVA / file offset | `0xAB545` / `0xAAB45` |
| Original bytes | `68 90 CC E9 2E` |
| Replacement bytes | `68 00 10 FF 2E` |
| Added UTF-16 string RVA | `0x171000`, `..\NATIVEX\boot.wim` |

The operand relocation was preserved, bound-import content was relocated unchanged and three ASLR bases were checked. See [the generator](historical/server2008-486/dynarec-investigation/fix_native_source_lookup.py) and [recorded evidence](evidencias/source-lookup-patch.json).

## Host emulator: a separate correction

In 86Box 6.0 `src/cpu/x86_ops_atomic.h`, four read/write-abort exits in `opCMPXCHG8B_a16` / `opCMPXCHG8B_a32` return **1 instead of 0**, so a fault ends the generated block. Ordinary success/mismatch handling is retained. See [the small patch](emulator/cmpxchg8b-abort.patch), [exact source manifest](emulator/source-manifest.json) and [emulator instructions](emulator/README.md).

The isolated tests cover read-page-fault restart with 16/32-bit addressing and recorded nonfault controls. They are not an exhaustive proof of cross-page writes, every flag or memory atomicity. Both corrected dynarecs passed the observed LSASS/Next barrier. A full causal trace of every preceding LSASS heap corruption write was not obtained; kernel layout changes that merely hid the crash were rejected as fixes.

The UMC BF port also needs correct HeaderType/ProgIF array indices: `[0][0x0E]=0x80` and `[1][0x09]=0x00`, conditional on the BF device identity. Earlier wrong indices `[0][0x12]` / `[1][0x0D]` lost IDE/DVD devices. AF/F behavior was preserved. The four-file source bundle also records a file-local 808x helper rename and SetupAPI/WinMM linking for the local MinGW build.

Long product-validation waits occurred with both engines. Server and Vista used identical PIDGENX input bytes; the arithmetic observations do not establish Server-specific code or a complete-install performance comparison. Fast-forward percentages are not wall-clock benchmarks.

## What would help next

1. Follow [REPRODUCING.md](REPRODUCING.md): the public root `build_iso.py` now includes all frozen assets and prepares pinned dependencies from an exact original ISO. No author's project folders are required. Record the mandatory build verification output; a new full Server-original build was not rerun for this packaging update because the original was unavailable.
2. Use a **new 20 GiB target HDD**, plus the optional separate 256 MiB marked swap helper. Keep the helper out of the Windows target role. Keep optical ACPI boot across Setup restarts.
3. Establish the P24T interpreter control first, then the corrected dynarec. Record stage-two restarts, exact failure status/parameters and relevant Setup logs. Retain failed cases, rather than changing several components at once.
4. Complete OOBE under Server's native account/password rules, enter the desktop and reboot. Test roles separately after this baseline.
5. Repeat from a blank disk on DX2 without CPUID. A P24T-installed disk booted on DX2 is not a fresh-install selector test.

A pull request should state the exact input hashes, CPU/machine/engine, profile chosen, changed components and observed milestone. Preserve the PIT, direct-CX8, fallback and OverDrive contracts while testing any ACPI alternative independently.
