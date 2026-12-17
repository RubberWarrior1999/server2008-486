# Build the ISO from an original DVD

The public checkout contains the manifest, all **58 hash-pinned compressed assets**, and a Windows entry point that downloads its two pinned dependencies automatically. It does not use a Vista project, a Windows 7 project, the author's recovery folder, WSL, Offreg, installed guest disks or files from the author's PC.

## Requirements

- Windows x64 with the WIMGAPI file-reading exports available, and **64-bit Python 3.11 or later**. Windows 11 x64 is the checked host. No administrator session is needed.
- The exact original ISO identified below. No Windows media or activation key is downloaded or distributed by the builder.
- At least **15 GiB** free for a full build; keep the output and working directory outside the repository.
- Internet on the first run to obtain pinned [wimlib 1.14.5](https://wimlib.net/downloads/) and [pycdlib 1.22.0](https://pypi.org/project/pycdlib/1.22.0/). URLs, sizes and SHA-256 are fixed in [dependencies.lock.json](dependencies.lock.json).

| Original input | Value |
| --- | --- |
| Filename | `en_windows_server_2008_with_sp2_x86_dvd_342333.iso` |
| Size | 2,032,248,832 bytes |
| SHA-256 | `9fa2bc8eeb4e8d0d594ba6a199709db2cc79da37cdec549b047516999ff15bed` |
| SHA-1 | `49d0d6917c1256fe81048d414fa473bbc76a8724` |
| Edition | Enterprise Full SP2 x86, 6.0.6002.18005; source install.wim index 2 exported as index 1 |

Renaming a different ISO does not make it compatible. Other languages, architectures, editions and source revisions are not accepted.

## Build from a clean checkout

Download the repository ZIP and extract it, or clone it. Open PowerShell in its root. Adjust these example media/output paths:

```powershell
python -B build_iso.py `
  --original "D:\ISO\en_windows_server_2008_with_sp2_x86_dvd_342333.iso" `
  --output "D:\Tests\Server2008-Enterprise-486-r2.iso" `
  --work-dir "D:\Tests\server2008-build-r2"
```

The output ISO, its `.sha256` sidecar and the working directory must be new. The builder refuses to overwrite existing results. It checks the original size/hash before preparing tools or creating the work directory. The original is opened read-only.

Dependencies are downloaded from their public providers, checked against the lock, and extracted into `.cache` in the checkout. They are not installed system-wide. Their original license/metadata files remain in that local cache. No `pip`, compiler, ADK, private download URL, Drive access or registry/BCD changes on the host are required.

To prepare and check the repo without an original ISO:

```powershell
python -B build_iso.py --prepare-only
```

To build offline after preparation, add `--offline`. An alternative persistent cache can be chosen with `--cache-dir "D:\Build-tools\server2008"`; it must be outside the new work directory. Missing or changed cached downloads/tools are rejected.

## Verification and outputs

The builder verifies:

1. Original ISO and original boot/install WIM identities.
2. Every compressed delta, original component hash and reconstructed output hash.
3. Four output WIMs and all six image resource trees, plus preserved Server components and Enterprise edition.
4. All 795 ISO payloads, ISO9660/Joliet aliases and El Torito HDD-emulation catalog.

It creates the ISO, an adjacent SHA-256 text file, and `<work-dir>\verification.json`. The work directory retains logs, patched payloads and the newly reconstructed `Server2008-486-swap-256MB.img`. The latter is an optional marked helper, **not an installed Windows disk**. Do not install Windows onto that 256 MiB helper.

Additional modes:

```powershell
# Reconstruct/hash-check the patches from the original without producing final WIMs/ISO:
python -B build_iso.py --original "D:\ISO\original.iso" --output "D:\Tests\unused.iso" --work-dir "D:\Tests\patch-check" --check-only

# Repeat final readback of a completed build:
python -B build_iso.py --original "D:\ISO\original.iso" --output "D:\Tests\Server2008-Enterprise-486-r2.iso" --work-dir "D:\Tests\server2008-build-r2" --verify-only
```

`--revision r1` is available only for historical comparison; r2 is the default and retains the native source-lookup correction. If a build fails, preserve its logs. A new run needs fresh paths; do not silently reuse partial WIMs.

## What is preserved

The assets reconstruct the recorded r1/r2 component bytes, including GRUB optical ACPI, the CR4 guard, PIT/clock handling, direct CX8/CAS64 changes, guarded fallback and the CPU selector with the P24T exception. Native/patched profiles and Server-specific account/product policies remain as documented in [HANDOFF-FOR-BOB.md](HANDOFF-FOR-BOB.md).

The binary delta bases come from the exact original media. The public assets include our small WinPE launchers and a frozen GRUB/ACPI image, plus a blank auxiliary image; they do not include full Microsoft executables, installed disks, account hives or RAM dumps. See [boot-sources](boot-sources) for upstream sources/licenses and our boot modifications. The archived sources ZIP included on the generated DVD is a historical source snapshot, not the current entry point.

**The host 86Box correction is separate.** Building an ISO does not correct an unpatched dynarec. See [emulator/README.md](emulator/README.md) and the handoff before testing P24T.

## Limits of the evidence

The historical recovery engine reconstructed and checked all six images, four WIMs and 795 ISO payloads against the retained references. The public packaging adds pinned dependency preparation and portable runtime paths. Preparation, offline reuse, asset identities and the new contract tests can be checked without Windows media.

[BUILD-VALIDATION.json](BUILD-VALIDATION.json) records the clean-folder checks and their limits. The downloaded wimlib executable/DLL and all 16 pycdlib modules match the historical tool copies byte for byte. A clean exported checkout, initially without any cache and launched from an unrelated directory, passed online preparation, offline reuse, the synthetic WIM round trip and the snapshot verifier.

```powershell
python -B -m unittest -v test_portable_builder
python -B scripts/smoke_wim.py --directory "D:\Tests\synthetic-wim-probe"
```

The seven offline contract tests passed, and a small synthetic WIM was captured/verified with the downloaded wimlib and read/enumerated through WIMGAPI using the portable scratch path. These checks do not build or boot Windows Server. `smoke_wim.py` expects dependencies to have been prepared already, creates a new directory and uses no Windows ISO.

Four original-media resource names in the public manifest use a SID placeholder. Comparison accepts only the identifier with the pinned SHA-256; a different identifier still fails the resource-tree check. This affects verification keys only: no path inside an output WIM is renamed, and all component/resource hashes are unchanged.

A new complete build from the exact Server original could not be repeated for this packaging update because that original was not found locally or in the Drive searches. This is recorded explicitly; it is not a fresh ISO-build or installation success claim. The generated resource checks remain mandatory when Bob supplies his original.

WIM GUIDs/resource layout/metadata may differ across reconstructions, so the whole historical ISO hash is not promised. Historical r2 RC1 SHA-256 was `bc2add6dcfc5c461eb62cd9fc6dbac1f7d2bbd84fc5c87bd389649713c69a27c` (3,475,220,480 bytes). A different container hash alone does not establish incorrect component bytes.

There is no installed checkpoint to resume. The best historical milestone remains stage-two boot on P24T interpreter; OOBE, desktop, final reboot and roles remain pending. Follow the handoff for acceptance.
