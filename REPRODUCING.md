# Reproduction: inputs, supplied sources and missing assets

## Exact Windows input

| Field | Value |
| --- | --- |
| Original filename | `en_windows_server_2008_with_sp2_x86_dvd_342333.iso` |
| Size | 2,032,248,832 bytes |
| SHA-256 | `9fa2bc8eeb4e8d0d594ba6a199709db2cc79da37cdec549b047516999ff15bed` |
| SHA-1 | `49d0d6917c1256fe81048d414fa473bbc76a8724` |
| Edition | Enterprise Full, original install.wim index 2, exported as index 1 |

Supply your own original media. No Windows ISO or download service is provided here.

## What can be reproduced from this checkout alone

- Review the Server/Vista generators, direct-CX8 emitters, CPU selector, ACPI/clock decisions and source-lookup fix.
- Verify published text hashes, Python syntax, JSON validity, provenance and the patched emulator source identities with `python scripts/verify_publication.py`.
- Apply the minimal four-file 86Box source deltas to matching original sources, reproducing the historical replacement hashes. Build tools, dependencies and ROMs remain external; see [emulator/README.md](emulator/README.md).

No script in this checkout is presented as an automatic complete ISO build without additional inputs.

## Complete local recovery package

The separately retained package is `Server2008-486-Recuperacion-20261203`. Its sibling ZIP has SHA-256 `cef375fba57a3963a34df61430237084e27ee6e500a51e5c8f20052a8f13829c` (119,994,412 bytes).

The portable builder sources are preserved under [recovery/scripts](recovery/scripts), with their [resource manifest](recovery/recovery.json). In the complete package, they operate relative to the package root and require:

- All **58** referenced `patches/*.zlib` assets, including exact component XOR deltas, custom launchers, the ACPI/GRUB boot image and the new blank swap-helper image.
- The original package's wimlib executable/dependencies and pycdlib dependency tree. The recorded pycdlib version is 1.22.0.
- Windows WIMGAPI and 64-bit Python 3.11 or later.
- The exact original ISO above, fresh output/work paths and roughly 15 GiB or more of free workspace, plus space for a new VM disk.

**Those binary assets and bundled dependencies are not in this public repository.** The original full-kit instructions are retained as [documentacion/REGENERACION.md](documentacion/REGENERACION.md); their references to “included” tools/files describe that original package, not this checkout. Likewise [recovery/ARCHIVE-README.md](recovery/ARCHIVE-README.md) is an archived document.

If the complete package is available separately, run its own verifier and builder **from that package**, not from this partial source mirror:

```powershell
python "D:\Server2008-486-Recuperacion-20261203\scripts\verificar_paquete.py"
python "D:\Server2008-486-Recuperacion-20261203\scripts\regenerar_iso.py" `
  --original "D:\ISO\en_windows_server_2008_with_sp2_x86_dvd_342333.iso" `
  --output "D:\Tests\Server2008-r2.iso" `
  --work-dir "D:\Tests\build-r2" --revision r2
```

The original package's verifier uses its own `FILES-SHA256.json`. That original inventory is not the public snapshot inventory. Do not run its one-time capture script `preparar_recuperacion.py` against deleted workspaces.

The historical recovery reconstruction verified all six WIM resource trees, four WIM containers, 795 ISO payloads, aliases and the boot catalog. Container GUIDs/layout can change, so exact file-resource reproduction does not promise a historical whole-ISO hash.

| Historical media | Bytes | SHA-256 |
| --- | ---: | --- |
| r1 | 3,475,226,624 | `a4b1df962ca18e11197bdfff6ff3654f3c6f405cb774255ae56f84b4d86c3ee9` |
| r2 RC1 | 3,475,220,480 | `bc2add6dcfc5c461eb62cd9fc6dbac1f7d2bbd84fc5c87bd389649713c69a27c` |
| Verified recovery reconstruction | See archived report | `f149d4c0715f340d854afee2811e96e2e463a6d163d13561f0ceb165cebf1c1b` |

These are identities of historical outputs, not files downloadable from this repo or a claim that installation finished.

## Porting the historical generators

[historical/server2008-486](historical/server2008-486) records audit, payload selection, BCD/SYSTEM changes, WIM integration, media mastering and r2 lookup correction. [historical/vista-base](historical/vista-base) contains inherited generators/manifests. Paths such as `C:\Users\user\Downloads`, the old `vista-486-r13` workspace and frozen Vista WIM inputs are historical dependencies, not files magically restored by cloning.

The public port still needs an explicit dependency/input layer and a way to generate or supply each omitted custom asset from licensed sources. Preserve the pinned input/output hashes while doing this. The resource manifest identifies expected operations; it cannot reconstruct the omitted bytes by itself. The large binary-equivalent `SERVER-DELTA-OFFSETS.zip` is also omitted; the inherited surgical offset tables, Server fix sources and component/resource identities are available instead.

## New installation acceptance

Follow [HANDOFF-FOR-BOB.md](HANDOFF-FOR-BOB.md). Create a new target disk; there is no saved stage-two disk. Validate the guest-media fix and host-emulator fix independently. Keep an interpreter control, then test the corrected dynarec. Capture precise failures and continue through OOBE, desktop and a further reboot before claiming a completed install.
