# 86Box source correction

This directory exposes minimal source deltas and selected notes from the archived `86Box-CMPXCHG8B-source.zip`. [README.txt](README.txt) is the original full-package note. Its complete source/archive/replacement-file statements refer to that local ZIP: **the tarball, complete upstream replacement files and executable are not distributed here**.

The upstream project is [86Box/86Box](https://github.com/86Box/86Box). The historical base is version 6.0; the original source archive identity and all four original/replacement file hashes are in [source-manifest.json](source-manifest.json). Supply matching original sources; the applicator refuses other file hashes.

```powershell
python emulator/Apply-Patches.py --source D:\Sources\86Box-6.0
```

The applicator validates all four original inputs and reconstructs the exact historical outputs from [source-deltas.json](source-deltas.json), checking their hashes before writing. It changes CMPXCHG8B abort returns, BF-only UMC PCI HeaderType/ProgIF indices, the file-local 808x helper name and SetupAPI/WinMM linking. The isolated atomic change is [cmpxchg8b-abort.patch](cmpxchg8b-abort.patch).

The CMake replacement also records explicit LF-to-CRLF normalization to reproduce its historical byte identity without embedding unchanged upstream headers in the delta.

Build using CMake/Ninja, MinGW/Qt5, Release; the tested legacy engine uses `NEW_DYNAREC=OFF`. Recorded options are in [README.txt](README.txt). Dependencies, toolchains and ROMs are separate. The scripts in `local-workspace-tools` retain historical local paths and must be adapted before use.

The source changes retain the upstream [GPL license](COPYING) and leave the original source headers untouched when applied. Read [EMULADOR-CMPXCHG8B.md](EMULADOR-CMPXCHG8B.md) for observed coverage and limits. No new emulator build or guest-installation test was performed for publication.
