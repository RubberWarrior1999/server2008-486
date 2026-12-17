86Box 6.0: CMPXCHG8B page-fault restart correction

Includes the original upstream source archive and four exact source replacements.
No Microsoft Windows binaries, ISO, disk images, ROMs or memory dumps are included.

Extract the archive, then run:
  python Apply-Patches.py --source path/to/86Box-6.0

The Python script uses only the standard library and validates every input before
writing any file. Original and patched hashes are in source-manifest.json.
The four changes are CMPXCHG8B abort returns, BF-only UMC HeaderType/ProgIF,
renaming the file-local 808x access() helper for current MinGW, and explicitly
linking SetupAPI/WinMM. The UMC structure starts its PCI array at offset four.

Configure with CMake + Ninja + MinGW/Qt5, Release, NEW_DYNAREC=OFF,
STATIC_BUILD=OFF, OPENAL=ON, RTMIDI=OFF, FLUIDSYNTH=OFF, MUNT=OFF,
DISCORD=OFF, DEBUGREGS486=ON, GDBSTUB=OFF. Dependencies and toolchain are
external. build_new_engine.ps1 records the paths used in the local workspace.

Atomic tests cover restart after a read page fault with 16/32-bit addressing.
The compiled UMC reset test stubs device helper effects. Windows Setup testing
is separate; consult EMULADOR-CMPXCHG8B.md for the current observed outcome.
The upstream license is included as COPYING and in the source archive.
