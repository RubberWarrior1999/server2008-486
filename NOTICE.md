# Provenance and licensing

The archive was retained on December 3, 2026; this publication was prepared on December 17, 2026. [SOURCE-PROVENANCE.json](SOURCE-PROVENANCE.json) records original SHA-256 and explicitly marks privacy/packaging/portable-runtime derivatives with published hashes. The portable builder now includes the frozen compressed recovery assets, also inventoried in `recovery/ASSETS.json`.

The root MIT license covers the author's own original research scripts and documentation. It does not relicense third-party code, Microsoft-derived byte excerpts, file identities, or third-party interfaces/material embedded in research evidence.

86Box-derived source changes in `emulator/source-deltas.json` and `emulator/cmpxchg8b-abort.patch` retain the upstream GPL terms; the license is reproduced at `emulator/COPYING`. Full upstream files are not redistributed here. The original source attribution includes David Hrdlicka and Miran Grca; applying the deltas to upstream sources preserves those sources' copyright/contact headers. Other 86Box patch/source references remain subject to those terms. WIM/ISO dependencies and the full upstream source tarball are not vendored here. Obtain dependencies under their respective licenses.

No full Microsoft operating-system executables, ISO media, installed disks, RAM images, activation keys, ROMs, screenshots or prebuilt emulator are included. Microsoft component changes are supplied as hash-guarded XOR deltas requiring the exact original input. Custom launchers and frozen boot/blank-helper resources are supplied as compressed full assets. No Windows license or activation entitlement is provided.

The frozen GRUB/GRUB4DOS boot resources retain their respective GPL licenses. Corresponding upstream sources, Ubuntu packaging/build rules, exact public download identities, our modifications and configuration are linked next to the assets in `boot-sources/README.md`; license texts are included there. The original `/IORW` module matches the pinned Ubuntu package. The source-download helper does not require access to the author's files.

wimlib and pycdlib are obtained by the user from their public providers using the pinned lock. They are not installed system-wide or vendored into Git history; the cache preserves their upstream license files. No dependency is fetched from a private account or bearer URL.

Large Windows-resource hash inventories and instruction-byte/offset tables are research evidence. Absolute paths in archived sources refer to removed historical workspaces. The supported root `build_iso.py` uses relative repo resources and a user-selected dependency cache instead of those paths.
