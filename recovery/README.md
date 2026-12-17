# Portable recovery engine and assets

This folder now contains the complete frozen 58-asset set referenced by `recovery.json`. Use **[../build_iso.py](../build_iso.py)** from the repo root; it prepares pinned tools and supplies portable tool/scratch paths to this engine.

See [../REPRODUCING.md](../REPRODUCING.md) for the exact original ISO and complete commands. `ASSETS.json` inventories compressed sizes/hashes and reconstructed identities. Microsoft components are reconstructed from the original input; the original ISO is not shipped.

The compressed boot resources retain their upstream licenses. Corresponding source downloads, pinned hashes, our modifications and license texts are provided at [../boot-sources](../boot-sources).

`ARCHIVE-README.md` and `../documentacion/REGENERACION.md` describe the older complete local recovery package. Their old tool paths are historical. The old `verificar_paquete.py` expects that package's original inventory; for this repo use `python scripts/verify_publication.py` from its root. Do not run the one-time capture script `preparar_recuperacion.py` against deleted workspaces.
