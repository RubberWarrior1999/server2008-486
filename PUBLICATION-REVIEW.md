# Publication review — 2026-12-17

The full local recovery archive and ZIP remain unchanged. `SOURCE-PROVENANCE.json` distinguishes exact archive copies from explicit derivatives, including the new portable-runtime wiring. All 58 compressed assets retain the original package hashes.

Before publication, automatic approval rejected a push containing a SID from the original-media inventory and author email metadata from full upstream source copies. That commit was never pushed. The corrected public snapshot has a separate clean Git history.

Corrections and checks:

- Four SID occurrences in the original-media file inventory were replaced by a descriptive marker. No DPAPI key contents or account hives are published.
- The portable update also checks lowercase SID spellings: four verification keys in the recovery manifest now use a placeholder pinned to the original-media identifier's SHA-256. Output file names and bytes are unchanged; a different identifier fails comparison. Earlier history contained those original-distribution metadata keys, not a SID harvested from the user's installed machine.
- Complete upstream source replacements were removed from the public snapshot. Only the changed source lines are encoded in `emulator/source-deltas.json`; the upstream license and required attributions remain. Applying these deltas to matching upstream files reproduces the exact historical source hashes, including upstream headers on the user's own source tree.
- All four deltas were locally reconstructed against the retained upstream tar and matched the historical outputs byte for byte. The public verifier checks their identity bindings and encoding; it cannot reconstruct without external original source files.
- Text scans check product keys, common credential tokens, private-key headers, account SIDs and email addresses. The corrected selected text contains none of those matches.
- Python syntax, JSON decoding, public inventory hashes, original-source provenance and explicit derivative hashes are checked without importing historical modules.
- The portable update includes the complete compressed asset set, reviewed after decompression and including the embedded historical sources ZIP. No actual account SID, product key, private credential or personal account name was found. Syntactic email matches occurred only in XOR-encoded SYSTEM hive differences: inspection showed mangled registry/DLL-name byte artefacts, not email addresses or user data. They are not interpreted as plaintext or published as contact metadata.
- No screenshots, ROMs, Windows ISO/full Microsoft executable, installed disk, account hive, RAM image or prebuilt emulator is included. The frozen boot and blank-helper assets contain GRUB/ACPI/markers, with the corresponding-source links and licenses beside them.

These are publication checks. No new guest boot, emulator build or Windows installation was performed. Historical negative/inconclusive results remain recorded. The checks do not prove the research algorithms or emulated system correct.

The portable builder additionally passed seven contract tests and clean-checkout online/offline preparation plus a synthetic wimlib/WIMGAPI round trip. Runtime versions and limits are recorded in `BUILD-VALIDATION.json`; no original Server ISO was available for a new complete build.
