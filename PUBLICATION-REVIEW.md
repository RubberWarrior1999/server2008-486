# Publication review — 2026-12-17

The full local recovery archive and ZIP remain unchanged. The public snapshot contains 655 byte-identical archive text files and two explicit derivatives, with original/published hashes in `SOURCE-PROVENANCE.json`.

Before publication, automatic approval rejected a push containing a SID from the original-media inventory and author email metadata from full upstream source copies. That commit was never pushed. The corrected public snapshot has a separate clean Git history.

Corrections and checks:

- Four SID occurrences in the original-media file inventory were replaced by a descriptive marker. No DPAPI key contents or account hives are published.
- Complete upstream source replacements were removed from the public snapshot. Only the changed source lines are encoded in `emulator/source-deltas.json`; the upstream license and required attributions remain. Applying these deltas to matching upstream files reproduces the exact historical source hashes, including upstream headers on the user's own source tree.
- All four deltas were locally reconstructed against the retained upstream tar and matched the historical outputs byte for byte. The public verifier checks their identity bindings and encoding; it cannot reconstruct without external original source files.
- Text scans check product keys, common credential tokens, private-key headers, account SIDs and email addresses. The corrected selected text contains none of those matches.
- Python syntax, JSON decoding, public inventory hashes, original-source provenance and explicit derivative hashes are checked without importing historical modules.
- No screenshots, ROMs, Windows media/binaries, installed disks, RAM images, compiled tools, recovery binary assets or compressed component deltas are included.

These are publication checks. No new guest boot, emulator build or Windows installation was performed. Historical negative/inconclusive results remain recorded. The checks do not prove the research algorithms or emulated system correct.
