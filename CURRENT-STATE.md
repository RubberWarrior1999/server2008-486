# Current state — 2026-12-17

This publication preserves the research state from December 3, 2026. No VM, ISO build or new installation test was run for publication.

- Latest historical media: r2 RC1. Enterprise Full SP2 x86 only.
- Best installation milestone: P24T interpreter completed stage one and booted stage two. Complete installation remains pending.
- Corrected dynarecs passed the prior LSASS/Next barrier and started installation; stage-two completion with them remains unverified.
- DX2/no-CPUID reached disk selection without a usable installation target.
- The complete local recovery package was reconstructed and verified historically. The public repo now includes all 58 frozen compressed assets and `build_iso.py`, with pinned public tool downloads and portable runtime paths.
- No installed Server checkpoint survives the authorized December 3 cleanup.
- Public dependency preparation and asset verification pass. A new complete build from the exact Server original was not repeated: the source ISO was not found locally, in Drive metadata searches or among root ISO names on G:. This is an input limitation, not an installation result.
- Seven offline contract tests and a synthetic wimlib/WIMGAPI round trip pass. Original-media SID verification keys are represented by hash-pinned placeholders without changing generated files.
- A clean export with an empty cache, launched from an unrelated working directory, passed public downloads, offline reuse, the synthetic WIM probe and the snapshot verifier. The pinned wimlib executable/DLL and all 16 pycdlib modules match the historical tools. See `BUILD-VALIDATION.json`.
- Next: review [REPRODUCING.md](REPRODUCING.md) and [HANDOFF-FOR-BOB.md](HANDOFF-FOR-BOB.md), then build with the exact original and install to a new HDD with explicit input/tool identities.

Publication verification includes source/privacy checks, pinned asset and dependency identities, offline contract tests, a synthetic WIM round trip and repository integrity. It does not replace a complete Server-original ISO build, Windows boot or installation test.

The source provenance now marks the portable recovery-engine changes as derivatives in addition to the redacted inventory and minimal-delta emulator applicator. All frozen assets retain their historical compressed and reconstructed hashes. See [PUBLICATION-REVIEW.md](PUBLICATION-REVIEW.md). The generated public inventory is separate from the old local package inventory. No new guest boot or Windows installation was performed.
