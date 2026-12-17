# Contributing

Please start with [HANDOFF-FOR-BOB.md](HANDOFF-FOR-BOB.md). The immediate goal is a repeatable installation through OOBE, desktop and reboot on P24T, followed by a fresh no-CPUID DX2 installation.

For a change, describe exact input/component hashes, CPU family/model/stepping, motherboard/BIOS, emulator version/engine, selected profile and the last verified milestone. Separate host-emulator, guest-ACPI, clock, CAS and setup-policy changes. Keep negative and inconclusive results.

Preserve permission, memory, exception, synchronization and recovery behavior. Do not remove fallback admission checks or import workstation account/product policies to make a Server test pass. Establish performance claims with comparable measurements; fast-forward percentages alone are insufficient.

Share source patches and concise sanitized logs. Keep Windows media, keys, installed disks, RAM dumps, ROMs, private credentials and identifiable screenshots out of commits. A successful media rebuild is not a successful installation.
