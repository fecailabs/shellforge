# Changelog

## 0.1.0

Initial release.

- Payload registry with six hand assembled bodies: x86 execve /bin/sh,
  x86 exit, x64 execve /bin//sh, x64 exit, ARMv7 execve /bin//sh and
  AArch64 execve /bin//sh.
- Modes: `list`, `build`, `encode` and `disasm-offsets`.
- Encoders: xor, add and rotate, each with position independent decoder stubs
  for x86, x64, arm and aarch64.
- Bad character avoidance with automatic key search.
- Output formats: hex, c, array and raw binary.
- 165 automated checks under `make check` covering payload byte vectors,
  stub vectors, encoder round trips, registry metadata, output format parsing
  and end to end CLI runs.
