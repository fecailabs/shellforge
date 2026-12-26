# shellforge

Shellcode assembler and encoder for x86, x64, ARM and AArch64 payloads in authorised exploit development (C)

shellforge emits byte-accurate classic payloads, applies xor, add and rotate
encoders over them, and prepends a matching position independent decoder stub
for the requested architecture. Every payload byte is pinned in the registry
and every stub is verified byte for byte against assembler generated test
vectors.

## Install

```bash
git clone https://github.com/fecailabs/shellforge && cd shellforge
make
```

## Features

- Payload registry with six hand assembled bodies: x86 `execve /bin/sh`,
  x86 `exit`, x64 `execve /bin//sh`, x64 `exit`, ARMv7 (A32) `execve /bin//sh`
  and AArch64 `execve /bin//sh`.
- Byte accurate output: each registry entry is compared byte for byte against
  pinned vectors in the test suite, and `make check` also drives the real CLI
  binary end to end and parses its output back to raw bytes.
- Three encoders with matching position independent decoder stubs for all four
  architectures: `xor` (byte xor), `add` (byte add, decoder subtracts) and
  `rotate` (byte rotate left, decoder rotates right).
- Bad character avoidance: pass `-b "\x00\x0a\x0d"` and the encoder refuses to
  emit output containing a forbidden byte. With `-i` (or without `-k`) it
  searches the key space for the first key whose stub plus encoded body is
  clean.
- Robust decoder stubs: the x86 and x64 stubs locate the payload with a
  backward `call` and rebuild the length immediate when it collides with the
  bad character set; the AArch64 stub pads itself with `nop` words so its
  position reference clears the forbidden byte range.
- Output formats: `hex` text, `c` array declaration, `array` initializer bytes
  and `raw` binary.
- Instruction offset metadata per payload via `disasm-offsets` (string
  constant, argv setup and syscall sites).
- 165 automated checks run by `make check`, plus the same suite under
  AddressSanitizer and UndefinedBehaviorSanitizer in CI.

## Usage

```bash
shellforge list
shellforge build -a x64 -p execve
shellforge build -a x86 -p execve -F raw -f payload.bin
shellforge encode -a x86 -p execve -e xor -k 0x41 -b "\x00\x0a\x0d"
shellforge encode -a aarch64 -p execve -e xor -i -b "\x00\x0a\x0d"
shellforge disasm-offsets -a x64 -p execve
```

### Sample output

```
$ shellforge list
arch     payload   size  description
x86      execve      23  execve /bin/sh via int 0x80, argv {path, NULL}
x86      exit         7  exit(0) via int 0x80
x64      execve      25  execve /bin//sh via syscall, argv NULL, envp NULL
x64      exit        10  exit(0) via syscall
arm      execve      56  execve /bin//sh via svc 0, ARMv7 A32, argv {path, NULL}, envp NULL
aarch64  execve      40  execve /bin//sh via svc 0, A64, argv NULL, envp NULL

$ shellforge build -a x64 -p exit
4831ff4831c0b03c0f05

$ shellforge encode -a x64 -p exit -e xor -k 0x41 -F hex
shellforge: x64/exit encoded with xor, stub 26 bytes, output 36 bytes
eb135f4889fab041b10a300748ffc7fec975f7ffe2e8e8ffffff0970be097081f17d4e44

$ shellforge encode -a x86 -p execve -e xor -k 0x41 -b "\x00\x0a\x0d" -F hex
shellforge: x86/execve encoded with xor, stub 23 bytes, output 46 bytes
eb105b89dab041b117300343fec975f9ffe2e8ebffffff708111296e6e3229296e23282fc8a21112c8a0f14a8cc1

$ shellforge disasm-offsets -a x64 -p execve
x64/execve key instruction offsets:
  path     6
  syscall  23
```

Encode and build print machine readable payload bytes on stdout and status
lines on stderr, so redirection stays clean.

## Options

| Flag | Meaning |
| --- | --- |
| `-a arch` | architecture: `x86`, `x64`, `arm`, `aarch64` |
| `-p payload` | payload name: `execve`, `exit` |
| `-e encoder` | encoder: `xor`, `add`, `rotate` |
| `-k key` | encoder key, hex (`0x41`) or decimal; 1..255 for xor and add, 1..7 for rotate |
| `-b chars` | bad characters as escape text, e.g. `"\x00\x0a\x0d"` |
| `-F format` | output format: `hex` (default), `c`, `array`, `raw` |
| `-f file` | write output to file instead of stdout |
| `-i` | search a key that avoids the bad characters (also the default when `-k` is absent) |
| `-q` | quiet, suppress stderr status lines |
| `-version` | print version |

Exit codes: `0` success, `1` runtime error such as an unknown payload or an
impossible encoding request, `2` usage error.

## Payloads and encoders

| Arch | Payload | Bytes | Syscall mechanism |
| --- | --- | --- | --- |
| x86 | execve /bin/sh | 23 | int 0x80, argv `{path, NULL}` |
| x86 | exit(0) | 7 | int 0x80 |
| x64 | execve /bin//sh | 25 | syscall, argv NULL, envp NULL |
| x64 | exit(0) | 10 | syscall |
| arm (ARMv7) | execve /bin//sh | 56 | svc 0, argv `{path, NULL}`, envp NULL |
| aarch64 | execve /bin//sh | 40 | svc 0, argv NULL, envp NULL |

Encoder notes:

- `rotate` preserves zero bytes, so the arm and aarch64 payloads (which contain
  NUL bytes) cannot satisfy a bad character set including `\x00` with the
  rotate encoder; shellforge reports `no key avoids the bad characters` instead
  of emitting a broken payload.
- The aarch64 xor and add decoder stubs grow to 8224 bytes under a NUL bad
  character because the `adr` position reference must clear the forbidden byte
  range; without bad characters the same stub is 36 bytes.

## Checks

```bash
make check
```

must print `165 tests, 0 failures`.

## Scope

shellforge is for authorised security testing and research. Only use it against
systems you own or are explicitly permitted to assess.

## License

MIT, see [LICENSE](LICENSE).
