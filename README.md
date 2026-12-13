# sentinel

A terminal tool for Windows and Linux that shows:

- **Processes**: every running process with its owner, parent, memory use, open-file count, ports and command line.
- **Tree view**: processes shown as a parent/child tree.
- **Calling chain**: the selected process's ancestors, from the oldest one down to the process itself. Processes that have since exited still appear if they were recorded.
- **Ports**: every TCP/UDP socket and the process that owns it.
- **Open files**: the files, sockets, pipes and devices a process has open.
- **Recording**: captures process start, exec and exit events, including processes that live for under a millisecond.
- **Certificate extraction**: pulls out the certificates used to sign executables, libraries and drivers.

It uses no third-party packages. Everything comes from the .NET base class library plus direct calls into the OS: `/proc` and libc on Linux; kernel32, ntdll, advapi32, iphlpapi, tdh and wintrust on Windows.

## Signature column

The Processes view has a **SIGNATURE** column for each process's executable. Results are worked out in the background and cached by path, size and modification time. Press `s` until the sort shows `signature` to bring problems to the top. `sentinel list --sig` prints the same information.

| Value | Meaning |
|---|---|
| `trusted` | Signed, and the signer's certificate chains to a root in the local trust store and is valid for code signing. An expired certificate still counts if the signature is timestamped |
| `untrusted` | Signed, but the chain does not reach a trusted root, or the certificate is not valid for code signing |
| `expired` | Chain trusted, but the signing certificate has expired and the signature has no timestamp |
| `signed*` | Signed, but the signer's certificate is not stored in the file (kernel modules) |
| `unsigned` | No signature found |
| `n/a` | The executable could not be read (usually another user's process when running unprivileged) |
| `…` | Still being checked |

The trust check is offline: it does not check revocation or download anything. It covers the certificate chain only and does not compare the file's hash with the signed digest. On Linux the trust store is OpenSSL's, which normally holds web CAs, not Microsoft or Secure Boot code-signing roots, so Windows-signed files show `untrusted` there. Linux ELF executables carry no signatures, so they show `unsigned`.

## Build and run

Requires the .NET 10 SDK.

```sh
dotnet build                      # build sentinel + tests
dotnet test                       # run the unit tests
dotnet run --project sentinel     # start the TUI
```

To build a single executable that runs without .NET installed on the target machine:

```sh
dotnet publish sentinel -c Release -r linux-x64 --self-contained -p:PublishSingleFile=true -o out/linux
dotnet publish sentinel -c Release -r win-x64   --self-contained -p:PublishSingleFile=true -o out/windows
```

The build sets `InvariantGlobalization`, so it does not need ICU on Linux. The only native dependency outside the OS itself is OpenSSL on Linux, which .NET uses to parse X.509 certificates.

## Signed release builds

`publish.sh` (Linux) and `publish.ps1` (Windows) run the tests, then publish each target as one self-contained, compressed executable in `dist/<runtime>/`. They then sign it:

| Target | Signature |
|---|---|
| `win-x64` | Authenticode signature embedded in `sentinel.exe`, SHA-256, with an RFC 3161 timestamp (`osslsigncode` on Linux, `signtool` on Windows) |
| `linux-x64` | ELF has no embedded signature format, so a detached CMS/PKCS#7 signature is written alongside it as `sentinel.p7s` |

`dist/SHA256SUMS` covers every file.

```sh
./publish.sh --pfx codesign.pfx                   # password from SENTINEL_SIGN_PASSWORD or a prompt
./publish.sh --pfx codesign.pfx -r win-x64 -r win-arm64 -r linux-x64 -r linux-arm64
./publish.sh --dev-cert                           # throwaway self-signed cert, for testing the pipeline
./publish.sh --unsigned
```

```powershell
.\publish.ps1 -PfxPath .\codesign.pfx
.\publish.ps1 -CertThumbprint <sha1>               # certificate already in Cert:\CurrentUser\My or LocalMachine\My
.\publish.ps1 -DevCert
```

The scripts never put the certificate password on a command line. `publish.sh` passes it through a private temporary file that is deleted on exit. `publish.ps1` imports the PFX into the user certificate store only while `signtool` runs.

Timestamping needs network access to the timestamp server, `http://timestamp.digicert.com` by default; change it with `-t` / `-TimestampUrl`. Development certificates are not timestamped. Downloads can be checked with:

```sh
sha256sum -c SHA256SUMS
openssl cms -verify -binary -inform DER -in sentinel.p7s -content sentinel -purpose any -CAfile issuer.pem -out /dev/null
sentinel sig sentinel.exe                         # or Get-AuthenticodeSignature on Windows
```

## Usage

```
sentinel [tui] [--interval SECONDS] [--poll] [--record FILE]   interactive UI (default)
sentinel list [--tree] [--json] [--sig] [--filter TEXT]        processes (--sig: signature/trust)
sentinel ports                                                 sockets and owners
sentinel files PID                                             open files/handles
sentinel chain PID                                             calling-process chain
sentinel record [-o FILE.jsonl] [-d SECONDS] [--poll]          record process events
sentinel sig FILE...                                           show a file's signature
sentinel certs [-o DIR] [--processes] [--modules] [--chain] [--no-catalog] [PATH...]
```

### TUI keys

| Key | Action |
|---|---|
| `1` `2` `3` `4` / Tab | Processes, Tree, Ports and Events views (`t` switches between list and tree) |
| ↑ ↓ PgUp PgDn Home End, `j`/`k` | Move the selection |
| Enter | Details: owner, calling chain, children, ports, open files, loaded modules, executable signature |
| `u` | In details: open the parent process |
| `/` | Filter by name, user, command, PID or port. Esc clears the filter |
| `s` | Change the sort order: pid, name, user, memory, files, ports, signature |
| `r` | Start or stop recording. Events are also written to `sentinel-<time>.jsonl` |
| `c` | Clear the recorded event list |
| `x` / `X` | Export signing certificates for the selected process / for all processes |
| space, F5 | Pause or resume auto-refresh; refresh now |
| `?` | Help |
| `q`, Ctrl+C | Quit |

## Privileges

Run sentinel unprivileged to see your own processes. Run it as root (Linux) or as Administrator (Windows) to also see other users' open files and socket owners, and to record with kernel events.

| | Linux | Windows |
|---|---|---|
| Process list, owners, tree | `/proc` | Toolhelp, process token, `NtQueryInformationProcess` (falls back to reading the process's PEB) |
| Ports → owning process | `/proc/net/{tcp,udp}[6]` matched against socket inodes in `/proc/PID/fd` | `GetExtendedTcpTable` / `GetExtendedUdpTable` |
| Open files | `/proc/PID/fd` (Unix and inet sockets are resolved) | System handle table, `DuplicateHandle`, `GetFinalPathNameByHandle` (enabled with SeDebugPrivilege) |
| Recording | Netlink process connector: every fork, exec and exit, delivered by the kernel. Needs root on most kernels | ETW `Microsoft-Windows-Kernel-Process` real-time session (Administrator, 64-bit) |
| Recording fallback | Polls every 20 ms | Polls every 25 ms |

If kernel events are not available, sentinel says so and switches to polling. Polling can miss processes that live less than about 20 ms.

A process can exit before its details can be read; with kernel events this happens within microseconds. sentinel still records its PID, parent, lifetime and exit code. Its fork event uses the parent's identity, because at fork time the child is a copy of its parent.

Recording output is one JSON object per line:

```json
{"time":"2026-12-13T16:33:26.383-07:00","event":"exit","pid":112163,"ppid":112146,"name":"sleep","user":"leeb","exe":"/usr/bin/sleep","cmdline":"sleep 0.05","exit_code":0,"lifetime_ms":34.9,"source":"netlink"}
```

## Certificate extraction

Signatures are found in these places:

- **PE files on any OS** (exe, dll, sys, efi, .NET assemblies): embedded Authenticode certificates. This includes nested (dual-signed) signatures and both RFC 3161 and legacy timestamps. On Linux this covers signed EFI binaries such as shim and the kernel.
- **Windows catalog signatures**: most system binaries are not signed themselves. Windows lists their hashes in a signed catalog file (`.cat`), and sentinel extracts the certificates from that catalog.
- **Linux kernel modules**: the PKCS#7 signature appended to the module. That signature names its signer by issuer and serial number only; the certificate itself is in the kernel keyring. Modules compressed with zstd or xz must be decompressed first.
- **Bare PKCS#7 files** (`.cat`, `.p7b`, `.p7s`).

An export writes:

```
certs/<sha1>_<name>.pem    one file per unique certificate
all-certificates.pem       all of them in one PEM bundle
certificates.csv           subject, issuer, serial, validity, roles, number of files using it
files.csv                  one row per (file, certificate, role); unsigned files are listed too
```

Roles are `signer`, `chain`, `timestamp-signer`, `timestamp-chain` and `nested-*`. `--chain` (always on in the TUI) also exports the root and intermediate certificates found in the local trust store. That lookup is offline and never downloads anything.

The signatures are extracted, not cryptographically verified.

## Layout

```
sentinel/
  Program.cs                    command line
  Core/                         model, process tree and chain, recorder, export targets
  Platform/                     IPlatform interface, polling recorder
    LinuxPlatform.cs            procfs collection
    NetlinkProcWatcher.cs       kernel process connector
    Windows/                    Win32 declarations, WindowsPlatform, ETW watcher
  Signing/                      PKCS#7 parser (System.Formats.Asn1), PE / kernel-module /
                                catalog readers, certificate exporter
  Tui/                          ANSI screen renderer and the interactive app
tests/                          NUnit tests (parsers, tree/chain, signatures, live platform)
```

## Test status

- **Linux:** tested directly. The netlink recorder was tested unprivileged, which this kernel allows. It has not been tested as root.
- **Windows:** the Windows build was tested under Wine for the process list, owners, command lines, the handle table and open files, and the fallback to polling. Wine does not implement ETW tracing, catalog lookups or socket tables, so those three still need a run on real Windows.
