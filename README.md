# sentinel

A terminal tool for Windows and Linux that shows:

- **Processes**: every running process with its owner, parent, memory use, open-file count, ports and command line.
- **Tree view**: processes shown as a parent/child tree.
- **Calling chain**: the selected process's ancestors, from the oldest one down to the process itself. Processes that have since exited still appear if they were recorded.
- **Ports**: every TCP/UDP socket and the process that owns it.
- **Open files**: the files, sockets, pipes and devices a process has open.
- **Recording**: captures process start, exec and exit events, including processes that live for under a millisecond.
- **Certificate extraction**: pulls out the certificates used to sign executables, libraries and drivers.
- **Sysinternals interop**: records in Sysmon and Process Monitor formats, reads Sysmon logs and Procmon CSV exports, and prints Sigcheck, handle, listdlls and tcpvcon layouts (see [Sysinternals compatibility](#sysinternals-compatibility)).

It uses no third-party packages. Everything comes from the .NET base class library plus direct calls into the OS: `/proc` and libc on Linux; kernel32, ntdll, advapi32, iphlpapi, tdh, wintrust and wevtapi on Windows.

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
sentinel [tui] [--interval S] [--record FILE] [--load FILE] [REC OPTS]  interactive UI (default)
sentinel list [--tree] [--json] [--sig] [--filter TEXT]       processes (--sig: signature/trust)
sentinel ports [--format tcpvcon]                             sockets and owners
sentinel files PID [--format handle]                          open files/handles
sentinel modules PID [--format listdlls]                      loaded DLLs / shared objects
sentinel chain PID                                            calling-process chain
sentinel record [-o FILE] [-d SECONDS] [REC OPTS]             record process events
sentinel import FILE [--date YYYY-MM-DD]                      print events from a file
sentinel convert IN OUT [--to FORMAT] [--date YYYY-MM-DD]     convert between event formats
sentinel sig [--csv] [-h] [--no-catalog] PATH...              signature (--csv: Sigcheck layout)
sentinel certs [-o DIR] [--processes] [--modules] [--chain] [--no-catalog] [PATH...]
```

Recording options (`REC OPTS`), for `record` and the TUI's `r` key:

| Option | Meaning |
|---|---|
| `--format FMT` | `jsonl` (default), `sysmon-xml`, `sysmon-json` or `procmon-csv`. `record -o` also picks the format from the extension (`.xml`, `.json`, `.csv`) |
| `--source SRC` | `auto` (kernel events, falling back to polling), `poll`, or `sysmon` to read events from an installed Sysmon |
| `--poll` | Same as `--source poll` |
| `--network` | Also record new TCP connections. This polls the socket table once a second, so very short connections can be missed |
| `--sysmon-provider NAME` | Provider name written in Sysmon output. The default is `Sentinel`; set `Microsoft-Windows-Sysmon` only for a pipeline that filters on it |
| `--hashes LIST` | The Sysmon `Hashes` field: any of `MD5,SHA1,SHA256,IMPHASH`, or `none`. The default is `SHA256,IMPHASH` |
| `--sysmon-log PATH` | The syslog file that Sysmon for Linux writes to. The default is `/var/log/syslog`, then `/var/log/messages` |

### TUI keys

| Key | Action |
|---|---|
| `1` `2` `3` `4` / Tab | Processes, Tree, Ports and Events views (`t` switches between list and tree) |
| ↑ ↓ PgUp PgDn Home End, `j`/`k` | Move the selection |
| Enter | Details: owner, directory, integrity/session/logon, process GUID, calling chain, children, ports, open files, loaded modules, executable version info, hashes and signature |
| `u` | In details: open the parent process |
| `/` | Filter by name, user, command, PID or port. Esc clears the filter |
| `s` | Change the sort order: pid, name, user, memory, files, ports, signature |
| `r` | Start or stop recording. Events are also written to `sentinel-<time>.jsonl` (or the extension of `--format`) |
| `c` | Clear the recorded event list |
| `x` / `X` | Export signing certificates for the selected process / for all processes |
| space, F5 | Pause or resume auto-refresh; refresh now |
| `?` | Help |
| `q`, Ctrl+C | Quit |

## Sysinternals compatibility

These features let sentinel's output go into tools and scripts that already read Sysinternals output, and let sentinel read Sysinternals logs.

- **Sysmon events.** `record --format sysmon-xml` writes one event XML per line, in the form Sysmon for Linux writes to syslog. `sysmon-json` writes the same data as JSON. Process start is event 1, network connection (`--network`) is event 3 and process exit is event 5. The fields follow the Sysmon schema, including `ProcessGuid`, `ParentProcessGuid`, `Hashes`, `IntegrityLevel`, `LogonId`, `TerminalSessionId`, `CurrentDirectory` and the version-resource fields. A process's `ProcessGuid` comes from the machine ID, PID and start time, so its start, connections and exit carry the same GUID. On Linux a fork that does not exec is not written as event 1, as in Sysmon for Linux.
- **Sysmon as a source.** `--source sysmon` records from an installed Sysmon instead of sentinel's own watcher. On Windows it reads the `Microsoft-Windows-Sysmon/Operational` event log, which needs Administrator. On Linux it follows the syslog file. The original Sysmon fields are passed through unchanged to Sysmon-format output.
- **Sigcheck CSV.** `sig --csv PATH...` prints the columns of `sigcheck -c`: Path, Verified, Date, Publisher, Company, Description, Product, Product Version, File Version, Machine Type. `-h` adds MD5, SHA1, PESHA1, PESHA256, SHA256 and IMP (imphash). A directory argument is scanned recursively. Verified is `Signed`, `Unsigned` or the reason verification failed. Date is the signing time, or the link time for an unsigned PE file.
- **Process Explorer parity.** On Windows the trust decision is made by WinVerifyTrust, the same check Process Explorer's "Verify signatures" option uses. It runs offline (no revocation checks). On both platforms the file's Authenticode hash is compared with the signed digest, and a mismatch shows as `TAMPERED`.
- **handle, listdlls and tcpvcon layouts.** `files PID --format handle`, `modules PID --format listdlls` and `ports --format tcpvcon` (the `tcpvcon -a -c` CSV) follow those tools' layouts. handle.exe's access flags are not collected and print as `(---)`. TCP state names use the Windows spelling (`LISTENING`, `SYN_RCVD`, …).
- **Process Monitor CSV.** `procmon-csv` writes Process Create, Process Start, Process Exit, TCP Connect and TCP Accept rows in Procmon's CSV layout. `import`, `convert` and `tui --load` read Procmon CSV exports in the default column set. They also read the Image Path, User, Parent PID and Command Line columns when those are included. Procmon's Time of Day column has no date: the file's modification date is used unless `--date` gives one. Procmon's native PML format is not supported, so save as CSV in Procmon first.
- **Import and convert.** `import`, `convert` and `tui --load` detect the format of their input: sentinel JSONL, Sysmon XML (including raw syslog lines from Sysmon for Linux), Sysmon JSON, Procmon CSV, or `.evtx` on Windows (for example a log saved from Event Viewer).

Limits: imphash follows pefile, except that imports by ordinal from `ws2_32`/`oleaut32` are not resolved to names, so those few binaries get a different imphash. Event IDs other than 1, 3 and 5 are ignored when reading Sysmon logs.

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
                                catalog readers, PE image parser (version info, imphash,
                                Authenticode hash), WinVerifyTrust, certificate exporter
  Interop/                      Sysmon / Procmon / Sigcheck / handle / listdlls / tcpvcon
                                formats, Sysmon event sources, network watcher, import
  Tui/                          ANSI screen renderer and the interactive app
tests/                          NUnit tests (parsers, tree/chain, signatures, live platform,
                                event formats, PE metadata, Sysinternals layouts)
```

## Test status

- **Linux:** tested directly. The netlink recorder was tested unprivileged, which this kernel allows. It has not been tested as root.
- **Windows:** the Windows build was tested under Wine for the process list, owners, command lines, the handle table and open files, and the fallback to polling. Wine does not implement ETW tracing, catalog lookups or socket tables, so those three still need a run on real Windows. The same applies to WinVerifyTrust, reading the Sysmon event log and `.evtx` files. The Windows build's `sig --csv`, `modules --format listdlls` and Sysmon XML recording were run under Wine.
- **Interop formats:** round-trip tests cover JSONL, Sysmon XML/JSON and Procmon CSV. The Procmon CSV reader was tested against a hand-written export and has not yet been tested against a file saved by Procmon itself. Reading Sysmon for Linux's syslog was tested with sentinel's own XML output only, not with a running Sysmon.
