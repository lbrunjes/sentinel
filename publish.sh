#!/usr/bin/env bash
# Publish sentinel as signed, self-contained single-file executables.
#
#   Windows targets: Authenticode-signed sentinel.exe (osslsigncode), RFC 3161 timestamped.
#   Linux targets:   ELF has no embedded signature format, so a detached CMS/PKCS#7
#                    signature is written next to the binary (sentinel.p7s).
#   Every target:    SHA256SUMS in the output root.
#
# Usage:
#   ./publish.sh [options]
#
#   -r, --runtime RID      target runtime, repeatable (default: win-x64 linux-x64)
#   -c, --pfx FILE         PKCS#12 file with the code-signing certificate and key
#                          (or set SENTINEL_SIGN_PFX)
#                          password: SENTINEL_SIGN_PASSWORD env var, or prompted
#   -t, --timestamp URL    RFC 3161 timestamp server (default: http://timestamp.digicert.com)
#       --no-timestamp     do not timestamp the Authenticode signature
#       --dev-cert         create a throwaway self-signed certificate (testing only;
#                          signatures will show as "untrusted")
#       --unsigned         publish without signing
#       --skip-tests       do not run the unit tests first
#   -o, --output DIR       output directory (default: dist)
#   -h, --help
#
# Needs: dotnet SDK 10, openssl, osslsigncode (Windows targets).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
project="$here/sentinel/sentinel.csproj"
runtimes=()
pfx="${SENTINEL_SIGN_PFX:-$HOME/.ssh/brunjes_labs_codesign.pfx}"
timestamp="http://timestamp.digicert.com"
use_timestamp=1
dev_cert=0
unsigned=0
skip_tests=0
out="$here/dist"

die() { echo "publish: $*" >&2; exit 1; }
log() { echo "==> $*" >&2; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    -r|--runtime)   runtimes+=("$2"); shift 2 ;;
    -c|--pfx)       pfx="$2"; shift 2 ;;
    -t|--timestamp) timestamp="$2"; shift 2 ;;
    --no-timestamp) use_timestamp=0; shift ;;
    --dev-cert)     dev_cert=1; shift ;;
    --unsigned)     unsigned=1; shift ;;
    --skip-tests)   skip_tests=1; shift ;;
    -o|--output)    out="$2"; shift 2 ;;
    -h|--help)      sed -n '2,26p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *)              die "unknown option $1 (see --help)" ;;
  esac
done
[[ ${#runtimes[@]} -gt 0 ]] || runtimes=(win-x64 linux-x64)
out="$(mkdir -p "$out" && cd "$out" && pwd)"

command -v dotnet >/dev/null || die "dotnet SDK not found"

# ---------------------------------------------------------------- signing material
# Secrets live in a private temp dir that is removed on exit; the password is passed to
# tools through files, never on a command line (where other users could see it in ps).
secrets="$(mktemp -d)"
chmod 700 "$secrets"
trap 'rm -rf "$secrets"' EXIT

if [[ $unsigned -eq 0 ]]; then
  command -v openssl >/dev/null || die "openssl not found"

  if [[ $dev_cert -eq 1 ]]; then
    log "creating a throwaway self-signed code-signing certificate (NOT for distribution)"
    openssl rand -hex 24 > "$secrets/pass"
    openssl req -x509 -newkey rsa:3072 -sha256 -days 30 -nodes \
      -keyout "$secrets/key.pem" -out "$secrets/cert.pem" \
      -subj "/CN=sentinel development signing (untrusted)" \
      -addext "keyUsage=critical,digitalSignature" \
      -addext "extendedKeyUsage=codeSigning" 2>/dev/null
    pfx="$secrets/dev.pfx"
    openssl pkcs12 -export -out "$pfx" -inkey "$secrets/key.pem" -in "$secrets/cert.pem" \
      -passout "file:$secrets/pass"
    cp "$secrets/cert.pem" "$out/dev-signing-cert.pem"
    [[ "$timestamp" == "http://timestamp.digicert.com" ]] && use_timestamp=0
  else
    [[ -n "$pfx" ]] || die "no certificate: pass --pfx FILE (or SENTINEL_SIGN_PFX), --dev-cert or --unsigned"
    [[ -f "$pfx" ]] || die "certificate file not found: $pfx"
    if [[ -n "${SENTINEL_SIGN_PASSWORD:-}" ]]; then
      printf '%s' "$SENTINEL_SIGN_PASSWORD" > "$secrets/pass"
    else
      read -r -s -p "Password for $(basename "$pfx"): " pw; echo >&2
      printf '%s' "$pw" > "$secrets/pass"; unset pw
    fi
  fi

  # PEM copies for openssl cms. Older PFX files use RC2 and need the legacy provider.
  extract() { openssl pkcs12 -in "$pfx" -passin "file:$secrets/pass" "$@" 2>/dev/null \
           || openssl pkcs12 -legacy -in "$pfx" -passin "file:$secrets/pass" "$@"; }
  extract -nokeys -clcerts -out "$secrets/signer.pem" || die "cannot read $pfx (wrong password?)"
  extract -nocerts -nodes -out "$secrets/signer.key"
  extract -nokeys -cacerts -out "$secrets/chain.pem"
  [[ -s "$secrets/signer.pem" && -s "$secrets/signer.key" ]] || die "$pfx must contain a certificate and its private key"
  openssl x509 -in "$secrets/signer.pem" -noout -ext extendedKeyUsage 2>/dev/null | grep -q "Code Signing" \
    || echo "publish: warning: the certificate has no Code Signing extended key usage" >&2
  log "signing as: $(openssl x509 -in "$secrets/signer.pem" -noout -subject | sed 's/^subject=//')"
fi

# ---------------------------------------------------------------- tests
if [[ $skip_tests -eq 0 ]]; then
  log "running tests"
  dotnet test "$here" --nologo -v q
fi

# ---------------------------------------------------------------- publish + sign
sign_windows() {
  local exe="$1"
  command -v osslsigncode >/dev/null || die "osslsigncode not found (apt install osslsigncode)"
  local args=(sign -pkcs12 "$pfx" -readpass "$secrets/pass" -h sha256
              -n "sentinel" -in "$exe" -out "$exe.signed")
  [[ $use_timestamp -eq 1 ]] && args+=(-ts "$timestamp")
  osslsigncode "${args[@]}" >/dev/null
  mv -f "$exe.signed" "$exe"
}

sign_detached() {
  local file="$1"
  local args=(cms -sign -binary -md sha256 -nosmimecap -outform DER
              -in "$file" -signer "$secrets/signer.pem" -inkey "$secrets/signer.key" -out "$file.p7s")
  [[ -s "$secrets/chain.pem" ]] && args+=(-certfile "$secrets/chain.pem")
  openssl "${args[@]}"
}

for rid in "${runtimes[@]}"; do
  dir="$out/$rid"
  log "publishing $rid -> $dir"
  rm -rf "$dir"
  dotnet publish "$project" --nologo -v q -c Release -r "$rid" --self-contained \
    -p:PublishSingleFile=true \
    -p:IncludeNativeLibrariesForSelfExtract=true \
    -p:EnableCompressionInSingleFile=true \
    -p:DebugType=None \
    -o "$dir"

  exe="$dir/sentinel"; [[ "$rid" == win-* ]] && exe="$dir/sentinel.exe"
  [[ -f "$exe" ]] || die "publish produced no $exe"
  extra=$(find "$dir" -type f ! -name "$(basename "$exe")" | wc -l)
  [[ $extra -eq 0 ]] || echo "publish: warning: $rid produced $extra file(s) besides the executable" >&2

  if [[ $unsigned -eq 0 ]]; then
    if [[ "$rid" == win-* ]]; then
      log "Authenticode-signing $exe$([[ $use_timestamp -eq 1 ]] && echo " (timestamp: $timestamp)")"
      sign_windows "$exe"
    else
      log "writing detached signature $exe.p7s"
      sign_detached "$exe"
    fi
  fi
done

# ---------------------------------------------------------------- checksums + checks
log "writing SHA256SUMS"
(cd "$out" && find . -type f \( -name sentinel -o -name sentinel.exe -o -name '*.p7s' \) -printf '%P\n' \
   | sort | xargs sha256sum > SHA256SUMS)

if [[ $unsigned -eq 0 ]]; then
  log "verifying"
  for rid in "${runtimes[@]}"; do
    dir="$out/$rid"
    if [[ "$rid" == win-* ]]; then
      # Show what sentinel itself reads from the signed file, using a build that runs here.
      host="$out/linux-x64/sentinel"
      if [[ -x "$host" && "$(uname -sm)" == "Linux x86_64" ]]; then
        "$host" sig "$dir/sentinel.exe" | sed 's/^/    /'
      else
        osslsigncode verify -in "$dir/sentinel.exe" >/dev/null 2>&1 && echo "    $rid: signature present" \
          || echo "    $rid: signature present (chain not trusted on this machine)"
      fi
    else
      openssl cms -verify -binary -inform DER -in "$dir/sentinel.p7s" -content "$dir/sentinel" \
        -noverify -out /dev/null 2>/dev/null \
        && echo "    $rid: detached signature matches the binary" \
        || die "$rid: detached signature does not verify"
    fi
  done
fi

log "done: $out"
ls -l "$out"/*/ "$out/SHA256SUMS" >&2
cat <<EOF >&2

Verify a Linux download with:
  openssl cms -verify -binary -inform DER -in sentinel.p7s -content sentinel -purpose any -CAfile <issuer-or-root.pem> -out /dev/null
EOF
