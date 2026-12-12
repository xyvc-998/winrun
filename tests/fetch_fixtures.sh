#!/bin/sh
# Fetch the golden fixtures for tests/detect_fixtures.rs (URLs from
# RESEARCH-REPORT §5.1). Idempotent: existing files are kept, SHA256SUMS is
# written on first fetch and verified afterwards — a mismatch on the NSIS
# "latest" URL means upstream released a new version: re-verify goldens
# deliberately before updating SHA256SUMS.
set -eu
cd "$(dirname "$0")/fixtures"

fetch() {
    url=$1 out=$2
    if [ -f "$out" ]; then
        echo "have $out"
        return
    fi
    curl -fsSL --connect-timeout 15 --max-time 300 -o "$out.tmp" "$url"
    mv "$out.tmp" "$out"
    echo "fetched $out"
}

fetch "https://sourceforge.net/projects/nsis/files/latest/download" nsis.exe
fetch "https://github.com/jrsoftware/issrc/releases/download/is-7_1_1/innosetup-7.1.1-x64.exe" inno.exe
fetch "https://github.com/cli/cli/releases/download/v2.74.2/gh_2.74.2_windows_amd64.msi" gh.msi
fetch "https://github.com/jrsoftware/issrc/releases/download/is-6_0_5/innosetup-6.0.5.exe" inno6.exe
fetch "https://github.com/jrsoftware/issrc/releases/download/is-7_1_0/innosetup-7.1.0-x64.exe" inno70.exe
fetch "https://sourceforge.net/projects/acts/files/jre-6u45-windows-i586.exe/download" installshield.exe

if [ -f SHA256SUMS ]; then
    sha256sum -c SHA256SUMS
    for f in nsis.exe inno.exe gh.msi inno6.exe inno70.exe installshield.exe; do
        grep -q " $f\$" SHA256SUMS || sha256sum "$f" >> SHA256SUMS
    done
else
    sha256sum nsis.exe inno.exe gh.msi inno6.exe inno70.exe installshield.exe > SHA256SUMS
fi
cat SHA256SUMS
