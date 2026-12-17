#!/bin/sh
# Download one GitHub release and check its manifest before reading the archive.
set -eu

fail() {
    printf 'noaikit: %s\n' "$*" >&2
    exit 1
}

fetch() {
    curl -q -fsSL --proto '=https' --proto-redir '=https' --retry 2 "$@"
}

cleanup() {
    if [ -n "$staged" ]; then rm -f "$staged"; fi
    rm -rf "$work"
}

main() {
    case $(uname -s) in
        Darwin) os=darwin ;;
        Linux) os=linux ;;
        *) fail 'Supported systems are macOS and Linux.' ;;
    esac
    case $(uname -m) in
        arm64|aarch64) arch=arm64 ;;
        amd64|x86_64) arch=amd64 ;;
        *) fail 'Supported architectures are arm64 and amd64.' ;;
    esac
    if command -v sha256sum >/dev/null 2>&1; then
        hash=sha256sum
    elif command -v shasum >/dev/null 2>&1; then
        hash=shasum
    else
        fail 'Install sha256sum or shasum first.'
    fi

    releases=https://github.com/noaikit/noaikit/releases
    version=${NOAIKIT_VERSION:-latest}
    if [ "$version" = latest ]; then
        url=$(fetch -o /dev/null -w '%{url_effective}' "$releases/latest")
        case $url in
            "$releases"/tag/v*) version=${url##*/} ;;
            *) fail 'Cannot resolve the latest release. Set NOAIKIT_VERSION=v0.1.0 to pin it.' ;;
        esac
    fi
    version=${version#v}
    case $version in
        ''|*[!0-9.]*) fail 'Expected a release version such as v0.1.0.' ;;
    esac
    printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' ||
        fail 'Expected a release version such as v0.1.0.'

    base=$releases/download/v$version
    archive=noaikit_${version}_${os}_${arch}.tar.gz
    work=$(mktemp -d "${TMPDIR:-/tmp}/noaikit.XXXXXXXX")
    staged=
    trap cleanup EXIT
    trap 'exit 1' HUP INT TERM
    fetch -o "$work/checksums.txt" "$base/checksums.txt"
    expected=$(awk -v file="$archive" '
        $2 == file {
            if (NF != 2 || length($1) != 64 || $1 !~ /^[0-9a-fA-F]+$/) exit 1
            digest = tolower($1)
            matches++
        }
        END { if (matches != 1) exit 1; print digest }
    ' "$work/checksums.txt") || fail "Missing, invalid or duplicate checksum for $archive."

    fetch -o "$work/$archive" "$base/$archive"
    if [ "$hash" = sha256sum ]; then
        actual=$(sha256sum < "$work/$archive")
    else
        actual=$(shasum -a 256 < "$work/$archive")
    fi
    [ "${actual%% *}" = "$expected" ] || fail "SHA-256 mismatch for $archive."

    if [ -n "${NOAIKIT_INSTALL_DIR:-}" ]; then
        dest=$NOAIKIT_INSTALL_DIR
    elif [ "$(id -u)" = 0 ]; then
        dest=/usr/local/bin
    else
        dest=${HOME:?Set HOME for a user-local install}/.local/bin
    fi
    case $dest in /*) ;; *) fail 'The install directory must be an absolute path.' ;; esac
    mkdir -p "$dest"
    [ ! -d "$dest/noaikit" ] || fail "$dest/noaikit is a directory."
    # Stage alongside the destination so a failed extraction leaves the old CLI intact.
    staged=$(mktemp "$dest/.noaikit.XXXXXXXX")
    tar -xzOf "$work/$archive" noaikit > "$staged"
    [ -s "$staged" ] || fail 'Archive contains no CLI.'
    chmod 755 "$staged"
    mv -f "$staged" "$dest/noaikit"
    staged=
    printf 'Installed noaikit v%s at %s/noaikit (SHA-256 verified).\n' "$version" "$dest"
    case :${PATH:-}: in
        *:"$dest":*) ;;
        *) printf 'Add %s to PATH to run noaikit.\n' "$dest" ;;
    esac
}

main
