#!/bin/sh
# Installs ceessh on macOS or Linux, or updates it, from a GitHub release (https://github.com/CeeSafe/ceessh):
#
#   curl -fsSL https://raw.githubusercontent.com/CeeSafe/ceessh/main/install/web/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/CeeSafe/ceessh/main/install/web/install.sh | sh -s -- OPTIONS
#
#   --replace      then puts ceessh in the place of OpenSSH's server on port 22 (ceesshctl replace)
#   --remove       removes ceessh, and gives OpenSSH's server its place back
#   --from FOLDER  takes the release's files from FOLDER instead of downloading them
#
# CEESSH_VERSION=0.1.10 installs that release instead of the newest. It is the release's own package that is installed,
# with sudo, after a check against the release's SHA256SUMS and, on macOS, of its signature. Without --replace an SSH
# server that has port 22 keeps it.
set -eu

# All of it is in functions, which the last line starts: a download that breaks off runs nothing.
repo=CeeSafe/ceessh
team=68PG74DU2D

say() {
    echo "ceessh install: $*"
}

fail() {
    echo "ceessh install: $*" >&2
    exit 1
}

has() {
    command -v "$1" > /dev/null 2>&1
}

# sudo asks for the password at the terminal; nothing that runs here may read the rest of this script as its input.
root() {
    if [ "$(id -u)" = 0 ]; then
        "$@" < /dev/null
    elif has sudo; then
        sudo "$@" < /dev/null
    else
        fail "needs root: run this as root, or install sudo"
    fi
}

download() {
    if has curl; then
        curl -fsSL --proto '=https' "$1" -o "$2"
    elif has wget; then
        wget -q "$1" -O "$2"
    else
        fail "needs curl or wget"
    fi
}

checksum() {
    if has sha256sum; then
        sha256sum "$1" | cut -d ' ' -f 1
    elif has shasum; then
        shasum -a 256 "$1" | cut -d ' ' -f 1
    else
        fail "needs sha256sum or shasum"
    fi
}

# The version to install. GitHub's "latest" leaves out pre-releases, which all of ceessh's are so far.
find_version() {
    if [ -n "$from" ]; then
        version=$(sed -n 's/.*  ceessh_\([0-9.]*\)_amd64\.deb$/\1/p' "$from/SHA256SUMS" 2> /dev/null) || true
        [ -n "$version" ] || fail "$from has no SHA256SUMS of a release"
    elif [ -n "${CEESSH_VERSION:-}" ]; then
        version=${CEESSH_VERSION#v}
    else
        download "https://api.github.com/repos/$repo/releases?per_page=1" "$work/newest" ||
            fail "cannot ask GitHub for the newest release; CEESSH_VERSION=0.1.10 names one without asking"
        version=$(sed -n 's/.*"tag_name": *"v\([^"]*\)".*/\1/p' "$work/newest" | head -n 1)
    fi
    case "$version" in
        '' | *[!0-9.]*) fail "'$version' is not a version" ;;
    esac
}

# Puts the file $1 of the release into $work, checked.
get() {
    if [ -n "$from" ]; then
        [ -f "$from/$1" ] || fail "$from has no $1"
        cp "$from/$1" "$from/SHA256SUMS" "$work/"
    else
        say "downloading $1"
        for f in "$1" SHA256SUMS; do
            download "https://github.com/$repo/releases/download/v$version/$f" "$work/$f" ||
                fail "cannot download $f of version $version"
        done
    fi
    expected=$(awk -v name="$1" '$2 == name { print $1 }' "$work/SHA256SUMS")
    [ -n "$expected" ] || fail "SHA256SUMS has no line for $1"
    [ "$(checksum "$work/$1")" = "$expected" ] || fail "$1 does not match SHA256SUMS; nothing was installed"
}

mac() {
    ctl=/opt/ceessh/ceesshctl
    if [ "$action" = remove ]; then
        [ -x "$ctl" ] || fail "ceessh is not installed"
        root "$ctl" uninstall
        return
    fi
    find_version
    get "ceessh-$version.pkg"
    signature=$(pkgutil --check-signature "$work/ceessh-$version.pkg") || fail "the package is not signed; nothing was installed"
    case "$signature" in
        *"1. Developer ID Installer: "*"($team)"*) ;;
        *) fail "the package does not have the signature of ceessh's makers; nothing was installed" ;;
    esac
    root installer -pkg "$work/ceessh-$version.pkg" -target /
}

linux() {
    ctl=/usr/bin/ceesshctl
    if has apt-get && has dpkg; then
        kind=deb
    elif has dnf; then
        kind=rpm tool=dnf
    elif has yum; then
        kind=rpm tool=yum
    else
        fail "there are packages for Debian, Ubuntu, Fedora and their kin, and this system has none of apt-get, dnf and yum"
    fi
    if [ "$action" = remove ]; then
        [ -x "$ctl" ] || fail "ceessh is not installed"
        if [ "$kind" = deb ]; then root apt-get remove -y ceessh; else root "$tool" remove -y ceessh; fi
        return
    fi
    case "$(uname -m)" in
        x86_64 | amd64) deb=amd64 rpm=x86_64 ;;
        arm64 | aarch64) deb=arm64 rpm=aarch64 ;;
        *) fail "there is no package for $(uname -m)" ;;
    esac
    find_version
    if [ "$kind" = deb ]; then
        get "ceessh_${version}_$deb.deb"
        # apt reads the file as a user of its own.
        chmod 755 "$work"
        chmod 644 "$work/ceessh_${version}_$deb.deb"
        root apt-get install -y "$work/ceessh_${version}_$deb.deb"
    else
        get "ceessh-$version-1.$rpm.rpm"
        root "$tool" install -y "$work/ceessh-$version-1.$rpm.rpm"
    fi
}

main() {
    action=install
    replace=no
    from=
    while [ $# -gt 0 ]; do
        case "$1" in
            --replace) replace=yes ;;
            --remove) action=remove ;;
            --from)
                [ $# -gt 1 ] || fail "--from needs a folder"
                from=$(cd "$2" && pwd) || fail "there is no folder $2"
                shift
                ;;
            *) fail "unknown option $1; there are --replace, --remove and --from FOLDER" ;;
        esac
        shift
    done
    [ "$action" = install ] || [ "$replace" = no ] || fail "--remove and --replace do not go together"
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    trap 'exit 1' HUP INT TERM
    case "$(uname -s)" in
        Darwin) mac ;;
        Linux) linux ;;
        *) fail "there is no ceessh for $(uname -s) here; on Windows use install.ps1" ;;
    esac
    if [ "$action" = remove ]; then
        say "removed"
        return
    fi
    if [ "$replace" = yes ]; then root "$ctl" replace; fi
    say "ceessh $version is installed"
}

main "$@"
