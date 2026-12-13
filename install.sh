#!/bin/sh
# Install mailyzer into its own virtual environment.
#
#   ./install.sh                 as root: /usr/local, otherwise ~/.local
#   ./install.sh --prefix DIR    somewhere else
#   ./install.sh --uninstall     remove it again (same --prefix rules)
#
# Puts the environment in PREFIX/lib/mailyzer, the command in PREFIX/bin
# and the manual page in PREFIX/share/man/man1. Needs Python 3.9 or later
# with the venv module; the dependencies come from PyPI.
set -eu

usage() {
    sed -n '2,10s/^# \{0,1\}//p' "$0"
    exit "${1:-0}"
}

prefix=
action=install
while [ $# -gt 0 ]; do
    case $1 in
    --prefix) [ $# -ge 2 ] || usage 2; prefix=$2; shift 2 ;;
    --prefix=*) prefix=${1#--prefix=}; shift ;;
    --uninstall) action=uninstall; shift ;;
    -h | --help) usage 0 ;;
    *) echo "install.sh: unknown option: $1" >&2; usage 2 ;;
    esac
done

if [ -z "$prefix" ]; then
    if [ "$(id -u)" -eq 0 ]; then prefix=/usr/local; else prefix=$HOME/.local; fi
fi
case $prefix in
/*) ;;
*) echo "install.sh: --prefix must be an absolute path" >&2; exit 2 ;;
esac

venv=$prefix/lib/mailyzer
bin=$prefix/bin/mailyzer
man=$prefix/share/man/man1/mailyzer.1
mark=$venv/.installed-by-mailyzer-install.sh

# remove backups of earlier runs, only those this script made
drop_old() {
    for d in "$venv".old.*; do
        if [ -f "$d/${mark##*/}" ]; then rm -rf "$d"; fi
    done
}

ours() {
    [ -L "$bin" ] && [ "$(readlink "$bin")" = "$venv/bin/mailyzer" ]
}

if [ "$action" = uninstall ]; then
    # remove only what this script put there: the venv carries a mark that
    # lists the files it installed, and the command must link into the venv
    if [ ! -f "$mark" ]; then
        echo "install.sh: no installation by this script in $prefix" >&2
        exit 1
    fi
    if ours; then
        rm -f "$bin"
    elif [ -e "$bin" ] || [ -L "$bin" ]; then
        echo "install.sh: leaving $bin alone: not installed by this script" >&2
    fi
    if grep -qx "man $man" "$mark" && [ -f "$man" ] && cmp -s "$man" "$venv/mailyzer.1"; then
        rm -f "$man"
    elif [ -e "$man" ]; then
        echo "install.sh: leaving $man alone: not the one this script installed" >&2
    fi
    rm -rf "$venv"
    drop_old
    echo "mailyzer removed from $prefix"
    exit 0
fi

src=$(cd "$(dirname "$0")" && pwd)
[ -f "$src/pyproject.toml" ] || {
    echo "install.sh: run it from the mailyzer source tree" >&2
    exit 1
}

python=${PYTHON:-python3}
command -v "$python" >/dev/null 2>&1 || { echo "install.sh: $python not found" >&2; exit 1; }
"$python" -c 'import sys; sys.exit(sys.version_info < (3, 9))' || {
    echo "install.sh: Python 3.9 or later is needed" >&2
    exit 1
}
"$python" -c 'import venv, ensurepip' 2>/dev/null || {
    echo "install.sh: the Python venv module is missing (package python3-venv or similar)" >&2
    exit 1
}
if [ -e "$bin" ] && ! ours; then
    echo "install.sh: $bin exists and was not installed by this script" >&2
    exit 1
fi
if [ -e "$venv" ] && [ ! -f "$mark" ]; then
    echo "install.sh: $venv exists and was not installed by this script" >&2
    exit 1
fi
if [ -e "$man" ] && ! { [ -f "$mark" ] && cmp -s "$man" "$venv/mailyzer.1"; }; then
    echo "install.sh: $man exists and was not installed by this script" >&2
    exit 1
fi

echo "installing mailyzer into $venv"
# a venv records its own path and cannot be moved: keep the previous
# installation aside, build the new one in place, and put the old one back
# if that fails, so a failed run changes nothing
old=$venv.old.$$
drop_old  # left behind by runs that were killed
moved=
had=
if [ -f "$mark" ]; then had=1; fi
newbin=
newman=
if [ ! -e "$man" ]; then newman=1; fi
unlink() {
    if [ -n "$newbin" ]; then rm -f "$bin"; fi
    if [ -n "$newman" ]; then rm -f "$man"; fi
}
restore() {
    # remove only what this run built: before the move, $venv is the old one
    if [ -n "$moved" ] || [ -z "$had" ]; then rm -rf "$venv"; fi
    if [ -d "$old" ]; then
        mv "$old" "$venv"
        # the manual page of the installation put back
        if [ -z "$newman" ] && [ -f "$venv/mailyzer.1" ]; then cp "$venv/mailyzer.1" "$man"; fi
    fi
    # and the directories this run created, deepest first
    printf '%s' "$made" | awk '{ print length($0) "\t" $0 }' | sort -rn | cut -f2- |
        while IFS= read -r d; do
            if [ -n "$d" ]; then rmdir "$d" 2>/dev/null || :; fi
        done
}
made=
d=$prefix/lib
while [ ! -d "$d" ]; do
    made="$made$d
"
    d=$(dirname "$d")
done
trap 'set +e; restore; echo "install.sh: installation failed; nothing changed" >&2' EXIT
trap 'exit 1' INT TERM
mkdir -p "$prefix/lib"
if [ -f "$mark" ]; then
    mv "$venv" "$old"
    moved=1
fi
"$python" -m venv "$venv"
"$venv/bin/python" -m pip install --quiet --disable-pip-version-check "$src"
cp "$src/mailyzer.1" "$venv/mailyzer.1"
printf 'bin %s\nman %s\n' "$bin" "$man" >"$mark"

# the links into the prefix; on failure take back only what this run added
for d in "$prefix/bin" "$(dirname "$man")"; do
    while [ ! -d "$d" ]; do
        made="$made$d
"
        d=$(dirname "$d")
    done
done
[ -e "$bin" ] || newbin=1
trap 'set +e; unlink; restore; echo "install.sh: installation failed; nothing changed" >&2' EXIT
mkdir -p "$prefix/bin" "$(dirname "$man")"
ln -sf "$venv/bin/mailyzer" "$bin"
cp "$src/mailyzer.1" "$man"
chmod 644 "$man"
trap - EXIT INT TERM
rm -rf "$old"

"$bin" --version
# under sudo, PATH is sudo's secure_path and says nothing about the user's
if [ -z "${SUDO_USER:-}" ]; then
    case :$PATH: in
    *:"$prefix/bin":*) ;;
    *) echo "note: $prefix/bin is not in PATH" ;;
    esac
fi
