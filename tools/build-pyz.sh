#!/bin/sh
# Build dist/mailyzer.pyz: mailyzer and its dependencies in one file that
# needs nothing but a Python interpreter (3.9 or later) to run.
#
# All dependencies are pure Python, in the versions pinned in
# tools/pyz-requirements.txt; the build stops when one of them no longer
# supports the oldest Python mailyzer supports. Set MINPYTHON to an
# interpreter of that version to run the finished file with it.
set -eu

cd "$(dirname "$0")/.."
python=${PYTHON:-python3}
minpy=$(sed -n 's/^requires-python = ">=\([0-9.]*\)"/\1/p' pyproject.toml)

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT INT TERM

"$python" -m pip wheel --quiet --no-deps --wheel-dir "$work/whl" . -r tools/pyz-requirements.txt
"$python" -m pip install --quiet --no-deps --no-compile --target "$work/app" "$work"/whl/*.whl
rm -rf "$work/app/bin" "$work"/app/*.dist-info/direct_url.json

# every bundled package must still run on the oldest supported Python
"$python" - "$work/app" "$minpy" <<'PY'
import pathlib
import sys
from email.parser import Parser

try:
    from packaging.specifiers import SpecifierSet
except ImportError:  # pip carries its own copy
    from pip._vendor.packaging.specifiers import SpecifierSet

app, minpy = pathlib.Path(sys.argv[1]), sys.argv[2]
bad = []
for meta in app.glob("*.dist-info/METADATA"):
    info = Parser().parsestr(meta.read_text(encoding="utf-8"))
    spec = info.get("Requires-Python")
    if spec and minpy not in SpecifierSet(spec):
        bad.append(f"{info['Name']} {info['Version']} needs Python {spec}")
if bad:
    sys.exit("build-pyz.sh: " + "; ".join(bad))
PY
# Code in a zip file is compiled on every start; keep the SyntaxWarnings of
# third-party modules (pyspf has some) off the user's screen.
cat >"$work/app/__main__.py" <<'PY'
import sys
import warnings

warnings.filterwarnings("ignore", category=SyntaxWarning)

from mailyzer.cli import main  # noqa: E402

sys.exit(main())
PY

mkdir -p dist
"$python" -m zipapp "$work/app" --python "/usr/bin/env python3" --compress \
    --output dist/mailyzer.pyz
minpython=${MINPYTHON:-python$minpy}
if command -v "$minpython" >/dev/null 2>&1; then
    printf 'From: a@example.org\n\nx\n' | "$minpython" dist/mailyzer.pyz -n >/dev/null
    echo "dist/mailyzer.pyz (Python >= $minpy, runs with $("$minpython" -V 2>&1))"
else
    echo "dist/mailyzer.pyz (Python >= $minpy)"
    echo "warning: $minpython not found; the file was not run with Python $minpy" >&2
    echo "         set MINPYTHON to an interpreter of that version to check it" >&2
fi
