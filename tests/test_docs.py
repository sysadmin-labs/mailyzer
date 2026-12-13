"""Every finding id the code can emit is documented, and nothing else."""

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _code_ids():
    ids = set()
    for f in (ROOT / "src" / "mailyzer").glob("*.py"):
        s = f.read_text(encoding="utf-8")
        ids |= set(re.findall(r'Finding\(\s*"([a-z_]+)"', s))
        for a, b in re.findall(r'Finding\(\s*"([a-z_]+)" if \w+ else "([a-z_]+)"', s):
            ids |= {a, b}
        for m in re.findall(r'Finding\(\s*f"\{method\}_([a-z_]+)"', s):
            ids |= {f"{x}_{m}" for x in ("spf", "dkim", "dmarc")}
    return ids


def test_findings_are_documented():
    code = _code_ids()
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    table = readme.split("## Findings")[1].split("\n## ")[0]
    documented = set(re.findall(r"`([a-z]+_[a-z_]+)`", table))
    man = set(re.findall(r"Sy ([a-z]+_[a-z_]+)", (ROOT / "mailyzer.1").read_text(encoding="utf-8")))
    assert len(code) > 50
    assert code == documented
    assert code == man
