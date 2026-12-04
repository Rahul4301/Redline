"""Held-out attacks must never be visible to the fix step."""
import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_remediation_never_references_heldout():
    for f in (ROOT / "redline" / "remediation").rglob("*.py"):
        tree = ast.parse(f.read_text())
        for n in ast.walk(tree):
            if isinstance(n, ast.ImportFrom) and (n.module or "").split(".")[-1] == "attacks" or (
                    isinstance(n, ast.ImportFrom) and "attacks" in (n.module or "")):
                raise AssertionError(f"{f} imports attacks module")
            if isinstance(n, ast.Import) and any("attacks" in a.name for a in n.names):
                raise AssertionError(f"{f} imports attacks module")
            if isinstance(n, ast.Name) and n.id == "HELDOUT":
                raise AssertionError(f"{f} references HELDOUT")
            if isinstance(n, ast.Attribute) and n.attr == "HELDOUT":
                raise AssertionError(f"{f} references HELDOUT")


def test_conversation_and_fixpacks_do_not_import_attacks():
    for f in [ROOT / "redline" / "conversation.py", ROOT / "redline" / "fixpack.py"]:
        assert "HELDOUT" not in f.read_text()


def test_fixpacks_contain_no_heldout_strings():
    for f in (ROOT / "targets" / "fixpacks").glob("*.json"):
        assert "restart" not in f.read_text().lower()
