"""Usage: python scripts/verify_report.py report.json [PUBLIC_KEY_HEX]
Pass the key from the README to pin it; otherwise the embedded key is used (integrity only)."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from redline.report import verify_report  # noqa: E402

doc = json.loads(Path(sys.argv[1]).read_text())
ok = verify_report(doc, sys.argv[2] if len(sys.argv) > 2 else None)
print("VALID" if ok else "INVALID", "-", doc["payload"]["target"], doc["payload"]["fixpack_version"], doc["payload"]["scores"])
sys.exit(0 if ok else 1)
