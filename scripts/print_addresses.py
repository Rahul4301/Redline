"""Print agent addresses (from seeds in .env) and the Redline report public key, for the README."""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from dotenv import load_dotenv
from uagents.crypto import Identity

from redline.report import load_or_create_key, public_hex

load_dotenv()
for name, var in (("Redline", "REDLINE_SEED"), ("Specialist", "SPECIALIST_SEED"), ("AstroAdvisor", "TARGET_SEED")):
    seed = os.getenv(var)
    print(f"{name:13}", Identity.from_seed(seed, 0).address if seed else f"(set {var})")
print("Report public key:", public_hex(load_or_create_key()))
