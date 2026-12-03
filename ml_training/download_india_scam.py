"""
Downloads Indian scam/fraud SMS dataset (anmolshrivastav/scam-ham-india) into ml_training/datasets/.
"""
import os
import urllib.request

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "datasets")
os.makedirs(DATA_DIR, exist_ok=True)

TARGETS = [
    (
        "anmolshrivastav/scam-ham-india",
        "https://huggingface.co/datasets/anmolshrivastav/scam-ham-india/resolve/main/scam_hum_india.csv",
        os.path.join(DATA_DIR, "scam_hum_india.csv"),
    ),
]

headers = {"User-Agent": "Mozilla/5.0 (PhishLens-Offline-Trainer/1.0)"}
for name, url, dest in TARGETS:
    print(f"Downloading {name}...")
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=45) as resp:
        raw = resp.read()
    with open(dest, "wb") as f:
        f.write(raw)
    print(f"  Saved -> {dest} ({len(raw):,} bytes)")
