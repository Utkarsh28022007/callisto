"""
Downloads public SMS spam, Indian banking/telecom SMS scam, and phishing email datasets
into ml_training/datasets/ (outside phishlens/ web app).
"""
import io
import os
import urllib.request
import zipfile

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "datasets")
os.makedirs(DATA_DIR, exist_ok=True)

SOURCES = [
    {
        "name": "UCI SMS Spam Collection",
        "url": "https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip",
        "type": "zip",
        "dest": os.path.join(DATA_DIR, "uci_sms"),
    },
    {
        "name": "India Spam SMS Classification (GitHub)",
        "url": "https://raw.githubusercontent.com/junioralive/india-spam-sms-classification/main/dataset/spam_ham_india.csv",
        "type": "file",
        "dest": os.path.join(DATA_DIR, "spam_ham_india.csv"),
    },
    {
        "name": "Phishing Email Dataset (Hugging Face)",
        "url": "https://huggingface.co/datasets/zefang-liu/phishing-email-dataset/resolve/main/Phishing_Email.csv",
        "type": "file",
        "dest": os.path.join(DATA_DIR, "Phishing_Email.csv"),
    },
]


def download_all():
    headers = {"User-Agent": "Mozilla/5.0 (PhishLens-Offline-Trainer/1.0)"}
    for src in SOURCES:
        print(f"Downloading {src['name']}...")
        req = urllib.request.Request(src["url"], headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=45) as resp:
                raw = resp.read()
            if src["type"] == "zip":
                os.makedirs(src["dest"], exist_ok=True)
                with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                    zf.extractall(src["dest"])
                print(f"  Extracted -> {src['dest']} ({len(raw):,} bytes)")
            else:
                with open(src["dest"], "wb") as f:
                    f.write(raw)
                print(f"  Saved -> {src['dest']} ({len(raw):,} bytes)")
        except Exception as exc:
            print(f"  FAILED {src['name']}: {exc}")
            raise


if __name__ == "__main__":
    download_all()
