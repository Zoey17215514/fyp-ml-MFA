"""Build azure-deploy.zip: app code + trained model files + a slim requirements.txt.
Run from the project root:   python deploy/make_azure_zip.py
Leaves out data/, .env, .venv, instance/ and the huge ml/artifacts/_duckdb_tmp working folder."""
import os
import sys
import zipfile
from importlib.metadata import PackageNotFoundError, version

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ART = os.path.join(ROOT, "ml", "artifacts")
MODEL_FILES = ["rf.joblib", "svm.joblib", "platt.joblib", "features.json", "freq_maps.json",
               "thresholds.json", "ensemble.json", "metrics.json"]

try:
    skl = version("scikit-learn")
except PackageNotFoundError:
    sys.exit("scikit-learn is not installed in this Python - run this script with your project's .venv python.")

REQS = f"""flask
flask-sqlalchemy
psycopg2-binary
gunicorn
scikit-learn=={skl}
pandas
numpy
joblib
pyotp
qrcode[pil]
geoip2
user-agents
python-dotenv
tzdata
"""

missing = [f for f in MODEL_FILES if f not in ("ensemble.json", "metrics.json") and not os.path.exists(os.path.join(ART, f))]
if missing:
    sys.exit(f"Missing model files in ml/artifacts: {missing}  (run ml/train.py first)")

out = os.path.join(ROOT, "azure-deploy.zip")
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for folder, dirs, files in os.walk(os.path.join(ROOT, "app")):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        for f in files:
            full = os.path.join(folder, f)
            z.write(full, os.path.relpath(full, ROOT))
    z.write(os.path.join(ROOT, "run.py"), "run.py")
    z.writestr("requirements.txt", REQS)
    for f in MODEL_FILES:
        full = os.path.join(ART, f)
        if os.path.exists(full):
            z.write(full, f"ml/artifacts/{f}")
size = os.path.getsize(out) / 1e6
print(f"Created {out}  ({size:.1f} MB)  - scikit-learn pinned to {skl}")
