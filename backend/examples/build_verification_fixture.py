"""Rebuild the static upload fixture from our trusted local lab implementation."""

from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

root = Path(__file__).resolve().parents[1]
with ZipFile(root / "examples" / "verification-lab-source.zip", "w") as archive:
    info = ZipInfo("guardian_lab/app.py", date_time=(2026, 1, 1, 0, 0, 0))
    info.compress_type = ZIP_DEFLATED
    archive.writestr(info, (root / "app" / "verification_lab.py").read_bytes())
