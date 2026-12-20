"""Packs the files for the Devpost upload into out/consequenceos-for-judges.zip."""
import pathlib, zipfile
here = pathlib.Path(__file__).resolve().parent
out = here.parent / "out"
shots = ["02-how", "04-held", "06-approve-page", "08-bypass", "09-audit"]
files = [here / "JUDGES.txt"] + [out / n for n in ("ConsequenceOS-build.pdf", "demo.mp4", "demo.srt")]
with zipfile.ZipFile(out / "consequenceos-for-judges.zip", "w", zipfile.ZIP_DEFLATED) as z:
    for f in files:
        z.write(f, f"consequenceos/{f.name}")
    for s in shots:
        z.write(out / "stills" / f"{s}.png", f"consequenceos/screenshots/{s}.png")
