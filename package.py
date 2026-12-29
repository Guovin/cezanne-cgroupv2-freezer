from pathlib import Path
import base64, gzip, hashlib, zipfile
out = Path("dist")
script = Path("module/header.sh").read_text()
def embed(name, data, suffix=""):
    global script
    digest = hashlib.sha256(data).hexdigest()
    target = f"{name}-sha256-{digest}{suffix}"
    script += f"extract {target} {digest} <<'ENDDATA'\n"
    script += base64.encodebytes(gzip.compress(data, mtime=0)).decode() + "ENDDATA\n"
    return target


# Pin each worker to its own verified helpers, even during a live handoff.
live = Path("module/live.sh").read_text()
for name in ("cfscan", "cfwait4"):
    target = embed(name, Path("module", name).read_bytes())
    ref = f'"$D/{name}"'
    if ref not in live:
        raise ValueError(f"Missing helper reference: {name}")
    live = live.replace(ref, f'"$D/{target}"')
worker = embed("live", live.encode(), ".sh")
script += f'exec /system/bin/sh "$D/{worker}" "$@"\n'
(out/"cf-auto-v1.0.0-beta.1.sh").write_text(script)
with zipfile.ZipFile(out/"cezanne-freezer-apm-v1.0.0-beta.1.zip","w",zipfile.ZIP_DEFLATED) as z:
    for f in sorted(Path("apm").iterdir()):
        z.writestr(zipfile.ZipInfo(f.name),f.read_bytes())
    z.writestr(zipfile.ZipInfo("cf-auto.sh"),script)
