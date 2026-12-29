from pathlib import Path
import base64, gzip, hashlib, zipfile
out = Path("dist")
script = Path("module/header.sh").read_text()
for name in ("live.sh","cfscan","cfwait4"):
    data = Path("module",name).read_bytes()
    target = "live-rc5.6.sh" if name=="live.sh" else name
    script += f"extract {target} {hashlib.sha256(data).hexdigest()} <<'ENDDATA'\n"
    script += base64.encodebytes(gzip.compress(data,mtime=0)).decode()+"ENDDATA\n"
script += 'exec /system/bin/sh "$D/live-rc5.6.sh" "$@"\n'
(out/"cf-auto-rc5.6.sh").write_text(script)
with zipfile.ZipFile(out/"cezanne-cf-auto-rc5.6.zip","w",zipfile.ZIP_DEFLATED) as z:
    for f in sorted(Path("apm").iterdir()):
        z.writestr(zipfile.ZipInfo(f.name),f.read_bytes())
    z.writestr(zipfile.ZipInfo("cf-auto.sh"),script)
