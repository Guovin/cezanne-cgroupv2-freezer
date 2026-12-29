"""Exercise the real installer in an isolated directory with two builds."""
import hashlib
from pathlib import Path
import shutil
import subprocess
import tempfile

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    cache = root / "cache"
    cache.mkdir(mode=0o700)
    module = root / "module"
    module.mkdir()
    (root / "dist").mkdir()
    shutil.copytree("apm", root / "apm")
    for name in ("cfscan", "cfwait4", "live.sh", "header.sh"):
        shutil.copy(Path("module", name), module)
    for name in ("cfscan", "cfwait4", "live-v1.0.0-beta.1.sh"):
        (cache / name).write_text("legacy")

    def install():
        subprocess.run(["python3", Path("package.py").resolve()], cwd=root, check=True)
        script = next((root / "dist").glob("*.sh")).read_text()
        # Skip device checks and stop before launching the Android worker.
        body = script[script.index("extract()"):].replace("exec /system/bin/sh", "echo")
        result = subprocess.run(["mksh", "-c", f'set -uf; D={cache}\ndie() {{ exit 9; }}\n'+body],
                                capture_output=True, text=True)
        if result.returncode:
            return result.returncode
        worker = Path(result.stdout.strip())
        for name in ("cfscan", "cfwait4"):
            digest = hashlib.sha256((module / name).read_bytes()).hexdigest()
            target = f"{name}-sha256-{digest}"
            assert (cache / target).read_bytes() == (module / name).read_bytes()
            assert f'"$D/{target}"' in worker.read_text()
        return worker

    first = install()
    assert first.is_file()
    before = {p: (p.stat().st_ino, p.read_bytes()) for p in cache.iterdir()}
    assert install() == first
    for name in ("cfscan", "cfwait4"):
        with (module / name).open("ab") as file:
            file.write(b"changed build")
    second = install()
    assert second != first and install() == second
    for path, original in before.items():
        assert (path.stat().st_ino, path.read_bytes()) == original
    second.write_text("corrupt")
    assert install() == 9
    print("Legacy coexistence, reuse, rebuild, integrity rejection PASS")
