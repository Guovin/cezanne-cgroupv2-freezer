"""Scan the Git index before push or CI build. Never echo matched data."""
from pathlib import PurePosixPath
import re
import subprocess

BLOCK = re.compile(
    r'gh[pousr]_[a-z0-9]{24}|github_pat_[a-z0-9_]{25}|AKIA[A-Z0-9]{16}'
    r'|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|[?&]sig=[^ &]{12,}'
    r'|(?:superkey|api[_-]?key|password|secret|access_token)\s*[:=]\s*["\x27]?[\w./+=-]{8,}'
    r'|/(?:sdcard|storage/emulated/\d+|Users|home)/[\w.-]+/'
    r'|(?:imei|android_id|serialno|boot_id)\s*[:=]\s*[a-z0-9-]{8,}'
    r'|\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b', re.I)


def unsafe(name, data):
    path = PurePosixPath(name)
    if path.suffix.lower() in {
        '.img', '.apk', '.kpm', '.zip', '.gz', '.tar', '.7z', '.log',
        '.diag', '.pem', '.key', '.p12', '.jks', '.keystore', '.db', '.pfx'
    } or path.name in {'Image', '.env', 'adbkey', 'id_rsa', 'id_ed25519'}:
        return True
    if b'\0' in data or BLOCK.search(data.decode('utf8', 'replace')):
        return True
    if name == 'tests/integration.py':
        # Android app UIDs and MCS labels in this fixture use synthetic ranges.
        return bool(re.search(rb'(?<!\d)10\d{3}(?!\d)|c\d+,c256,c512,c768', data))
    return False


def main():
    assert unsafe('boot.img', b'')
    assert unsafe('sample', b'ghp_' + b'x'*36)
    assert unsafe('sample', b'superkey=' + b'x'*16)
    assert not unsafe('sample', b'public example')
    index = subprocess.check_output(['git', 'ls-files', '-s', '-z'])
    failed = False
    for entry in index.split(b'\0'):
        if not entry:
            continue
        meta, raw = entry.split(b'\t', 1)
        mode, oid, stage = meta.split()
        name = raw.decode()
        if (mode not in (b'100644', b'100755') or stage != b'0' or
                unsafe(name, subprocess.check_output(['git', 'cat-file', 'blob', oid]))):
            print('Review staged file', ascii(name))
            failed = True
    if failed:
        raise SystemExit(1)
    print('Privacy checks passed')


if __name__ == '__main__':
    main()
