"""CI-only canonical build of the frozen cloud candidate (NOT an installer).
Cloud CI packages on Linux. ZipInfo.create_system and Path sorting are
platform-dependent; recreate that canonical byte layout on the Windows runner.
The executable install path independently pins both output digests in Rust.
"""
import hashlib
import json
import sys
import zipfile
from pathlib import Path

PAYLOAD_SHA = 'edbacb91f652aef53eeca5a5ca245ae46a977fe2b2134b84d6b17cb36a5cc0db'
MANIFEST_SHA = 'b7c7a53d171b3114cfa19b56084ed333fae42f6691d5395d117c112989209889'
EXPECTED = {'LICENSE', 'upstream-lock.json', 'src/adapter.mjs', 'src/worker.mjs',
            'src/sandbox-adapter.mjs', 'src/sandbox-worker.mjs'} | {
                f'drives/{name}.json' for name in ('123','ali','baidu','mobile','quark','tianyi','uc','xunlei')}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(root, out):
    names = {p.relative_to(root).as_posix() for p in [*root.glob('src/*.mjs'),
             *root.glob('drives/*.json'), root/'LICENSE', root/'upstream-lock.json']}
    if names != EXPECTED:
        raise ValueError('Unexpected cloud source inventory')
    out.mkdir(parents=True, exist_ok=False)
    payload = out/'cloud-payload.zip'
    with zipfile.ZipFile(payload, 'w', compression=zipfile.ZIP_STORED) as z:
        for name in sorted(names):
            info = zipfile.ZipInfo(name, (2026,1,1,0,0,0))
            info.create_system = 3
            info.create_version = 20
            info.extract_version = 20
            info.external_attr = 0o100644 << 16
            z.writestr(info, (root/name).read_bytes())
    if sha(payload.read_bytes()) != PAYLOAD_SHA:
        raise ValueError('Frozen cloud payload digest mismatch')
    # Use the original packer's manifest validation/output. Only the two
    # fields derived from the platform-dependent ZIP identity are rebuilt.
    data = json.loads((root/'dist/manifest.json').read_text(encoding='utf-8'))
    data['checksum'] = PAYLOAD_SHA
    data['version'] = '0.3.0-dev.' + PAYLOAD_SHA[:16]
    raw = (json.dumps(data, ensure_ascii=False, indent=2)+'\n').encode('utf-8')
    if sha(raw) != MANIFEST_SHA:
        raise ValueError('Frozen cloud manifest digest mismatch')
    (out/'manifest.json').write_bytes(raw)
    print('PASS: canonical approved cloud payload and manifest')


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit('usage: plugin-stage04b02-candidate.py CLOUD_ROOT NEW_OUTPUT_DIRECTORY')
    build(Path(sys.argv[1]), Path(sys.argv[2]))
