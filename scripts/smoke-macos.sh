#!/bin/sh
# Run from a checkout with the installed CLI on PATH, Swift and Python 3.
set -eu
[ "$(uname -s)" = Darwin ] || { echo 'Run on macOS.' >&2; exit 1; }
scripts=$(CDPATH='' cd "$(dirname "$0")" && pwd)
cli=$(command -v noaikit) || { echo 'Install noaikit on PATH first.' >&2; exit 1; }
work=$(mktemp -d "${TMPDIR:-/tmp}/noaikit-smoke.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM

# Stage both actions without changing the user's Finder services.
swift "$scripts/../installers/install-finder.swift" "$cli" "$work/Services"
python3 -IB - "$scripts" "$cli" "$work" <<'PY'
from pathlib import Path
import plistlib
import secrets
import sys
import time

sys.path.insert(0, sys.argv[1])
from compat import key, run  # The CLI reads passwords from a terminal.

cli = Path(sys.argv[2]).absolute()
work = Path(sys.argv[3])
for verb in ("lock", "unlock"):
    title = f"NoAIKit: {verb.title()} Folder"
    bundle = work / "Services" / (title + ".workflow") / "Contents"
    info = plistlib.loads((bundle / "Info.plist").read_bytes())
    service, = info["NSServices"]
    assert service["NSMenuItem"]["default"] == title
    assert service["NSSendFileTypes"] == ["public.folder"]
    assert service["NSMessage"] == "runWorkflowAsService"
    doc = plistlib.loads((bundle / "document.wflow").read_bytes())
    assert doc["workflowMetaData"]["serviceApplicationBundleID"] == "com.apple.finder"
    action, = doc["actions"]
    command = action["action"]["ActionParameters"]["COMMAND_STRING"]
    quoted = "'" + str(cli).replace("'", "'\\''") + "'"
    assert f'{quoted} {verb} "$@"' in command
print("Finder lock and unlock workflows passed")

root = work / "test folder"
name = "nested/note.txt"
note = root / name
note.parent.mkdir(parents=True)
note.write_bytes(b"disposable\n")
note.chmod(0o640)
pw, new = [secrets.token_hex(24).encode() for _ in range(2)]
recovery = key(run(cli, ["lock", root], [pw, pw]))
assert not note.exists() and (root / ".noaikit").is_file()
assert run(cli, ["list", root], [pw]) == name.encode() + b"\n"
assert run(cli, ["view", root, name], [pw]) == b"disposable\n"
run(cli, ["verify", root], [pw])
run(cli, ["passwd", root], [pw, new, new])
run(cli, ["unlock", root, "--ttl", "2s"], [new])
assert note.read_bytes() == b"disposable\n" and (root / ".noaikit.ttl").exists()
note.write_bytes(b"edited")
deadline = time.monotonic() + 20
while note.exists() or (root / ".noaikit.ttl").exists():
    if time.monotonic() > deadline:
        raise TimeoutError("automatic relock did not finish")
    time.sleep(0.1)
run(cli, ["verify", root], [new])
run(cli, ["recover", root], [recovery])
assert note.read_bytes() == b"edited" and note.stat().st_mode & 0o777 == 0o640
assert not (root / ".noaikit").exists() and not list(root.glob("*.nklock"))
print("CLI lock, list, view, verify, passwd, timed unlock, relock and recovery passed")
PY
