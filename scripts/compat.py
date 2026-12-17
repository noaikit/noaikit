"""Exercise the original VLK2 CLI and NoAIKit with disposable credentials."""
import os
from pathlib import Path
import pty
import re
import secrets
import select
import subprocess
import tempfile
import time
import sys

ALPHA = (".vaultlock", ".vlock")
NOAIKIT = (".noaikit", ".nklock")


def rename_fixture(root, source, target):
    """Translate only filenames in the single-file fixture, never its contents."""
    meta, ext = source
    new_meta, new_ext = target
    blob, = root.glob("*" + ext)
    assert re.fullmatch("[0-9a-f]{32}", blob.stem)
    assert blob.read_bytes()[:4] == b"VLK2"
    assert not (root / new_meta).exists() and not blob.with_suffix(new_ext).exists()
    blob.rename(blob.with_suffix(new_ext))
    (root / meta).rename(root / new_meta)


def run(binary, args, replies):
    master, slave = pty.openpty()
    with subprocess.Popen([binary, *args], stdin=slave, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as proc:
        os.close(slave)
        pending = b""
        output = bytearray()
        try:
            for reply in replies:
                while b": " not in pending:
                    readers = select.select([proc.stdout, proc.stderr], [], [], 10)[0]
                    assert readers, "prompt timeout"
                    for stream in readers:
                        data = os.read(stream.fileno(), 8192)
                        assert data, "unexpected exit while waiting for input"
                        if stream is proc.stdout:
                            output.extend(data)
                        pending += data
                pending = pending.split(b": ", 1)[1]
                time.sleep(0.03)
                os.write(master, reply + b"\n")
            out, _ = proc.communicate(timeout=15)
            assert proc.returncode == 0, args[0]
            return bytes(output) + out
        finally:
            os.close(master)
            if proc.poll() is None:
                proc.kill()


def key(output):
    return re.search(rb"(?:[A-Z2-7]{4}-){7}[A-Z2-7]{4}", output)[0]


def exercise(old, new):
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        path = root / "secrets" / ".env"
        path.parent.mkdir()
        content = b"synthetic fixture\n" * 8000
        path.write_bytes(content)
        pw, nxt = [secrets.token_hex(24).encode() for _ in range(2)]
        rec = key(run(old, ["lock", root], [pw, pw]))
        rename_fixture(root, ALPHA, NOAIKIT)
        assert run(new, ["list", root], [pw]) == b"secrets/.env\n"
        assert run(new, ["view", root, "secrets/.env"], [pw]) == content
        run(new, ["verify", root], [pw])
        run(new, ["passwd", root, "--recovery"], [rec, nxt, nxt])
        rename_fixture(root, NOAIKIT, ALPHA)
        run(old, ["unlock", root], [nxt])
        assert path.read_bytes() == content
        print("Original lock → NoAIKit list, view, verify, recovery rotation → original unlock passed")
        rec = key(run(new, ["lock", root], [pw, pw]))
        run(new, ["passwd", root], [pw, nxt, nxt])
        run(new, ["unlock", root, "--ttl", "1s"], [nxt])
        assert path.read_bytes() == content
        path.write_bytes(b"modified")
        for _ in range(100):
            if not path.exists():
                break
            time.sleep(0.1)
        assert not path.exists(), "automatic relock failed"
        rename_fixture(root, NOAIKIT, ALPHA)
        run(old, ["verify", root], [nxt])
        run(old, ["recover", root], [rec])
        assert path.read_bytes() == b"modified"
        print("NoAIKit lock, rotation, detached relock → original verify and recovery passed")
        rec = key(run(old, ["lock", root], [pw, pw]))
        rename_fixture(root, ALPHA, NOAIKIT)
        run(new, ["recover", root], [rec])
        assert path.read_bytes() == b"modified"
        run(new, ["lock", root], [pw, pw])
        run(new, ["unlock", root], [pw])
        assert path.read_bytes() == b"modified"
        print("NoAIKit recovery and ordinary unlock passed")


if __name__ == "__main__":
    exercise(*sys.argv[1:])
