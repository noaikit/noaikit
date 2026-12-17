"""Exercise two real terminal CLIs using disposable, randomly generated credentials."""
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
        assert run(new, ["list", root], [pw]) == b"secrets/.env\n"
        assert run(new, ["view", root, "secrets/.env"], [pw]) == content
        run(new, ["verify", root], [pw])
        run(new, ["passwd", root, "--recovery"], [rec, nxt, nxt])
        run(old, ["unlock", root], [nxt])
        assert path.read_bytes() == content
        print("Original lock → new list, view, verify, recovery rotation → original unlock passed")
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
        run(old, ["verify", root], [nxt])
        run(old, ["recover", root], [rec])
        assert path.read_bytes() == b"modified"
        print("New lock, rotation, detached relock → original verify and recovery passed")
        rec = key(run(old, ["lock", root], [pw, pw]))
        run(new, ["recover", root], [rec])
        assert path.read_bytes() == b"modified"
        run(new, ["lock", root], [pw, pw])
        run(new, ["unlock", root], [pw])
        assert path.read_bytes() == b"modified"
        print("New recovery and ordinary unlock passed")


if __name__ == "__main__":
    exercise(*sys.argv[1:])
