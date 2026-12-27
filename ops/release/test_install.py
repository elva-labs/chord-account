"""Exercise the actual installer in a temporary filesystem with inert packages."""
import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest


class Installation(unittest.TestCase):
    def test_interrupted_candidate_is_never_the_backup(self):
        with tempfile.TemporaryDirectory() as root:
            work = Path(root)
            private = work / "secrets"
            private.mkdir()
            (private / "ready").touch()
            script = Path("ops/host/install.sh").read_text()
            script = script.replace("/opt/chord", root).replace("/etc/chord", str(private))
            script = script.replace("/etc/systemd/system/", root + "/")
            script = script.replace("mv -Tf next", "mv -f next") if os.uname().sysname != "Linux" else script
            stubs = """
systemctl() { true; }
ssh-keygen() { true; }
sha256sum() { true; }
"""
            if os.uname().sysname != "Linux":
                stubs += 'mv() { command mv -fh "$2" "$3"; }\n'

            def run(action, value=""):
                stream = io.BytesIO()
                if action == "install":
                    for name in ("cert", "key", "environment"):
                        (private / name).write_text(value)
                    with tarfile.open(fileobj=stream, mode="w") as archive:
                        for name in ("relay", "relay.service", "SHA256SUMS"):
                            entry = tarfile.TarInfo(name)
                            entry.size = len(value)
                            archive.addfile(entry, io.BytesIO(value.encode()))
                subprocess.run(["bash", "-c", stubs + script, "install", action],
                               input=stream.getvalue(), check=True)

            run("install", "good")
            run("prune")
            run("install", "interrupted")
            run("install", "failed")
            run("rollback")
            self.assertEqual((work / "current/relay").read_text(), "good")
            for name in ("cert", "key", "environment"):
                self.assertEqual((private / name).read_text(), "good")
