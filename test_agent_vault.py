import io
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import agent_vault


class TestAgentVault(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.vdir = Path(self.tmp.name) / "vault"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_put_has_list_delete(self) -> None:
        with mock.patch.object(sys, "stdin", io.StringIO("super-secret-token-123\n")):
            rc = agent_vault.main(["--dir", str(self.vdir), "put", "GITHUB_TOKEN"])
        self.assertEqual(rc, 0)
        self.assertEqual(stat.S_IMODE(os.stat(self.vdir).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(self.vdir / "master.key").st_mode), 0o600)
        self.assertEqual(agent_vault.main(["--dir", str(self.vdir), "has", "GITHUB_TOKEN"]), 0)
        self.assertEqual(agent_vault.main(["--dir", str(self.vdir), "has", "MISSING"]), 1)
        self.assertEqual(agent_vault.main(["--dir", str(self.vdir), "delete", "GITHUB_TOKEN"]), 0)
        self.assertEqual(agent_vault.main(["--dir", str(self.vdir), "has", "GITHUB_TOKEN"]), 1)

    def test_exec_redacts_secret_from_stdout_and_stderr(self) -> None:
        secret = "sk-live-998877665544332211"  # noqa: S105
        with mock.patch.object(sys, "stdin", io.StringIO(secret)):
            agent_vault.main(["--dir", str(self.vdir), "put", "API_KEY"])

        out = io.StringIO()
        err = io.StringIO()
        with mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err):
            rc = agent_vault.main([
                "--dir", str(self.vdir),
                "exec", "--env", "MY_KEY=API_KEY", "--",
                sys.executable, "-c",
                "import os, sys; print('OUT:' + os.environ['MY_KEY']); sys.stderr.write('ERR:' + os.environ['MY_KEY'])",
            ])
        self.assertEqual(rc, 0)
        self.assertNotIn(secret, out.getvalue())
        self.assertNotIn(secret, err.getvalue())
        self.assertIn("[REDACTED]", out.getvalue())
        self.assertIn("[REDACTED]", err.getvalue())

    def test_write_env_sets_0600(self) -> None:
        secret = "tok_abcdef123456\nEXTRA=1"  # noqa: S105
        with mock.patch.object(sys, "stdin", io.StringIO(secret)):
            agent_vault.main(["--dir", str(self.vdir), "put", "BOT_TOKEN"])
        env_file = Path(self.tmp.name) / "app.env"
        rc = agent_vault.main(["--dir", str(self.vdir), "write-env", "BOT_TOKEN", str(env_file), "TG_TOKEN"])
        self.assertEqual(rc, 0)
        self.assertEqual(stat.S_IMODE(os.stat(env_file).st_mode), 0o600)
        content = env_file.read_text(encoding="utf-8")
        self.assertIn('TG_TOKEN="tok_abcdef123456\\nEXTRA=1"', content)
        self.assertEqual(len(content.splitlines()), 1)


if __name__ == "__main__":
    unittest.main()
