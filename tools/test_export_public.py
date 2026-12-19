#!/usr/bin/env python3
# SPDX-License-Identifier: EUPL-1.2
"""Tests of tools/export_public.py: fail-closed classification, approvals pinned by SHA-256, private wins, the deny
scan, and that a refused export leaves nothing behind.

Run from the repository root: python tools/test_export_public.py
"""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
TOOL = HERE / "export_public.py"

MANIFEST_HEAD = "# test manifest\n"


def clean_env() -> dict:
    """The environment without git's repository variables. A hook exports GIT_DIR (absolute in a worktree), and git
    run with it in the temporary repository would init, configure and commit in the real one."""
    return {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}


class ExportTest(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="jc-export-"))
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        self.git("init", "-q")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "test")
        self.git("config", "commit.gpgsign", "false")
        self.write("README.md", "hello\n")
        self.write("HELD.md", "held back\n")
        self.write("docs/a.md", "public doc\n")
        self.write("vectors/1.json", "{}\n")
        self.write("vectors/2.json", "[]\n")
        self.write("tools/check-private.toml", '[[deny]]\nlabel = "estate"\nregex = \'\'\'secret-estate\'\'\'\n')
        self.manifest(["HELD.md", "data/public-manifest.toml", "tools/check-private.toml"])
        self.commit()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.repo, check=True, capture_output=True, env=clean_env())

    def write(self, rel, text):
        p = self.repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8", newline="\n")

    def manifest(self, private):
        body = MANIFEST_HEAD + "\nprivate = [\n" + "".join(f'  "{g}",\n' for g in private) + "]\n\n[public_tree]\n\n[public]\n"
        self.write("data/public-manifest.toml", body)

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "x")

    def run_tool(self, *args):
        env = clean_env()
        env.pop("JUMPCHECK_PRIVATE_PATTERNS", None)
        return subprocess.run([sys.executable, str(TOOL), "--root", str(self.repo), *args], capture_output=True,
                              text=True, env=env)

    def approve_all(self):
        self.assertEqual(self.run_tool("approve", "README.md", "docs/a.md").returncode, 0)
        self.assertEqual(self.run_tool("approve", "--tree", "vectors").returncode, 0)
        self.commit()   # the manifest is private, so approving it changes nothing public

    def test_unclassified_fails(self):
        r = self.run_tool("status")
        self.assertEqual(r.returncode, 1)
        self.assertIn("unclassified: README.md", r.stdout)
        self.assertNotIn("HELD.md", r.stdout.split("export status")[1].replace("private", ""))

    def test_export_only_public(self):
        self.approve_all()
        out = self.tmp / "out"
        r = self.run_tool("export", str(out))
        self.assertEqual(r.returncode, 0, r.stderr)
        got = sorted(p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file())
        self.assertEqual(got, ["EXPORT.txt", "README.md", "docs/a.md", "vectors/1.json", "vectors/2.json"])
        self.assertIn("files 4", (out / "EXPORT.txt").read_text())

    def test_variant_lands_at_its_path_and_may_not_collide(self):
        self.write("export/public/.github/workflows/ci.yml", "name: ci\n")
        self.commit()
        self.approve_all()
        self.assertEqual(self.run_tool("approve", "export/public/.github/workflows/ci.yml").returncode, 0)
        self.commit()
        out = self.tmp / "out"
        r = self.run_tool("export", str(out))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue((out / ".github/workflows/ci.yml").is_file())
        self.assertFalse((out / "export").exists())
        self.write("export/public/README.md", "variant readme\n")
        self.commit()
        self.assertEqual(self.run_tool("approve", "export/public/README.md").returncode, 0)
        self.commit()
        r = self.run_tool("status")
        self.assertEqual(r.returncode, 1)
        self.assertIn("both export to README.md", r.stdout)

    def test_edit_after_approval_stops_export(self):
        self.approve_all()
        self.write("docs/a.md", "public doc, edited\n")
        self.commit()
        r = self.run_tool("export", str(self.tmp / "out"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("stale: docs/a.md", r.stdout)
        self.assertFalse((self.tmp / "out").exists())

    def test_tree_edit_stops_export(self):
        self.approve_all()
        self.write("vectors/3.json", "1\n")
        self.commit()
        r = self.run_tool("status")
        self.assertEqual(r.returncode, 1)
        self.assertIn("stale: vectors/3.json", r.stdout)

    def test_deny_hit_leaves_nothing(self):
        self.write("docs/a.md", "mentions secret-estate here\n")
        self.commit()
        self.approve_all()
        out = self.tmp / "out"
        r = self.run_tool("export", str(out))
        self.assertEqual(r.returncode, 1)
        self.assertIn("docs/a.md:1: estate", r.stderr)
        self.assertFalse(out.exists())

    def test_private_wins_and_conflict(self):
        r = self.run_tool("approve", "HELD.md")
        self.assertEqual(r.returncode, 1)
        self.assertIn("private list", r.stderr)
        self.approve_all()
        self.manifest(["HELD.md", "data/public-manifest.toml", "tools/check-private.toml", "docs/"])
        # keep the approvals: rewrite by approving again after the private list changed
        r = self.run_tool("approve", "README.md")
        self.assertEqual(r.returncode, 0)
        text = (self.repo / "data/public-manifest.toml").read_text()
        text = text.replace("[public]\n", '[public]\n"docs/a.md" = "00"\n')
        (self.repo / "data/public-manifest.toml").write_text(text, encoding="utf-8", newline="\n")
        self.commit()
        r = self.run_tool("status")
        self.assertIn("conflict: docs/a.md", r.stdout)

    def test_private_file_inside_approved_tree_stays_private(self):
        self.manifest(["HELD.md", "data/public-manifest.toml", "tools/check-private.toml", "vectors/2.json"])
        self.commit()
        self.approve_all()
        out = self.tmp / "out"
        r = self.run_tool("export", str(out))
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertTrue((out / "vectors/1.json").is_file())
        self.assertFalse((out / "vectors/2.json").exists())

    def test_wildcard_public_refused(self):
        text = (self.repo / "data/public-manifest.toml").read_text().replace("[public]\n", '[public]\n"docs/*" = "00"\n')
        (self.repo / "data/public-manifest.toml").write_text(text, encoding="utf-8", newline="\n")
        r = self.run_tool("status")
        self.assertEqual(r.returncode, 1)
        self.assertIn("wildcard", r.stderr)

    def test_dirty_tree_refused(self):
        self.approve_all()
        self.write("README.md", "uncommitted\n")
        r = self.run_tool("export", str(self.tmp / "out"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("uncommitted", r.stderr)

    def test_existing_out_refused(self):
        self.approve_all()
        (self.tmp / "out").mkdir()
        r = self.run_tool("export", str(self.tmp / "out"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("exists", r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=1)
