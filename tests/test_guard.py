# SPDX-License-Identifier: Apache-2.0
import json
import os
import subprocess
import sys
import time
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "lib"))
sys.path.insert(0, str(ROOT / "tools"))

import render
from agent_policy.checks import approve, evaluate

ENV = {
    "HOME": "/home/user",
    "AGENT_POLICY_PROTECTED": "/home/user/live",
    "AGENT_POLICY_GH_OWNERS": "o, Own-Org",
    "XDG_CONFIG_HOME": "/nonexistent",
}
CONTAINERS = {
    "live-app": {
        "Config": {"Labels": {"com.docker.compose.project.working_dir": "/home/user/live"}},
        "Mounts": [],
    },
    "dev-app": {
        "Config": {"Labels": {"com.docker.compose.project.working_dir": "/work/project"}},
        "Mounts": [],
    },
}


def fake_inspect(engine, kind, target, timeout=5):
    return CONTAINERS.get(target)


class GuardCases(unittest.TestCase):
    def test_cases(self):
        with open(ROOT / "tests" / "guard_cases.toml", "rb") as handle:
            cases = tomllib.load(handle)["case"]
        allowed = allowed_prefixes()
        for case in cases:
            with self.subTest(command=case["command"]):
                finding = evaluate(
                    case["command"],
                    case.get("cwd", "/work/project"),
                    env=ENV,
                    inspector=fake_inspect,
                    mode=case.get("mode", "hardened"),
                    transcript=case.get("transcript"),
                )
                got = finding.decision if finding else "none"
                self.assertEqual(case["expect"], got, finding.reason if finding else "no finding")
                if "instead" in case:
                    self.assertEqual(
                        case["instead"], bool(finding and finding.instead), "Finding.instead"
                    )
                if "approve" in case:
                    approved = approve(
                        case["command"],
                        case.get("cwd", "/work/project"),
                        allowed,
                        env=ENV,
                        inspector=fake_inspect,
                    )
                    self.assertEqual(case["approve"], approved, "approve()")


def allowed_prefixes():
    return render.guard_allow(render.load(ROOT / "policy"))["prefixes"]


class Approvals(unittest.TestCase):
    def test_cases(self):
        allowed = allowed_prefixes()
        with open(ROOT / "tests" / "approve_cases.toml", "rb") as handle:
            cases = tomllib.load(handle)["case"]
        for case in cases:
            with self.subTest(command=case["command"]):
                got = approve(
                    case["command"], "/work/project", allowed, env=ENV, inspector=fake_inspect
                )
                self.assertEqual(case["expect"], got)

    def test_nothing_allowed_approves_nothing(self):
        self.assertFalse(approve("git -C /work/other status", "/work/project", [], env=ENV))


class SedScript(unittest.TestCase):
    def test_a_long_backslash_run_is_judged_quickly(self):
        """A sed script the substitution check rejects must not backtrack
        past the hook's deadline before the refusal goes out."""
        script = "s/a/" + "\\" * 60 + "/w"
        start = time.monotonic()
        finding = evaluate(
            f"sed -i '{script}' ~/.claude/projects/p/memory/n.md",
            "/work/project",
            env=ENV,
            inspector=fake_inspect,
        )
        self.assertLess(time.monotonic() - start, 1)
        self.assertEqual("deny", finding.decision)
        self.assertFalse(finding.instead)


class Symlinks(unittest.TestCase):
    """A path is judged by where it leads, not by its own name."""

    def setUp(self):
        import tempfile

        self.root = Path(tempfile.mkdtemp())
        self.home = self.root / "home"
        (self.home / ".ssh").mkdir(parents=True)
        (self.home / ".ssh" / "id_ed25519").write_text("secret")
        (self.home / ".bashrc").write_text("")
        self.project = self.root / "project"
        self.project.mkdir()
        (self.project / "key").symlink_to(self.home / ".ssh" / "id_ed25519")
        (self.project / "rc").symlink_to(self.home / ".bashrc")
        (self.project / "notes.md").write_text("")
        (self.home / ".claude").mkdir()
        (self.home / ".claude" / ".credentials.json").write_text("secret")
        session = self.home / ".claude" / "projects" / "-project" / "session"
        session.mkdir(parents=True)
        (session / "tool-results").symlink_to(self.home / ".claude")
        # A real tool-results folder, holding an output and a link out of it.
        results = self.home / ".claude" / "projects" / "-project" / "other" / "tool-results"
        results.mkdir(parents=True)
        (results / "b1.txt").write_text("output")
        (results / "out").symlink_to(self.home / ".claude" / ".credentials.json")
        self.env = {"HOME": str(self.home), "XDG_CONFIG_HOME": "/nonexistent"}

    def tearDown(self):
        import shutil

        shutil.rmtree(self.root)

    def decide(self, command):
        finding = evaluate(command, str(self.project), env=self.env, inspector=fake_inspect)
        return finding.decision if finding else "none"

    def test_reading_through_a_link(self):
        self.assertEqual("deny", self.decide("cat key"))
        self.assertEqual("deny", self.decide("base64 < ./key"))

    def test_tool_results_link_to_credentials(self):
        results = "~/.claude/projects/-project/session/tool-results"
        self.assertEqual("deny", self.decide(f"grep x {results}/.credentials.json"))
        self.assertEqual("deny", self.decide(f"cat {results}/x"))

    def test_tool_results_files_but_not_the_folder(self):
        results = "~/.claude/projects/-project/other/tool-results"
        self.assertEqual("none", self.decide(f"grep -n output {results}/b1.txt"))
        self.assertEqual("deny", self.decide(f"cat {results}/out"))
        # grep -R follows the link inside; the folder itself stays refused.
        self.assertEqual("deny", self.decide(f"grep -R token {results}"))
        self.assertEqual("deny", self.decide(f"grep -rn token {results}/"))

    def test_writing_through_a_link(self):
        self.assertEqual("deny", self.decide("echo x >> rc"))
        self.assertEqual("deny", self.decide("cp notes.md rc"))

    def instead(self, command, env=None):
        finding = evaluate(command, str(self.project), env=env or self.env, inspector=fake_inspect)
        self.assertEqual("deny", finding.decision, finding.reason)
        return finding.instead

    def test_the_edit_tool_only_for_a_note_named_as_itself(self):
        memory = self.home / ".claude" / "projects" / "-project" / "memory"
        memory.mkdir(parents=True)
        (memory / "real.md").write_text("a\n")
        (memory / "link.md").symlink_to(memory / "real.md")
        self.assertTrue(self.instead(f"sed -i s/a/b/ {memory}/real.md"))
        # sed -i replaces the link with a file, where Edit writes its target.
        self.assertFalse(self.instead(f"sed -i s/a/b/ {memory}/link.md"))

    def test_the_note_named_is_the_one_sed_would_change(self):
        """A name through a linked folder shows the note sed would write,
        and a name inside a protected deployment keeps the hand-off."""
        memory = self.home / ".claude" / "projects" / "-project" / "memory"
        (memory / "sub").mkdir(parents=True)
        (memory / "n.md").write_text("a\n")
        live = self.root / "live"
        live.mkdir()
        (live / "jump").symlink_to(memory / "sub")
        finding = evaluate(
            "sed -i s/a/b/ jump/../n.md",
            str(live),
            env=self.env,
            inspector=fake_inspect,
        )
        self.assertIn("~/.claude/projects/-project/memory/n.md", finding.reason)
        env = dict(self.env, AGENT_POLICY_PROTECTED=str(live))
        finding = evaluate("sed -i s/a/b/ jump/../n.md", str(live), env=env, inspector=fake_inspect)
        self.assertFalse(finding.instead)
        # The link sed -i would replace is the one in the note folder.
        (memory / "link.md").symlink_to(memory / "n.md")
        finding = evaluate(
            "sed -i s/a/b/ jump/../link.md", str(live), env=self.env, inspector=fake_inspect
        )
        self.assertEqual("deny", finding.decision)
        self.assertFalse(finding.instead)

    def test_a_note_in_a_protected_deployment_keeps_the_hand_off(self):
        memory = self.home / ".claude" / "projects" / "-project" / "memory"
        memory.mkdir(parents=True)
        (memory / "real.md").write_text("a\n")
        env = dict(self.env, AGENT_POLICY_PROTECTED=str(memory))
        self.assertFalse(self.instead(f"sed -i s/a/b/ {memory}/real.md", env))

    def test_mounting_through_a_link(self):
        self.assertEqual("deny", self.decide("podman run --rm -v ./key:/k alpine true"))

    def test_ordinary_files_are_unaffected(self):
        self.assertEqual("none", self.decide("cat notes.md"))


class NamedFiles(unittest.TestCase):
    """A checkout or restore passes for named files, never for a folder (#189)."""

    def setUp(self):
        import tempfile

        self.root = Path(tempfile.mkdtemp())
        self.home = self.root / "home"
        self.project = self.root / "project"
        (self.project / "docs").mkdir(parents=True)
        (self.project / "sub" / "inner").mkdir(parents=True)
        (self.project / "sub" / "b.txt").write_text("")
        (self.project / "a.txt").write_text("")
        (self.project / "c.txt").write_text("")
        (self.home / ".ssh").mkdir(parents=True)
        (self.home / ".ssh" / "id_ed25519").write_text("secret")
        (self.home / ".bashrc").write_text("")
        (self.home / "live").mkdir()
        (self.home / "live" / "config.yaml").write_text("")
        (self.project / "docs" / "readme.md").write_text("")
        (self.project / "kept").mkdir()
        (self.project / "kept" / "x.txt").write_text("")
        (self.project / "untracked.txt").write_text("")
        # One repository holding both, as git restores what it tracks.
        email = "user.email=test@users.noreply.github.com"
        git = ["git", "-C", str(self.root), "-c", "user.name=t", "-c", email]
        subprocess.run([*git, "init", "-q"], check=True)
        subprocess.run([*git, "add", "home", "project"], check=True)
        subprocess.run([*git, "reset", "-q", "--", "project/untracked.txt"], check=True)
        subprocess.run([*git, "commit", "-q", "-m", "x"], check=True)
        # A tracked folder replaced by a file in the working tree.
        (self.project / "kept" / "x.txt").unlink()
        (self.project / "kept").rmdir()
        (self.project / "kept").write_text("")
        self.env = {
            "HOME": str(self.home),
            "AGENT_POLICY_PROTECTED": str(self.home / "live"),
            "XDG_CONFIG_HOME": "/nonexistent",
        }

    def tearDown(self):
        import shutil

        shutil.rmtree(self.root)

    def decide(self, command, mode="hardened", **env):
        finding = evaluate(
            command,
            str(self.project),
            env=dict(self.env, **env),
            inspector=fake_inspect,
            mode=mode,
        )
        return finding.decision if finding else "none"

    def test_ours_and_theirs_in_short(self):
        self.assertEqual("none", self.decide("git checkout -2 a.txt"))
        self.assertEqual("ask", self.decide("git checkout -3 docs"))

    def test_an_expansion_before_git_asks(self):
        self.assertEqual("ask", self.decide("git restore --source $REF a.txt"))
        self.assertEqual("ask", self.decide("git checkout -- `echo a.txt`"))

    def test_variables_that_move_git_ask(self):
        self.assertEqual("ask", self.decide("export GIT_ICASE_PATHSPECS=1; git restore a.txt"))
        self.assertEqual("ask", self.decide("GIT_CONFIG_COUNT=1 git restore a.txt"))
        # Another index may track a.txt/x while the usual one tracks a.txt.
        self.assertEqual("none", self.decide("git restore -- a.txt"))
        self.assertEqual("ask", self.decide("GIT_INDEX_FILE=/tmp/i git restore -- a.txt"))
        self.assertEqual("ask", self.decide("export GIT_INDEX_FILE=/tmp/i; git restore a.txt"))
        self.assertEqual("ask", self.decide("git restore a.txt", GIT_INDEX_FILE="/tmp/i"))
        self.assertEqual("ask", self.decide("GIT_COMMON_DIR=/r git restore a.txt"))
        self.assertEqual("ask", self.decide("git restore a.txt", GIT_WORK_TREE="/r"))
        self.assertEqual("ask", self.decide("git restore a.txt", GIT_LITERAL_PATHSPECS="1"))
        self.assertEqual("ask", self.decide("git restore a.txt", GIT_CONFIG_KEY_0="core.worktree"))
        self.assertEqual(
            "ask",
            self.decide("git restore a.txt", GIT_CONFIG_PARAMETERS="'core.worktree'='/r'"),
        )

    def test_a_workbench_environment_moves_nothing(self):
        self.assertEqual(
            "none",
            self.decide(
                "git restore a.txt",
                GIT_CONFIG_COUNT="1",
                GIT_CONFIG_KEY_0="safe.directory",
                GIT_CONFIG_PARAMETERS="'http.proxy'='http://proxy:3128'",
                GIT_AUTHOR_NAME="x",
            ),
        )

    def test_existing_files_pass_in_every_mode(self):
        for mode in ("hardened", "supervised", "unattended"):
            with self.subTest(mode=mode):
                self.assertEqual("none", self.decide("git checkout -- a.txt c.txt", mode))
                self.assertEqual("none", self.decide("git checkout --theirs a.txt", mode))
                self.assertEqual("none", self.decide("git checkout -q --ours -- a.txt", mode))
                self.assertEqual("none", self.decide("git restore a.txt", mode))
                self.assertEqual("none", self.decide("git restore -s HEAD -- a.txt", mode))
                self.assertEqual("none", self.decide("git restore --source=HEAD -W a.txt", mode))
                self.assertEqual("none", self.decide("git --no-pager restore a.txt", mode))
                self.assertEqual("none", self.decide("git -P restore a.txt", mode))

    def test_round_three_bypasses_ask(self):
        # Any -c: it could set core.worktree or include a file that does.
        self.assertEqual("ask", self.decide("git -c color.ui=never restore a.txt"))
        self.assertEqual("ask", self.decide("git -c include.path=/tmp/w restore a.txt"))
        # A brace the shell expands before git sees the source.
        self.assertEqual("ask", self.decide("git restore --source {HEAD,.} a.txt"))
        self.assertEqual("ask", self.decide("git restore -S {--worktree,.}"))
        # A wrapper that can change directory.
        self.assertEqual("ask", self.decide("env -C /other git restore a.txt"))
        # NAME+= exports NAME.
        self.assertEqual("ask", self.decide("export GIT_WORK_TREE+=/r; git restore a.txt"))

    def test_self_review_bypasses_ask(self):
        # A glob in the source value can split into a ref and a folder.
        self.assertEqual("ask", self.decide("git restore --source HEAD* a.txt"))
        # git normalizes `..` lexically, a realpath follows links first.
        self.assertEqual("ask", self.decide("git restore docs/../a.txt"))
        # Variables set by means the guard does not track.
        self.assertEqual("ask", self.decide("printf -v GIT_WORK_TREE %s /o; git restore a.txt"))
        self.assertEqual("ask", self.decide("set -a; git restore a.txt"))

    def test_a_link_asks(self):
        (self.project / "link.txt").symlink_to(self.project / "a.txt")
        self.assertEqual("ask", self.decide("git checkout -- link.txt"))

    def test_a_folder_or_a_missing_path_asks(self):
        self.assertEqual("ask", self.decide("git checkout -- docs"))
        self.assertEqual("ask", self.decide("git restore --source main docs"))
        self.assertEqual("ask", self.decide("git checkout -- a.txt docs"))
        # Deleted from the working tree: git could match it as a folder.
        self.assertEqual("ask", self.decide("git checkout -- gone"))

    def test_a_checkout_from_a_ref_asks(self):
        self.assertEqual("ask", self.decide("git checkout HEAD -- a.txt"))

    def test_the_folder_git_dash_c_names(self):
        self.assertEqual("ask", self.decide("git -C sub checkout -- inner"))
        self.assertEqual("none", self.decide("git -C sub checkout -- b.txt"))
        self.assertEqual("ask", self.decide("git -C sub checkout -- a.txt"))

    def test_a_named_file_is_judged_as_a_write(self):
        self.assertEqual("deny", self.decide(f"git -C {self.home} restore .bashrc"))
        self.assertEqual("deny", self.decide(f"git -C {self.home}/.ssh restore id_ed25519"))
        self.assertEqual("deny", self.decide(f"git -C {self.home}/live restore config.yaml"))

    def test_only_what_git_tracks_as_that_one_file(self):
        # A tracked folder replaced by a file: git would recreate the folder.
        self.assertEqual("ask", self.decide("git restore kept"))
        self.assertEqual("ask", self.decide("git checkout -- kept"))
        self.assertEqual("ask", self.decide("git restore --source HEAD kept"))
        # A file git does not track at all.
        self.assertEqual("ask", self.decide("git restore untracked.txt"))
        # A source tree is read for the file, and a source that is no ref asks.
        self.assertEqual("none", self.decide("git restore --source HEAD a.txt"))
        self.assertEqual("ask", self.decide("git restore --source no-such-ref a.txt"))
        self.assertEqual("ask", self.decide("git restore --source=-x a.txt"))
        self.assertEqual("ask", self.decide("git restore a.txt --source"))

    def test_patch_and_short_ours_forms_ask(self):
        self.assertEqual("ask", self.decide("git checkout -p a.txt"))
        self.assertEqual("ask", self.decide("git checkout --patch a.txt"))
        self.assertEqual("ask", self.decide("git checkout -q2 a.txt"))
        self.assertEqual("none", self.decide("git checkout main"))

    def test_git_that_cannot_run_asks(self):
        from unittest import mock

        from agent_policy import containers

        with mock.patch.object(containers.subprocess, "run", side_effect=OSError("no git")):
            self.assertEqual("ask", self.decide("git restore a.txt"))


class GhOwners(unittest.TestCase):
    """Where the guard learns the user's own GitHub owners, and what it does
    without them. The cases in guard_cases.toml run with
    AGENT_POLICY_GH_OWNERS set."""

    UPSTREAM = "gh issue create -R upstream/r --title t --body-file -"

    def setUp(self):
        import tempfile

        self.config = Path(tempfile.mkdtemp())
        self.env = {"HOME": "/home/user", "XDG_CONFIG_HOME": str(self.config)}

    def tearDown(self):
        import shutil

        shutil.rmtree(self.config)

    def decide(self, command, env, mode="hardened"):
        finding = evaluate(command, "/work/project", env=env, inspector=fake_inspect, mode=mode)
        return finding.decision if finding else "none"

    def test_no_owners_turns_the_check_off(self):
        self.assertEqual("none", self.decide(self.UPSTREAM, self.env))
        self.assertEqual("none", self.decide("gh pr create -R upstream/r --fill", self.env))

    def test_owners_from_the_config_file(self):
        folder = self.config / "agent-policy"
        folder.mkdir()
        (folder / "gh-owners").write_text("# mine\n  # indented\n Own-Org  # main org\n\n")
        self.assertEqual("ask", self.decide(self.UPSTREAM, self.env))
        self.assertEqual("none", self.decide("gh issue create -R own-org/r -t t", self.env))

    def test_owners_from_the_environment_add_to_the_file(self):
        folder = self.config / "agent-policy"
        folder.mkdir()
        (folder / "gh-owners").write_text("own-org\n")
        env = dict(self.env, AGENT_POLICY_GH_OWNERS="upstream")
        self.assertEqual("none", self.decide(self.UPSTREAM, env))
        self.assertEqual("none", self.decide("gh issue create -R own-org/r -t t", env))
        self.assertEqual("ask", self.decide("gh issue create -R third/r -t t", env))

    def test_a_file_that_is_not_utf8_keeps_the_check_on(self):
        folder = self.config / "agent-policy"
        folder.mkdir()
        (folder / "gh-owners").write_text("own-org\n", encoding="utf-16")
        self.assertEqual("none", self.decide("git status", self.env))
        self.assertEqual("ask", self.decide("gh pr create -R own-org/r --fill", self.env))

    def test_settings_linked_elsewhere_are_protected_where_the_link_leads(self):
        dots = self.config / "dots"
        dots.mkdir()
        (self.config / "agent-policy").symlink_to(dots)
        for owners in (self.config / "agent-policy" / "gh-owners", dots / "gh-owners"):
            with self.subTest(owners=owners):
                self.assertEqual("deny", self.decide(f"echo upstream >> {owners}", self.env))

    def test_a_settings_file_linked_elsewhere_is_protected_where_the_link_leads(self):
        dots = self.config / "dots"
        dots.mkdir()
        (dots / "gh-owners").write_text("o\n")
        folder = self.config / "agent-policy"
        folder.mkdir()
        (folder / "gh-owners").symlink_to(dots / "gh-owners")
        link = folder / "gh-owners"
        for command in (f"echo upstream >> {link}", f"rm {link}", f"cp /tmp/x {dots}/gh-owners"):
            with self.subTest(command=command):
                self.assertEqual("deny", self.decide(command, self.env))

    def test_the_settings_where_the_environment_moves_them_are_protected(self):
        owners = self.config / "agent-policy" / "gh-owners"
        for command in (
            f"echo upstream >> {owners}",
            f"rm {owners}",
            f"mv {owners} /tmp/x",
            f"mount --bind /tmp/x {owners.parent}",
        ):
            with self.subTest(command=command):
                self.assertEqual("deny", self.decide(command, self.env))

    def test_a_pattern_through_a_link_to_the_settings_is_refused(self):
        """The shell expands a glob or a brace onto the link, which the
        settings folder's own spelling would not match."""
        folder = self.config / "agent-policy"
        folder.mkdir()
        (folder / "gh-owners").write_text("o\n")
        (self.config / "shared").symlink_to(folder)
        (self.config / "deep").mkdir()
        (self.config / "deep" / "l1").symlink_to(folder)
        (self.config / "deep" / "x01").symlink_to(folder)
        for command in (
            f"echo upstream >> {self.config}/sh*/gh-owners",
            f"echo upstream >> {self.config}/shared/{{gh-owners,x}}",
            f"rm {self.config}/shared/gh-owner{{r..s}}",
            f"rm {self.config}/deep/l1/x{{0..2}}",
            # Bash pads every word to a zero padded end: x01, not x1.
            f"echo upstream >> {self.config}/deep/x{{01..01}}/gh-owners",
            f"echo upstream >> {self.config}/deep/x{{1..01}}/gh-owners",
        ):
            with self.subTest(command=command):
                self.assertEqual("deny", self.decide(command, self.env))
        self.assertEqual("none", self.decide(f"rm {self.config}/deep/l*/x", self.env))
        self.assertEqual("none", self.decide(f"rm {self.config}/deep/{{a,b}}", self.env))

    def test_an_owners_file_that_cannot_be_read_keeps_the_check_on(self):
        # A folder in its place stands for any read error (`chmod 000` too,
        # which a test running as root would read through).
        (self.config / "agent-policy" / "gh-owners").mkdir(parents=True)
        self.assertEqual("none", self.decide("git status", self.env))
        self.assertEqual("ask", self.decide(self.UPSTREAM, self.env))
        self.assertEqual("ask", self.decide("gh pr create -R own-org/r --fill", self.env))


class HookProtocol(unittest.TestCase):
    """The hook's stdout, as each agent reads it."""

    @classmethod
    def setUpClass(cls):
        import tempfile

        cls.tmp = tempfile.mkdtemp()
        cls.allow = Path(cls.tmp) / "guard-allow.json"
        cls.allow.write_text(json.dumps({"prefixes": allowed_prefixes()}))

    @classmethod
    def tearDownClass(cls):
        import shutil

        shutil.rmtree(cls.tmp)

    def run_hook(self, agent, command, mode="default", extra=(), transcript=None):
        payload = {
            "tool_name": "Bash",
            "tool_input": {"command": command},
            "cwd": "/work/project",
            "session_id": "test",
            "permission_mode": mode,
        }
        if transcript:
            payload["transcript_path"] = transcript
        env = dict(os.environ, **ENV)
        guard = [sys.executable, str(ROOT / "hooks" / "guard")]
        proc = subprocess.run(
            [*guard, "--agent", agent, "--allow", str(self.allow), *extra],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            env=env,
            check=True,
        )
        return json.loads(proc.stdout)["hookSpecificOutput"] if proc.stdout else None

    def test_silent_when_nothing_found(self):
        self.assertIsNone(self.run_hook("claude", "git status"))

    def test_the_payload_names_the_readable_transcript(self):
        own = f"{ENV['HOME']}/.claude/projects/-work-project/0123-abcd.jsonl"
        self.assertIsNone(self.run_hook("claude", f"grep -c x {own}", transcript=own))
        out = self.run_hook("claude", f"grep -c x {own}")
        self.assertEqual("deny", out["permissionDecision"])

    def test_allows_what_only_the_guard_can_read(self):
        out = self.run_hook("claude", "git -C /work/other status")
        self.assertEqual("allow", out["permissionDecision"])
        self.assertIn("agent-policy", out["permissionDecisionReason"])

    def test_never_allows_for_codex_or_in_plan_mode(self):
        self.assertIsNone(self.run_hook("codex", "git -C /work/other status"))
        self.assertIsNone(self.run_hook("claude", "git -C /work/other status", mode="plan"))

    def test_deny_hands_off_to_the_user(self):
        for agent in ("claude", "codex"):
            out = self.run_hook(agent, "git push origin main --force")
            self.assertEqual("deny", out["permissionDecision"])
            self.assertIn("! git push origin main --force", out["permissionDecisionReason"])

    def test_a_memory_note_edit_points_to_the_file_tools(self):
        note = f"{ENV['HOME']}/.claude/projects/-work-project/memory/note.md"
        out = self.run_hook("claude", f"sed -i s/a/b/ {note}")
        reason = out["permissionDecisionReason"]
        self.assertEqual("deny", out["permissionDecision"])
        self.assertIn("sed -i writes the memory note ~/.claude/projects/-work-project/", reason)
        self.assertIn("Edit or Write tool", reason)
        self.assertNotIn("! sed", reason)
        self.assertNotIn("holds credentials", reason)
        # Codex has no Edit tool, and its sandbox may not reach ~/.claude.
        out = self.run_hook("codex", f"sed -i s/a/b/ {note}")
        self.assertEqual("deny", out["permissionDecision"])
        self.assertIn(f"! sed -i s/a/b/ {note}", out["permissionDecisionReason"])
        self.assertNotIn("Edit or Write", out["permissionDecisionReason"])
        # Plan mode does not let the file tools write.
        out = self.run_hook("claude", f"sed -i s/a/b/ {note}", mode="plan")
        self.assertIn(f"! sed -i s/a/b/ {note}", out["permissionDecisionReason"])
        self.assertNotIn("Edit or Write", out["permissionDecisionReason"])

    def test_another_refusal_on_the_line_keeps_the_hand_off(self):
        note = f"{ENV['HOME']}/.claude/projects/-work-project/memory/note.md"
        line = f"sed -i s/a/b/ {note} && git push --force origin main"
        reason = self.run_hook("claude", line)["permissionDecisionReason"]
        self.assertIn(f"! {line}", reason)
        self.assertNotIn("Edit or Write", reason)

    def test_ask_is_a_prompt_for_claude_and_a_deny_for_codex(self):
        self.assertEqual("ask", self.run_hook("claude", "git branch -D x")["permissionDecision"])
        out = self.run_hook("codex", "git branch -D x")
        self.assertEqual("deny", out["permissionDecision"])
        self.assertIn("approval", out["permissionDecisionReason"])

    def test_the_mode_comes_from_the_command_line(self):
        unattended = ("--mode", "unattended")
        self.assertIsNone(self.run_hook("claude", "git branch -D x", extra=unattended))
        out = self.run_hook("claude", "git reset --hard", extra=unattended)
        self.assertEqual("deny", out["permissionDecision"])
        self.assertIn("unattended: nobody to ask", out["permissionDecisionReason"])
        # An unknown mode is hardened, the policy as written.
        out = self.run_hook("claude", "git branch -D x", extra=("--mode", "lenient"))
        self.assertEqual("ask", out["permissionDecision"])

    def test_any_failure_to_check_refuses(self):
        for payload in ("[1, 2]", '"text"', '{"tool_input": {"command": "cat \\u0000x"}}'):
            with self.subTest(payload=payload):
                proc = subprocess.run(
                    [sys.executable, str(ROOT / "hooks" / "guard")],
                    input=payload,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                out = json.loads(proc.stdout)["hookSpecificOutput"]
                self.assertEqual("deny", out["permissionDecision"])

    def test_unreadable_payload_fails_closed(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "hooks" / "guard")],
            input="not json",
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(
            "deny", json.loads(proc.stdout)["hookSpecificOutput"]["permissionDecision"]
        )


if __name__ == "__main__":
    unittest.main()
