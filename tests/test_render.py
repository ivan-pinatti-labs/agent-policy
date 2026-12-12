# SPDX-License-Identifier: Apache-2.0
import json
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import render


class Render(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        assert render.main(["--out", cls.tmp]) == 0
        cls.claude = json.loads((Path(cls.tmp) / "claude" / "50-agent-policy.json").read_text())
        cls.rules_file = Path(cls.tmp) / "codex" / "agent-policy.rules"

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def test_nothing_machine_specific(self):
        for path in Path(self.tmp).rglob("*"):
            if path.is_file():
                self.assertNotIn("/home/", path.read_text(), path)

    def test_claude_permissions(self):
        perms = self.claude["permissions"]
        for decision in render.DECISIONS:
            self.assertTrue(perms[decision], decision)
            self.assertEqual(len(perms[decision]), len(set(perms[decision])), decision)
        self.assertIn("Bash(git push *)", perms["allow"])
        self.assertIn("Bash(git -C * reset *)", perms["ask"])
        # Closing or reopening a pull request asks, where its siblings in the
        # flow run.
        self.assertIn("Bash(gh pr close *)", perms["ask"])
        self.assertNotIn("Bash(gh pr close *)", perms["allow"])
        self.assertIn("Bash(gh pr reopen *)", perms["ask"])
        self.assertNotIn("Bash(gh pr reopen *)", perms["allow"])
        self.assertIn("Bash(gh pr ready *)", perms["allow"])
        self.assertIn("Bash(git -C * push --force *)", perms["deny"])
        self.assertIn("Bash(*git*push*--force*)", perms["deny"])
        self.assertNotIn("Bash(env *)", perms["allow"])

    def test_infrastructure_tools(self):
        perms = self.claude["permissions"]
        for rule in (
            "eksctl get *",
            "helmfile diff *",
            "kubeseal --fetch-cert *",
            "pluto detect *",
        ):
            self.assertIn(f"Bash({rule})", perms["allow"])
        # The read rule allows `eksctl utils describe-stacks`, so `utils` as a
        # whole must not ask, or the ask would win.
        self.assertNotIn("Bash(eksctl utils *)", perms["ask"])
        for rule in ("*helmfile *--helm-binary*", "*kubeseal*--re-encrypt*", "*eksctl create *"):
            self.assertIn(f"Bash({rule})", perms["ask"])
        for rule in (
            "*eksctl delete cluster*",
            "*eksctl delete * cluster*",
            "*helmfile destroy*",
            "*kubeseal*--recovery-unseal*",
        ):
            self.assertIn(f"Bash({rule})", perms["deny"])

    def test_infrastructure_forms_the_prefixes_miss(self):
        # Each command, bare or with a profile in front, meets a Claude ask
        # or deny pattern, read with `*` as any text, as Claude Code does.
        import re

        def meets(command, decision):
            for rule in self.claude["permissions"][decision]:
                body = rule[len("Bash(") : -1] if rule.startswith("Bash(") else None
                regex = body and "".join(".*" if c == "*" else re.escape(c) for c in body)
                if regex and re.fullmatch(regex, command, re.S):
                    return True
            return False

        for prefix in ("", "AWS_PROFILE=dev-readonly "):
            for command in ("helmfile -b /tmp/x diff", "helmfile diff -k/tmp/x"):
                with self.subTest(command=prefix + command):
                    self.assertTrue(meets(prefix + command, "ask"))
            for command in (
                "helmfile destroy",
                "helmfile delete",
                "helmfile -e prod destroy",
                "helmfile -e prod delete",
                "eksctl delete cluster --name c",
                "eksctl -v 4 delete cluster --name c",
                "eksctl delete --region=us-east-1 cluster",
            ):
                with self.subTest(command=prefix + command):
                    self.assertTrue(meets(prefix + command, "deny"))

    def test_no_rule_claude_code_warns_about(self):
        # File tools match only Edit(...) rules (Edit covers Write). A `:*`
        # is the old prefix syntax: anywhere but the end it warns, and at the
        # end it keeps any other `*` literal.
        for decision in render.DECISIONS:
            for rule in self.claude["permissions"][decision]:
                self.assertFalse(rule.startswith("Write("), rule)
                if rule.startswith("Bash(") and ":*" in rule:
                    self.assertTrue(rule.endswith(":*)"), rule)
                    self.assertNotIn("*", rule[5:-3], rule)

    def test_no_allow_rule_has_a_wildcard_before_the_subcommand(self):
        # Claude Code warns at every start about an allow rule with a `*`
        # before the rest of the command; the guard approves those forms.
        for rule in self.claude["permissions"]["allow"]:
            if rule.startswith("Bash("):
                self.assertNotRegex(rule[5:-1], r"\*\s+\S", rule)

    def test_the_guard_gets_the_allowed_prefixes(self):
        allow = json.loads((Path(self.tmp) / "claude" / "guard-allow.json").read_text())
        self.assertIn(["git", "status"], allow["prefixes"])
        self.assertIn(["git", "push"], allow["prefixes"])
        self.assertNotIn(["git", "reset"], allow["prefixes"])
        self.assertEqual(len(allow["prefixes"]), len({tuple(p) for p in allow["prefixes"]}))

    def test_the_guard_gets_the_ask_and_deny_rules(self):
        # The ask log (lib/agent_policy/asklog.py) names the rule a line meets.
        static = json.loads((Path(self.tmp) / "claude" / "guard-allow.json").read_text())["static"]
        self.assertIn(
            {"decision": "ask", "rule": "10-git.toml rule 3", "prefix": ["git", "clean"]}, static
        )
        self.assertIn("Bash(*terraform destroy*)", [e.get("pattern") for e in static])
        self.assertFalse([e for e in static if e["decision"] == "allow"])
        self.assertFalse([e for e in static if "WebFetch" in e.get("pattern", "")])
        # A Codex only rule is not Claude's.
        codex_only = {"agents": ["codex"], "severity": "high", "prefix": [["x"]], "claude": []}
        self.assertEqual({"prefixes": [], "static": []}, render.guard_allow([codex_only]))

    def test_agent_logins_cannot_be_read_or_written_by_file_tools(self):
        deny = self.claude["permissions"]["deny"]
        for tool in ("Read", "Edit"):
            for path in ("~/.claude*/.credentials.json", "~/.codex/auth.json", "~/.ssh/id_*"):
                self.assertIn(f"{tool}({path})", deny)

    def test_unlisted_podman_subcommands_now_ask(self):
        ask = self.claude["permissions"]["ask"]
        for words in (
            "podman container init",
            "podman pod clone",
            "podman pod pause",
            "podman pod unpause",
        ):
            self.assertIn(f"Bash({words} *)", ask)

    def test_the_scratchpad_by_default(self):
        perms = self.claude["permissions"]
        self.assertEqual(["~/scratch"], perms["additionalDirectories"])
        self.assertIn("Edit(~/scratch/**)", perms["allow"])
        self.assertIn("Bash(agent-scratch *)", perms["allow"])
        self.assertIn("agent-scratch", self.rules_file.read_text())

    def test_no_scratch_leaves_the_scratchpad_out(self):
        tmp = tempfile.mkdtemp()
        try:
            self.assertEqual(0, render.main(["--out", tmp, "--no-scratch"]))
            claude = json.loads((Path(tmp) / "claude" / "50-agent-policy.json").read_text())
            trial = json.loads((Path(tmp) / "claude" / "sandbox-trial.json").read_text())
            text = json.dumps(claude) + json.dumps(trial)
            text += (Path(tmp) / "codex" / "agent-policy.rules").read_text()
            self.assertNotIn("scratch", text)
            self.assertNotIn("additionalDirectories", claude["permissions"])
            # Everything else is still there.
            self.assertIn("Bash(git push *)", claude["permissions"]["allow"])
            self.assertIn("git *", trial["sandbox"]["excludedCommands"])
            self.assertIn("~/.ssh", trial["sandbox"]["filesystem"]["denyRead"])
        finally:
            shutil.rmtree(tmp)

    def test_claude_hook(self):
        hook = self.claude["hooks"]["PreToolUse"][0]
        self.assertEqual("Bash", hook["matcher"])
        self.assertTrue(
            hook["hooks"][0]["command"].endswith(
                "/guard --agent claude --allow /usr/local/libexec/agent-policy/guard-allow.json"
            )
        )

    def test_paths_outside_the_repo_are_refused(self):
        import contextlib
        import io

        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(1, render.main(["--out", "/etc/agent-policy-test"]))
            self.assertEqual(1, render.main(["--policy", "/etc", "--out", self.tmp]))

    def test_codex_requirements(self):
        with open(Path(self.tmp) / "codex" / "requirements.toml", "rb") as handle:
            req = tomllib.load(handle)
        self.assertIs(True, req["features"]["hooks"])
        managed = req["hooks"]["managed_dir"]
        command = req["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        self.assertTrue(command.startswith(managed + "/guard "), command)
        self.assertTrue(command.endswith("--agent codex"))

    def test_sandbox_trial_file(self):
        trial = json.loads((Path(self.tmp) / "claude" / "sandbox-trial.json").read_text())
        sandbox = trial["sandbox"]
        self.assertTrue(sandbox["enabled"])
        self.assertFalse(sandbox["autoAllowBashIfSandboxed"])
        deny_read = sandbox["filesystem"]["denyRead"]
        for path in ("~/.ssh", "~/.aws", "~/.config/gh", "~/.codex", "~/.netrc"):
            self.assertIn(path, deny_read)
        self.assertIn("~/.local/bin", sandbox["filesystem"]["denyWrite"])
        self.assertIn("git *", sandbox["excludedCommands"])

    def test_sandbox_stays_out_of_the_drop_in_until_installed(self):
        cfg = render.load_sandbox(ROOT / "policy")
        self.assertEqual("sandbox" in self.claude, bool(cfg.get("install")))

    def test_sandbox_lists_follow_the_guard(self):
        sys.path.insert(0, str(ROOT / "lib"))
        from agent_policy import containers

        sandbox = render.render_sandbox({})
        for rel in containers.CREDENTIAL_DIRS + containers.CREDENTIAL_FILES:
            self.assertIn(f"~/{rel}", sandbox["filesystem"]["denyRead"])

    def test_readme_examples_match_the_build(self):
        # Each block marked `<!-- built: FILE -->` in the README must be the
        # built file's own lines, in its order and with its indentation;
        # `...` elides lines, and a trailing comma may be left off.
        import re

        readme = (ROOT / "README.md").read_text()
        blocks = re.findall(r"<!-- built: (\S+) -->\n```\w*\n(.*?)\n```", readme, re.S)
        self.assertEqual(3, len(blocks))
        for name, body in blocks:
            built = [
                line.rstrip().rstrip(",")
                for line in (Path(self.tmp) / name).read_text().splitlines()
            ]
            at = 0
            for line in body.splitlines():
                wanted = line.rstrip().rstrip(",")
                if wanted.strip() in ("", "..."):
                    continue
                with self.subTest(file=name, line=wanted):
                    self.assertIn(wanted, built[at:], "missing, or out of order")
                    at = built.index(wanted, at) + 1

    def test_every_rule_has_a_known_severity(self):
        rules = render.load(ROOT / "policy")
        for rule in rules:
            self.assertIn(rule["severity"], render.SEVERITY, rule["source"])

    def test_severity_map_matches_checks(self):
        # The guard and the renderer must agree on severity -> decision.
        sys.path.insert(0, str(ROOT / "lib"))
        from agent_policy.checks import SEVERITY as GUARD_SEVERITY

        for name, decision in render.SEVERITY.items():
            self.assertEqual(decision, GUARD_SEVERITY[name][0], name)

    def test_policy_errors_are_reported(self):
        with tempfile.TemporaryDirectory() as bad:
            Path(bad, "x.toml").write_text(
                '[[rule]]\nseverity = "maybe"\nreason = "r"\nprefix = [["ls"]]\n'
            )
            with self.assertRaises(render.PolicyError):
                render.load(bad)

    @unittest.skipUnless(shutil.which("codex"), "codex is not installed")
    def test_codex_cases(self):
        with open(ROOT / "tests" / "codex_cases.toml", "rb") as handle:
            cases = tomllib.load(handle)["case"]
        for case in cases:
            with self.subTest(command=case["command"]):
                proc = subprocess.run(
                    [
                        "codex",
                        "execpolicy",
                        "check",
                        "-r",
                        str(self.rules_file),
                        *case["command"],
                    ],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                got = json.loads(proc.stdout).get("decision", "none")
                self.assertEqual(case["expect"], got, proc.stdout)


if __name__ == "__main__":
    unittest.main()


class RenderModes(unittest.TestCase):
    """docs/POLICY.md, "Modes": one rendering per mode."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.out = {}
        for mode in ("default", "hardened", "supervised", "unattended"):
            out = Path(cls.tmp) / mode
            args = ["--out", str(out)] + ([] if mode == "default" else ["--mode", mode])
            assert render.main(args) == 0
            cls.out[mode] = out

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def drop_in(self, mode):
        return json.loads((self.out[mode] / "claude" / "50-agent-policy.json").read_text())

    def test_hardened_is_the_policy_as_written(self):
        for name in (
            "claude/50-agent-policy.json",
            "claude/guard-allow.json",
            "codex/agent-policy.rules",
        ):
            self.assertEqual(
                (self.out["default"] / name).read_text(),
                (self.out["hardened"] / name).read_text(),
                name,
            )

    def test_each_mode_tells_the_guard(self):
        for mode in ("supervised", "unattended"):
            command = self.drop_in(mode)["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
            self.assertIn(f"--agent claude --mode {mode} --allow", command)
        command = self.drop_in("hardened")["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        self.assertNotIn("--mode", command)

    def test_supervised_changes_no_static_rule(self):
        # What supervised leaves to the classifier is the guard's to give up
        # (lib/agent_policy/checks.py, MODE_SEVERITY); a static rule that asks
        # still asks, and what no rule names already falls to the classifier.
        self.assertEqual(
            self.drop_in("hardened")["permissions"], self.drop_in("supervised")["permissions"]
        )
        self.assertEqual(
            (self.out["hardened"] / "claude" / "guard-allow.json").read_text(),
            (self.out["supervised"] / "claude" / "guard-allow.json").read_text(),
        )

    def test_supervised_leaves_codex_hardened(self):
        # Codex has no classifier to leave a line to.
        for name in ("codex/agent-policy.rules", "codex/requirements.toml"):
            self.assertEqual(
                (self.out["hardened"] / name).read_text(),
                (self.out["supervised"] / name).read_text(),
                name,
            )

    def test_unattended_asks_nothing(self):
        perms = self.drop_in("unattended")["permissions"]
        self.assertEqual([], perms["ask"])
        for allowed in (
            "Bash(gh release create *)",
            "Bash(gh workflow run *)",
            "Bash(gh issue close *)",
            "Bash(gh pr close *)",
            "Bash(gh pr reopen *)",
            "Bash(gh label edit *)",
            "Bash(podman rm *)",
        ):
            self.assertIn(allowed, perms["allow"])
        for denied in (
            "Bash(git reset *)",
            "Bash(gh release delete *)",
            "Bash(gh workflow disable *)",
            "Bash(gh label delete *)",
            "Bash(podman push *)",
            "Bash(*gh api*-X DELETE*)",
            "Bash(find * -exec *)",
            "Bash(git push --force *)",
        ):
            self.assertIn(denied, perms["deny"])

    def test_a_leading_wildcard_never_allows(self):
        perms = self.drop_in("unattended")["permissions"]
        self.assertFalse([p for p in perms["allow"] if p.startswith("Bash(*")])
        for decision in render.DECISIONS:
            self.assertNotIn("Bash(*gh api*-X POST*)", perms[decision])

    def test_unattended_hands_the_guard_its_allowed_prefixes(self):
        allow = json.loads((self.out["unattended"] / "claude" / "guard-allow.json").read_text())
        self.assertIn(["gh", "release", "create"], allow["prefixes"])
        self.assertNotIn(["gh", "release", "delete"], allow["prefixes"])

    def test_severity_in(self):
        rule = {"severity": "high"}
        self.assertEqual("high", render.severity_in(rule, "hardened"))
        self.assertEqual("high", render.severity_in(rule, "supervised"))
        self.assertEqual("severe", render.severity_in(rule, "unattended"))
        self.assertEqual(
            "low", render.severity_in(dict(rule, modes={"unattended": "low"}), "unattended")
        )
        self.assertEqual("read", render.severity_in({"severity": "read"}, "unattended"))

    def test_bad_modes_are_refused(self):
        for modes in (
            '{ lenient = "low" }',
            '{ hardened = "low" }',
            '{ supervised = "low" }',
            '{ unattended = "maybe" }',
            '"low"',
        ):
            with self.subTest(modes=modes), tempfile.TemporaryDirectory() as bad:
                Path(bad, "x.toml").write_text(
                    '[[rule]]\nseverity = "high"\nreason = "r"\nprefix = [["ls"]]\n'
                    f"modes = {modes}\n"
                )
                with self.assertRaises(render.PolicyError):
                    render.load(bad)

    def test_volumes_are_never_removed_unattended(self):
        perms = self.drop_in("unattended")["permissions"]
        self.assertIn("Bash(podman volume rm *)", perms["deny"])
        self.assertIn("Bash(podman image prune *)", perms["allow"])

    def test_the_codex_hook_gets_the_mode_too(self):
        requirements = (self.out["unattended"] / "codex" / "requirements.toml").read_text()
        self.assertIn("/guard --agent codex --mode unattended", requirements)
        hardened = (self.out["hardened"] / "codex" / "requirements.toml").read_text()
        self.assertIn('/guard --agent codex"', hardened)
