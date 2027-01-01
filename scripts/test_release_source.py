"""Exercise the release source checks without GitHub credentials."""

import unittest
from io import BytesIO, StringIO, TextIOWrapper
from unittest.mock import patch

import release_source as policy
from stable_after_prerelease import version_files

REPOSITORY = "ThreatFlux/threatflux-unifi-sdk"
SOURCE = "1" * 40
PROPOSAL = "2" * 40
BASE = "3" * 40
TREE = "4" * 40
VERSION = "0.7.13"
RELEASE_ENV = {
    "SOURCE_SHA": SOURCE,
    "GITHUB_REPOSITORY": REPOSITORY,
    "SOURCE_PARENT": BASE,
    "SOURCE_TREE": TREE,
}


class ReleaseSourceTests(unittest.TestCase):
    def setUp(self):
        self.pull = {
            "merged_at": "2026-11-22T00:00:00Z",
            "merge_commit_sha": SOURCE,
            "base": {"ref": "main"},
            "head": {
                "repo": {"full_name": REPOSITORY},
                "ref": "automation/release",
                "sha": PROPOSAL,
            },
            "user": {"login": "threatflux-automation[bot]"},
            "title": f"chore(release): v{VERSION}",
        }
        self.proposal = {
            "author": self.pull["user"],
            "parents": [{"sha": BASE}],
            "commit": {"verification": {"verified": True}, "tree": {"sha": TREE}},
        }

    def test_exact_merged_proposal_authorizes_release(self):
        with patch.object(policy, "api", side_effect=[[self.pull], self.proposal]):
            policy.require_release_proposal(REPOSITORY, SOURCE, VERSION, BASE, TREE)

    def use_maintainer_proposal(self, reviews, *permissions):
        self.pull["user"] = {"login": "wroersma"}
        self.pull["number"] = 7
        self.proposal["author"] = {"login": "claude"}
        return [[self.pull], reviews, *permissions, self.proposal]

    def approval(self, login="vtriple", commit=PROPOSAL, state="APPROVED"):
        return {"user": {"login": login}, "state": state, "commit_id": commit}

    def permission(self, level="write"):
        return {"permission": level}

    def test_maintainer_proposal_approved_by_another_reviewer_authorizes_release(self):
        calls = self.use_maintainer_proposal([self.approval()], self.permission())
        with patch.object(policy, "api", side_effect=calls) as api:
            policy.require_release_proposal(REPOSITORY, SOURCE, VERSION, BASE, TREE)
        self.assertIn("pulls/7/reviews", api.call_args_list[1].args[0])
        self.assertIn("collaborators/vtriple/permission", api.call_args_list[2].args[0])

    def test_maintainer_proposal_needs_a_standing_approval_of_its_head(self):
        for reviews in (
            [],
            [self.approval(login="wroersma")],
            [self.approval(commit="5" * 40)],
            [self.approval(), self.approval(state="CHANGES_REQUESTED")],
            [self.approval(), self.approval(state="DISMISSED")],
        ):
            with self.subTest(reviews=reviews):
                self.setUp()
                calls = self.use_maintainer_proposal(reviews)
                with (
                    patch.object(policy, "api", side_effect=calls),
                    self.assertRaisesRegex(ValueError, "exact merged proposal"),
                ):
                    policy.require_release_proposal(
                        REPOSITORY, SOURCE, VERSION, BASE, TREE
                    )

    def test_approver_needs_write_access_now(self):
        for level, unreadable in (("read", False), ("triage", False), ("none", False), ("", True)):
            with self.subTest(level=level):
                self.setUp()
                calls = self.use_maintainer_proposal([self.approval()])
                permission = RuntimeError("GitHub API returned HTTP 404") if unreadable else self.permission(level)
                calls.insert(2, permission)
                with (
                    patch.object(policy, "api", side_effect=calls),
                    self.assertRaisesRegex(ValueError, "exact merged proposal"),
                ):
                    policy.require_release_proposal(
                        REPOSITORY, SOURCE, VERSION, BASE, TREE
                    )

    def test_a_writer_approval_counts_beside_a_read_only_one(self):
        reviews = [self.approval(login="reader"), self.approval()]
        calls = self.use_maintainer_proposal(
            reviews, self.permission("read"), self.permission("admin")
        )
        with patch.object(policy, "api", side_effect=calls):
            policy.require_release_proposal(REPOSITORY, SOURCE, VERSION, BASE, TREE)

    def test_a_failed_lookup_does_not_hide_a_later_writer(self):
        reviews = [self.approval(login="first"), self.approval()]
        calls = self.use_maintainer_proposal(
            reviews, ConnectionResetError("reset"), self.permission("write")
        )
        with patch.object(policy, "api", side_effect=calls):
            policy.require_release_proposal(REPOSITORY, SOURCE, VERSION, BASE, TREE)

    def test_maintainer_proposal_needs_the_merged_tree_and_base(self):
        for field in ("tree", "parent"):
            with self.subTest(field=field):
                self.setUp()
                calls = self.use_maintainer_proposal([self.approval()], self.permission())
                if field == "tree":
                    self.proposal["commit"]["tree"]["sha"] = "5" * 40
                else:
                    self.proposal["parents"] = [{"sha": "5" * 40}]
                with (
                    patch.object(policy, "api", side_effect=calls),
                    self.assertRaisesRegex(ValueError, "exact merged proposal"),
                ):
                    policy.require_release_proposal(
                        REPOSITORY, SOURCE, VERSION, BASE, TREE
                    )

    def test_later_comment_keeps_an_approval(self):
        reviews = [self.approval(), self.approval(state="COMMENTED")]
        self.assertEqual(policy.head_approvers(reviews, PROPOSAL, "wroersma"), ["vtriple"])

    def test_maintainer_proposal_still_needs_a_signed_unchanged_tree(self):
        calls = self.use_maintainer_proposal([self.approval()], self.permission())
        self.proposal["commit"]["verification"]["verified"] = False
        with (
            patch.object(policy, "api", side_effect=calls),
            self.assertRaisesRegex(ValueError, "exact merged proposal"),
        ):
            policy.require_release_proposal(REPOSITORY, SOURCE, VERSION, BASE, TREE)

    def test_maintainer_prerelease_keeps_the_prerelease_rules(self):
        version = f"{VERSION}-rc1"
        self.set_prerelease_proposal(version)
        self.pull["user"] = {"login": "wroersma", "type": "User"}
        self.proposal["author"] = self.pull["user"]
        with patch.object(policy, "api", side_effect=[[self.pull], self.proposal]):
            policy.require_release_proposal(REPOSITORY, SOURCE, version, BASE, TREE)

    def test_maintainers_cannot_use_the_graduation_branch(self):
        self.pull["user"] = {"login": "wroersma"}
        self.pull["head"]["ref"] = f"{policy.GRADUATION_PREFIX}{BASE}/v{VERSION}"
        self.assertFalse(
            policy.matches_proposal(self.pull, REPOSITORY, SOURCE, VERSION, BASE)
        )

    def test_later_commits_and_ordinary_version_bumps_do_not_match(self):
        self.assertFalse(
            policy.matches_proposal(self.pull, REPOSITORY, PROPOSAL, VERSION)
        )
        self.pull["user"] = {"login": "developer"}
        self.assertFalse(
            policy.matches_proposal(self.pull, REPOSITORY, SOURCE, VERSION)
        )

    def test_stale_base_and_changed_tree_are_rejected(self):
        self.assertTrue(policy.same_reviewed_tree(self.proposal, BASE, TREE))
        self.assertFalse(policy.same_reviewed_tree(self.proposal, "5" * 40, TREE))
        self.assertFalse(policy.same_reviewed_tree(self.proposal, BASE, "5" * 40))
        self.proposal["commit"]["verification"]["verified"] = False
        self.assertFalse(policy.same_reviewed_tree(self.proposal, BASE, TREE))

    def test_refreshed_release_proposal_authorizes_release(self):
        # v0.7.15 refreshes keep the previous proposal as a second parent.
        self.proposal["parents"] = [{"sha": BASE}, {"sha": "6" * 40}]
        with patch.object(policy, "api", side_effect=[[self.pull], self.proposal]):
            policy.require_release_proposal(REPOSITORY, SOURCE, VERSION, BASE, TREE)
        self.check_tagged_release(VERSION, [self.pull], self.proposal)

    def test_refreshed_proposal_parent_rules(self):
        previous = "6" * 40
        for parents, accepted in (
            ([BASE, previous], True),
            (["5" * 40, BASE], False),
            ([BASE, BASE], False),
            ([BASE, previous, "7" * 40], False),
            ([], False),
        ):
            with self.subTest(parents=parents):
                self.proposal["parents"] = [{"sha": sha} for sha in parents]
                self.assertEqual(
                    policy.same_reviewed_tree(
                        self.proposal, BASE, TREE, refreshed=True
                    ),
                    accepted,
                )
        self.proposal["parents"] = [{"sha": BASE}, {"sha": previous}]
        self.assertFalse(policy.same_reviewed_tree(self.proposal, BASE, "5" * 40, refreshed=True))

    def test_only_automation_release_proposals_may_be_refreshed(self):
        version = f"{VERSION}-rc1"
        self.set_prerelease_proposal(version)
        self.proposal["parents"] = [{"sha": BASE}, {"sha": "6" * 40}]
        self.assertFalse(policy.same_reviewed_tree(self.proposal, BASE, TREE, "maintainer"))
        with self.assertRaisesRegex(ValueError, "exact merged proposal"):
            self.check_tagged_release(version, [self.pull], self.proposal)

    def test_automatic_run_preserves_an_open_proposal(self):
        with (
            patch.dict(policy.os.environ, RELEASE_ENV),
            patch.object(policy.sys, "argv", ["release_source.py"]),
            patch.object(policy.sys, "stdin", StringIO(f"v{VERSION}\n")),
            patch.object(policy.sys, "stdout", StringIO()) as output,
            patch.object(policy, "manifest_version", return_value=VERSION),
            patch.object(policy, "api", side_effect=[{"sha": SOURCE}, [self.pull]]),
        ):
            policy.main()
            self.assertEqual(output.getvalue(), "authorized=false\n")

    def check_source_behind_main(self, version, tags, replies):
        with (
            patch.dict(policy.os.environ, RELEASE_ENV),
            patch.object(policy.sys, "argv", ["release_source.py"]),
            patch.object(policy.sys, "stdin", StringIO(tags)),
            patch.object(policy.sys, "stdout", StringIO()) as output,
            patch.object(policy, "manifest_version", return_value=version),
            patch.object(policy, "api", side_effect=[{"sha": "9" * 40}, *replies]) as api,
        ):
            policy.main()
            self.assertEqual(api.call_count, 1 + len(replies))
            return output.getvalue()

    def test_merged_proposal_is_tagged_after_main_advances(self):
        replies = [[self.pull], self.proposal]
        self.assertEqual(
            self.check_source_behind_main(VERSION, "", replies), "authorized=true\n"
        )

    def test_other_commits_behind_main_release_nothing(self):
        for version, tags, replies in (
            (VERSION, f"v{VERSION}\n", []),
            (VERSION, "", [[]]),
            (f"{VERSION}-rc1", "", []),
            (f"{VERSION}-rc1", f"v{VERSION}-rc1\n", []),
        ):
            with self.subTest(version=version, tags=tags):
                self.assertEqual(
                    self.check_source_behind_main(version, tags, replies),
                    "authorized=false\n",
                )

    def test_tag_needs_the_exact_proposal_even_after_main_advances(self):
        self.check_tagged_release(VERSION, [self.pull], self.proposal)

    def set_prerelease_proposal(self, version):
        author = {"login": "maintainer", "type": "User"}
        self.pull["title"] = f"chore(release): v{version}"
        self.pull["head"]["ref"] = f"release/prerelease/v{version}"
        self.pull["user"] = author
        self.proposal["author"] = author

    def check_tagged_release(self, version, candidates, proposal):
        with (
            patch.dict(policy.os.environ, RELEASE_ENV),
            patch.object(policy.sys, "argv", ["release_source.py", "--tagged"]),
            patch.object(policy, "manifest_version", return_value=version),
            patch.object(policy, "api", side_effect=[candidates, proposal]) as api,
        ):
            policy.main()
            self.assertNotIn("commits/main", api.call_args_list[0].args[0])

    def test_prerelease_checks_the_version_and_reviewed_tree(self):
        version = f"{VERSION}-rc1"
        with self.assertRaisesRegex(ValueError, "exact merged proposal"):
            self.check_tagged_release(version, [self.pull], self.proposal)
        self.set_prerelease_proposal(version)
        self.pull["head"]["ref"] = "release/prerelease/v0.7.13-rc2"
        with self.assertRaisesRegex(ValueError, "exact merged proposal"):
            self.check_tagged_release(version, [self.pull], self.proposal)
        self.set_prerelease_proposal(version)
        self.proposal["commit"]["tree"]["sha"] = "5" * 40
        with self.assertRaisesRegex(ValueError, "exact merged proposal"):
            self.check_tagged_release(version, [self.pull], self.proposal)

    def test_tagged_prerelease_accepts_a_signed_same_repo_proposal(self):
        for version in ("0.7.13-rc1", "0.7.13-Alpha2"):
            with self.subTest(version=version):
                self.set_prerelease_proposal(version)
                self.check_tagged_release(version, [self.pull], self.proposal)
        self.proposal["commit"]["verification"]["verified"] = False
        with self.assertRaisesRegex(ValueError, "exact merged proposal"):
            self.check_tagged_release(version, [self.pull], self.proposal)

    def test_invalid_versions_never_reach_proposal_lookup(self):
        for args, version in (
            (["--tagged"], f"{VERSION}-rc.1"),
            (["--tagged"], f"{VERSION}+build1"),
        ):
            with (
                self.subTest(args=args, version=version),
                patch.object(policy.sys, "argv", ["release_source.py", *args]),
                patch.object(policy, "manifest_version", return_value=version),
                patch.object(policy, "api") as api,
            ):
                with self.assertRaisesRegex(ValueError, "invalid manifest version"):
                    policy.main()
                api.assert_not_called()

    def test_published_prerelease_can_plan_a_stable_proposal(self):
        prerelease = f"{VERSION}-rc1"
        with (
            patch.dict(policy.os.environ, RELEASE_ENV),
            patch.object(policy.sys, "argv", ["release_source.py"]),
            patch.object(policy.sys, "stdin", StringIO(f"v{prerelease}\n")),
            patch.object(policy.sys, "stdout", StringIO()) as output,
            patch.object(policy, "manifest_version", return_value=prerelease),
            patch.object(
                policy,
                "api",
                side_effect=[
                    {"sha": SOURCE},
                    {"draft": False, "prerelease": True},
                    {"status": "ahead"},
                    [],
                ],
            ),
        ):
            policy.main()
            self.assertEqual(output.getvalue(), "authorized=true\ngraduate=true\n")

    def test_untagged_prerelease_cannot_plan_a_stable_proposal(self):
        with (
            patch.dict(policy.os.environ, RELEASE_ENV),
            patch.object(policy.sys, "argv", ["release_source.py"]),
            patch.object(policy.sys, "stdin", StringIO()),
            patch.object(policy, "manifest_version", return_value=f"{VERSION}-rc1"),
            patch.object(policy, "api", return_value={"sha": SOURCE}) as api,
        ):
            with self.assertRaisesRegex(ValueError, "prerelease must be published"):
                policy.main()
            api.assert_called_once()

    def test_stable_after_prerelease_proposal_matches_its_exact_parent(self):
        self.pull["head"]["ref"] = f"{policy.GRADUATION_PREFIX}{BASE}/v{VERSION}"
        self.assertTrue(
            policy.matches_proposal(self.pull, REPOSITORY, SOURCE, VERSION, BASE)
        )
        self.assertFalse(
            policy.matches_proposal(self.pull, REPOSITORY, SOURCE, VERSION, TREE)
        )

    def test_stable_proposal_rewrites_only_the_local_cargo_version(self):
        manifest = '[package]\nname = "sdk"\nversion = "0.7.13-rc1"\n[dependencies]\nsdk-helper = "0.7.13-rc1"\n'
        lock = (
            'version = 4\n\n[[package]]\nname = "sdk"\nversion = "0.7.13-rc1"\n\n'
            '[[package]]\nname = "sdk-helper"\nversion = "0.7.13-rc1"\n'
        )
        updated = version_files(manifest, lock, VERSION)
        self.assertEqual(updated["Cargo.toml"], manifest.replace("-rc1", "", 1))
        self.assertEqual(updated["Cargo.lock"], lock.replace("-rc1", "", 1))

    def test_docker_branch_events_at_a_release_commit(self):
        for event, build in (
            ("push", "false"),
            ("schedule", "true"),
            ("workflow_dispatch", "true"),
        ):
            parent_manifest = b'[package]\nversion = "0.7.12"\n'
            with (
                self.subTest(event=event),
                TextIOWrapper(BytesIO(parent_manifest)) as parent_input,
                patch.dict(policy.os.environ, {"EVENT_NAME": event}),
                patch.object(policy.sys, "argv", ["release_source.py", "--docker"]),
                patch.object(policy.sys, "stdin", parent_input),
                patch.object(policy, "manifest_version", return_value=VERSION),
                patch.object(policy.sys, "stdout", StringIO()) as output,
            ):
                policy.main()
                self.assertEqual(output.getvalue(), f"build={build}\npublish=false\n")

    def test_docker_ordinary_branch_push_still_builds_and_publishes(self):
        manifest = f'[package]\nversion = "{VERSION}"\n'.encode()
        with (
            TextIOWrapper(BytesIO(manifest)) as parent_input,
            patch.dict(policy.os.environ, {"EVENT_NAME": "push"}),
            patch.object(policy.sys, "argv", ["release_source.py", "--docker"]),
            patch.object(policy.sys, "stdin", parent_input),
            patch.object(policy, "manifest_version", return_value=VERSION),
            patch.object(policy.sys, "stdout", StringIO()) as output,
        ):
            policy.main()
            self.assertEqual(output.getvalue(), "build=true\npublish=true\n")


if __name__ == "__main__":
    unittest.main()
