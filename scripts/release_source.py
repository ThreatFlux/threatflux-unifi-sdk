"""Bind release publication to the reviewed automated version bump."""

from __future__ import annotations

import http.client
import os
import re
import sys
import tomllib
from pathlib import Path
from urllib.parse import urlencode

from container_publish_policy import api

RELEASE_BRANCH = "automation/release"
AUTOMATION_AUTHOR = "threatflux-automation[bot]"
# Maintainers who may open a stable release proposal themselves, for example
# to finalize an untagged version the automation App cannot re-propose. Their
# proposals also need an approval from someone else on the exact head commit.
REVIEWED_RELEASE_AUTHORS = frozenset({"wroersma"})
# Only reviewers whose current permission on the repository is one of these count.
WRITE_PERMISSIONS = frozenset({"admin", "write"})
GRADUATION_PREFIX = "automation/stable-after-prerelease/"
STABLE_VERSION = r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
# Match the Release workflow's existing version format for tag publication.
TAGGED_VERSION = r"[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9]+)?"


def matches_proposal(
    pull: dict, repository: str, source: str, version: str, parent: str = ""
) -> bool:
    if not (
        pull["merged_at"] is not None
        and pull["merge_commit_sha"] == source
        and pull["base"]["ref"] == "main"
        and (pull["head"]["repo"] or {}).get("full_name") == repository
        and pull["title"] == f"chore(release): v{version}"
    ):
        return False
    if "-" in version:
        return (
            pull["head"]["ref"] == f"release/prerelease/v{version}"
            and pull["user"].get("type") == "User"
        )
    return (
        pull["head"]["ref"]
        in {RELEASE_BRANCH, f"{GRADUATION_PREFIX}{parent}/v{version}"}
        and (
            pull["user"]["login"] == AUTOMATION_AUTHOR
            or is_maintainer_proposal(pull)
        )
    )


def is_maintainer_proposal(pull: dict) -> bool:
    """A stable proposal from automation/release opened by a listed maintainer.

    Candidate selection and approval enforcement both use this, so the two
    cannot drift apart. Prerelease proposals keep their own rules.
    """
    return (
        pull["head"]["ref"] == RELEASE_BRANCH
        and pull["user"]["login"] in REVIEWED_RELEASE_AUTHORS
    )


def proposal_parents_match(parents: list[str], parent: str, refreshed: bool) -> bool:
    """Accept [base], or [base, previous] for a refreshed automation/release proposal.

    Since github_actions v0.7.15 the release runtime keeps the previous proposal
    as a second parent when it refreshes automation/release, so the branch update
    is a fast-forward. The tree is still built from the reviewed base alone.
    """
    if parents == [parent]:
        return True
    return refreshed and len(parents) == 2 and parents[0] == parent != parents[1]


def same_reviewed_tree(
    proposal: dict,
    parent: str,
    tree: str,
    author: str | None = AUTOMATION_AUTHOR,
    refreshed: bool = False,
) -> bool:
    """Check the proposal commit; author=None skips the commit author check."""
    return (
        (author is None or (proposal["author"] or {}).get("login") == author)
        and proposal["commit"]["verification"]["verified"]
        and proposal_parents_match(
            [item["sha"] for item in proposal["parents"]], parent, refreshed
        )
        and proposal["commit"]["tree"]["sha"] == tree
    )


def head_approvers(reviews: list[dict], head: str, author: str) -> list[str]:
    """List reviewers besides the author whose standing review approves the exact head."""
    latest: dict[str, dict] = {}
    for review in reviews:
        login = (review.get("user") or {}).get("login")
        if login and login != author and review.get("state") != "COMMENTED":
            latest[login] = review
    return [
        login
        for login, review in latest.items()
        if review.get("state") == "APPROVED" and review.get("commit_id") == head
    ]


def approved_by_writer(base: str, reviews: list[dict], head: str, author: str) -> bool:
    """Require an approval of the head from a reviewer with write access now."""
    for login in head_approvers(reviews, head, author):
        if not re.fullmatch(r"[A-Za-z0-9-]+(?:\[bot\])?", login):
            continue
        try:
            permission = api(f"{base}/collaborators/{login}/permission")["permission"]
        except (RuntimeError, KeyError, OSError, http.client.HTTPException, ValueError):
            # An unreadable permission never counts; later approvers still can.
            continue
        if permission in WRITE_PERMISSIONS:
            return True
    return False


def has_release_proposal(
    repository: str, source: str, version: str, parent: str, tree: str
) -> bool:
    """Check whether the source is the reviewed merge that introduced the version."""
    base = f"repos/{repository}"
    candidates = api(f"{base}/commits/{source}/pulls?per_page=100", pages=True)
    for candidate in candidates:
        if not matches_proposal(candidate, repository, source, version, parent):
            continue
        head = candidate["head"]["sha"]
        author = candidate["user"]["login"]
        maintainer = is_maintainer_proposal(candidate)
        if maintainer:
            reviews = api(
                f"{base}/pulls/{candidate['number']}/reviews?per_page=100", pages=True
            )
            if not approved_by_writer(base, reviews, head, author):
                continue
        proposal = api(f"{base}/commits/{head}")
        if same_reviewed_tree(
            proposal,
            parent,
            tree,
            None if maintainer else author,
            refreshed=candidate["head"]["ref"] == RELEASE_BRANCH,
        ):
            return True
    return False


def require_release_proposal(
    repository: str, source: str, version: str, parent: str, tree: str
) -> None:
    if not has_release_proposal(repository, source, version, parent, tree):
        raise ValueError(
            "release requires the exact merged proposal on its reviewed base"
        )


def manifest_version() -> str:
    with Path("Cargo.toml").open("rb") as manifest:
        return tomllib.load(manifest)["package"]["version"]


def open_proposal(repository: str) -> bool:
    query = urlencode({"state": "open", "base": "main", "per_page": 100})
    pulls = api(f"repos/{repository}/pulls?{query}", pages=True)
    return any(
        (pull["head"]["repo"] or {}).get("full_name") == repository
        and (
            pull["head"]["ref"] == RELEASE_BRANCH
            or pull["head"]["ref"].startswith(GRADUATION_PREFIX)
        )
        for pull in pulls
    )


def require_published_prerelease(
    repository: str, source: str, version: str, version_is_tagged: bool
) -> None:
    if not version_is_tagged:
        raise ValueError(
            "prerelease must be published before planning a stable release"
        )
    release = api(f"repos/{repository}/releases/tags/v{version}")
    if release["draft"] or not release["prerelease"]:
        raise ValueError("expected a published GitHub prerelease")
    ancestry = api(f"repos/{repository}/compare/v{version}...{source}")
    if ancestry["status"] not in {"ahead", "identical"}:
        raise ValueError("published prerelease is outside the checked main history")


def main() -> None:
    version = manifest_version()
    if sys.argv[1:] == ["--docker"]:
        parent_version = tomllib.load(sys.stdin.buffer)["package"]["version"]
        publish = version == parent_version
        build = publish or os.environ["EVENT_NAME"] in {"schedule", "workflow_dispatch"}
        if not publish:
            print(
                "version-bump images are published by the release tag", file=sys.stderr
            )
        print(f"build={str(build).lower()}")
        print(f"publish={str(publish).lower()}")
        return

    tagged = sys.argv[1:] == ["--tagged"]
    if not re.fullmatch(TAGGED_VERSION, version):
        raise ValueError("invalid manifest version for this release workflow")
    source = os.environ["SOURCE_SHA"]
    repository = os.environ["GITHUB_REPOSITORY"]
    parent = os.environ["SOURCE_PARENT"]
    tree = os.environ["SOURCE_TREE"]
    if tagged:
        require_release_proposal(repository, source, version, parent, tree)
        return

    version_is_tagged = f"v{version}" in sys.stdin.read().splitlines()
    if source != api(f"repos/{repository}/commits/main")["sha"]:
        # Only a reviewed stable version that still needs its tag can be
        # released from here. The run for current main decides the rest.
        authorized = (
            not version_is_tagged
            and re.fullmatch(STABLE_VERSION, version) is not None
            and has_release_proposal(repository, source, version, parent, tree)
        )
        if not authorized:
            print("main advanced before release authorization", file=sys.stderr)
        print(f"authorized={str(authorized).lower()}")
        return
    if "-" in version:
        require_published_prerelease(repository, source, version, version_is_tagged)
    elif not re.fullmatch(STABLE_VERSION, version):
        raise ValueError("invalid stable manifest version")
    if not version_is_tagged:
        require_release_proposal(repository, source, version, parent, tree)
    elif open_proposal(repository):
        # The pinned action can force-update its branch with a lower version.
        # Preserve the reviewed proposal until it is merged or closed.
        print(
            "a release proposal is open; preserving its version and source",
            file=sys.stderr,
        )
        print("authorized=false")
        return
    print("authorized=true")
    if "-" in version:
        print("graduate=true")


if __name__ == "__main__":
    main()
