"""Check that README.md, which is the PyPI page, links only to what ships with the release.

A version on PyPI is never uploaded again, so a link on its page that moves or breaks stays that
way. Run from the repository root with the version, as `release.yml` does:
`python .github/check_readme_links.py 1.0.0`. It prints one `::error::` line for each link it
refuses and exits 1 if there was any. `tests/test_readme_links.py` holds the cases it decides.

The README is rendered by `readme_renderer`, as PyPI renders it, and every `href` and `src` of the
result is read as a browser reads it, so what is checked is the link a reader follows, whatever
Markdown escapes, HTML entities or URL encoding spell it.

A link to this repository, on `github.com`, `raw.githubusercontent.com`, `codeload.github.com` or
jsDelivr, is read for the ref it names, and that ref has to be the release's tag, spelled `vX.Y.Z`
or `refs/tags/vX.Y.Z`. A file it names has to be one git tracks, and a directory has to hold one.
A `compare` link needs two sides, a `vX.Y.Z` base and the tag as its head; the base is checked for
its form only, because a release checkout holds no other tags. Pages that name no ref, such as
the repository itself, its issues or its releases list, are allowed. Anything else on the
repository is refused, including `releases/latest`, a branch, a release asset and the API, so a
link form the check does not know fails instead of passing. A relative link is refused, because
it does not resolve on PyPI, and a link to a heading has to name a heading the page has.
"""

import re
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from readme_renderer.markdown import render

OWNER = "qazbnm456"
REPO = "sc-sentry"
_TAG = re.compile(r"v\d+\.\d+\.\d+")
_ARCHIVE = re.compile(r"(.+)\.(zip|tar\.gz)")
# Pages of the repository that name no ref, so a branch moving does not move them.
_NO_REF = {"issues", "pulls", "pull", "discussions", "actions", "wiki", "security", "stargazers"}
_FILE_KINDS = {"blob", "raw", "edit", "blame"}
_HOSTS = {"github.com", "raw.githubusercontent.com", "raw.github.com", "codeload.github.com"}


class _Links(HTMLParser):
    """The `href` and `src` values of rendered HTML, and the `id` values it gives its headings."""

    def __init__(self) -> None:
        super().__init__()
        self.targets: list[str] = []
        self.ids: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for name, value in attrs:
            if name in {"href", "src"} and value is not None:
                self.targets.append(value)
            elif name == "id" and value is not None:
                self.ids.add(value)


class Tree:
    """The files git tracks in a checkout, and the directories that hold them."""

    def __init__(self, files: set[str]) -> None:
        self.files = files
        self.dirs = {"/".join(f.split("/")[:i]) for f in files for i in range(f.count("/") + 1)}

    @classmethod
    def of(cls, root: Path) -> "Tree":
        out = subprocess.run(
            ["git", "ls-files", "-z"], cwd=root, capture_output=True, text=True, check=True
        )
        return cls({name for name in out.stdout.split("\0") if name})


def _ref(parts: list[str]) -> tuple[str, list[str]] | None:
    """The ref at the head of `parts` and what follows it, or None for a branch or nothing."""
    if parts[:2] == ["refs", "tags"] and len(parts) > 2:
        return parts[2], parts[3:]
    if not parts or parts[0] == "refs":
        return None
    return parts[0], parts[1:]


def _repository(host: str, parts: list[str]) -> list[str] | None:
    """What follows the repository in a link to it, or None for a link elsewhere."""
    if host == "cdn.jsdelivr.net" and parts[:1] == ["gh"] and len(parts) > 2:
        owner, repo, rest = parts[1], parts[2], parts[3:]
        repo, at, ref = repo.partition("@")
        if owner.lower() == OWNER and repo.lower() == REPO:
            return ["@jsdelivr", ref if at else "", *rest]
        return None
    if host == "api.github.com" and parts[:1] == ["repos"]:
        parts = parts[1:]
    elif host not in _HOSTS:
        return None
    if len(parts) < 2 or parts[0].lower() != OWNER:
        return None
    if parts[1].lower().removesuffix(".git") != REPO:
        return None
    return parts[2:]


def _judge(host: str, rest: list[str], query: str, tag: str, tree: Tree) -> str | None:
    """Why a link to the repository is refused, or None if it links to what ships with `tag`."""
    moving = f"at a ref other than {tag}"
    unknown = "a page of the repository the check cannot read"
    if host == "api.github.com":
        return unknown
    if any(value != [tag] for key, value in parse_qs(query).items() if key == "ref"):
        return moving
    if host in {"raw.githubusercontent.com", "raw.github.com"} or rest[:1] == ["@jsdelivr"]:
        named = _ref(rest[1:] if rest[:1] == ["@jsdelivr"] else rest)
        if named is None or named[0] != tag:
            return moving
        return None if "/".join(named[1]) in tree.files else "a file the tag does not hold"
    if host == "codeload.github.com":
        named = _ref(rest[1:])
        return None if named is not None and named == (tag, []) else moving
    if not rest:
        return None
    kind = rest[0].lower()
    if kind in _NO_REF or (kind == "releases" and len(rest) == 1):
        return None
    if kind == "releases" and len(rest) == 3 and rest[1] == "tag":
        return None if rest[2] == tag else moving
    if kind == "compare" and len(rest) > 1:
        spec = re.sub(r"\.(diff|patch)$", "", "/".join(rest[1:]))
        sides = re.split(r"\.\.\.?", spec)
        ok = len(sides) == 2 and _TAG.fullmatch(sides[0]) and sides[1] == tag
        return None if ok else moving
    if kind == "archive":
        named = _ref(rest[1:])
        whole = _ARCHIVE.fullmatch(named[0]) if named is not None and not named[1] else None
        return None if whole is not None and whole.group(1) == tag else moving
    if kind in {"zipball", "tarball", "commit"}:
        return None if _ref(rest[1:]) == (tag, []) else moving
    if kind in _FILE_KINDS | {"tree", "commits"}:
        named = _ref(rest[1:])
        if named is None or named[0] != tag:
            return moving
        path = "/".join(named[1])
        held = tree.files if kind in _FILE_KINDS else tree.files | tree.dirs
        return None if path in held else "a file the tag does not hold"
    return unknown


def problems(text: str, tag: str, tree: Tree) -> list[str]:
    """What is wrong with the links of README text `text` for a release tagged `tag`."""
    page = _Links()
    page.feed(render(text, variant="GFM") or "")
    found = []
    for target in page.targets:
        url = urlsplit(target.strip())
        if not url.scheme and not url.netloc:
            if not url.path and url.fragment:
                if url.fragment not in page.ids:
                    found.append(f"README.md links to {target}, a heading the page does not have.")
            else:
                found.append(f"README.md links to {target}, a relative link PyPI does not resolve.")
            continue
        if url.scheme.lower() not in {"http", "https", ""}:
            continue
        host = (url.hostname or "").rstrip(".").removeprefix("www.")
        # Decoded before it is split, and a backslash read as a slash, as a browser reads a web
        # URL: a link spelled to hide its path is then read for the path it would reach.
        parts = [part for part in unquote(url.path).replace("\\", "/").split("/") if part]
        rest = _repository(host, parts)
        if rest is None:
            continue
        reason = _judge(host, rest, url.query, tag, tree)
        if reason is not None:
            found.append(f"README.md links to {target}, {reason}.")
    return found


def main() -> int:
    if len(sys.argv) != 2:
        print("::error::usage: python .github/check_readme_links.py VERSION")
        return 1
    readme = Path("README.md")
    if not readme.is_file():
        print("::error::README.md is missing.")
        return 1
    found = problems(readme.read_text(encoding="utf-8"), f"v{sys.argv[1]}", Tree.of(Path()))
    for line in found:
        print(f"::error::{line}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
