"""Check that README.md, which is the PyPI page, links only to what ships with the release.

A version on PyPI is never uploaded again, so a link on its page that moves or breaks stays that
way. Run from the repository root with the version, as `release.yml` does:
`python .github/check_readme_links.py 1.0.0`. It prints one `::error::` line for each link it
refuses and exits 1 if there was any. `tests/test_readme_links.py` holds the cases it decides.

A link to this repository is read for the ref it names, and that ref has to be the release's tag.
That covers `blob`, `tree`, `raw`, `edit`, `blame`, `commit`, `commits`, `archive`, `zipball`,
`tarball`, `releases/tag`, `releases/download`, `raw.githubusercontent.com` and
`codeload.github.com`. A `compare` link needs two sides, a `vX.Y.Z` base and the tag as its head.
`releases/latest` and any `refs/heads/` path name something that moves, so they are refused. A
link that names a file has to name one that exists in the checkout with exactly that case, with no
absolute path and no `..` segment. Pages that name no ref, such as the repository itself, its
issues or its releases list, are allowed, and any other path on the repository is refused, so a
link form the check does not know fails instead of passing. A relative link is refused, because
it does not resolve on PyPI. A link to a heading on the page is allowed, since PyPI keeps the
page's heading anchors. HTML entities and backslashes are read as the browser reads them.
"""

import html
import itertools
import re
import sys
from pathlib import Path
from urllib.parse import unquote

# What ends a bare URL in Markdown or HTML: whitespace, a bracket, a quote or a backtick.
_END = r"\s()<>\[\]\"'`"
_REPO = re.compile(
    r"(?i)(?:https?://)?(?:www\.)?"
    r"(github\.com|raw\.githubusercontent\.com|codeload\.github\.com)(?::\d+)?"
    r"/qazbnm456/sc-sentry(?:\.git)?"
    rf"(?=[/?#{_END}]|$)([^{_END}]*)"
)
# Link targets written relative to the page: Markdown inline and reference links, and HTML.
_TARGETS = re.compile(
    r"\]\(\s*<?([^\s)>]*)"
    r"|^\s{0,3}\[[^\]]+\]:\s*<?([^\s>]+)"
    r"|(?:href|src|srcset)\s*=\s*(?:[\"']([^\"']*)|([^\s>\"']+))",
    re.IGNORECASE | re.MULTILINE,
)
_SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*:", re.IGNORECASE)
_TAG = re.compile(r"v\d+\.\d+\.\d+")
_FILE_KINDS = {"blob", "tree", "raw", "edit", "blame"}
_REF_KINDS = _FILE_KINDS | {"commit", "commits", "zipball", "tarball"}
# Pages of the repository that name no ref and so do not move with a branch.
_NO_REF = {
    "",
    "issues",
    "pulls",
    "pull",
    "discussions",
    "actions",
    "wiki",
    "security",
    "stargazers",
    "network",
    "graphs",
}
_MOVING = "a moving ref"


class _Refused(Exception):
    """A repository link the check cannot read as a fixed ref."""


def _ref_and_path(host: str, parts: list[str]) -> tuple[str | None, str | None]:
    """The ref a repository link names and the file it names, either of which may be absent."""
    if any(a == "refs" and b == "heads" for a, b in itertools.pairwise(parts)):
        return _MOVING, None
    host = host.lower()
    if host.startswith("raw."):
        if parts[:2] == ["refs", "tags"]:
            parts = parts[2:]
        return (parts[0] if parts else None), "/".join(parts[1:])
    if host.startswith("codeload."):
        return (parts[-1] if parts else None), None
    kind = parts[0].lower() if parts else ""
    if kind in _REF_KINDS and len(parts) > 1:
        return parts[1], ("/".join(parts[2:]) if kind in _FILE_KINDS else None)
    if kind == "archive" and len(parts) > 1:
        return re.sub(r"\.(zip|tar\.gz)$", "", parts[-1]), None
    if kind == "releases":
        sub = parts[1].lower() if len(parts) > 1 else ""
        if sub == "":
            return None, None
        if sub == "latest":
            return _MOVING, None
        if sub in {"tag", "download"} and len(parts) > 2:
            return parts[2], None
        raise _Refused
    if kind == "compare" and len(parts) > 1:
        sides = re.split(r"\.\.\.?", re.sub(r"\.(diff|patch)$", "", "/".join(parts[1:])))
        if len(sides) != 2 or not _TAG.fullmatch(sides[0]):
            return _MOVING, None
        return sides[1], None
    if kind in _NO_REF and len(parts) <= 2:
        return None, None
    raise _Refused


def _exists_exactly(root: Path, path: str) -> bool:
    """Whether `path` exists under `root` with exactly that case, whatever the filesystem folds."""
    here = root
    for part in path.split("/"):
        if part in {"", "."}:
            continue
        if not here.is_dir() or part not in {child.name for child in here.iterdir()}:
            return False
        here = here / part
    return True


def problems(text: str, tag: str, root: Path = Path()) -> list[str]:
    """What is wrong with the links in `text` for a release tagged `tag`, one line each."""
    text = html.unescape(text).replace("\\", "/")
    found = []
    for match in _REPO.finditer(text):
        host, rest = match.group(1), match.group(2)
        rest = re.split(r"[?#]", rest, maxsplit=1)[0].rstrip(".,;:!?")
        link = match.group(0).rstrip(".,;:!?")
        try:
            ref, path = _ref_and_path(host, rest.split("/")[1:] if rest else [])
        except _Refused:
            found.append(f"README.md links to {link}, a repository page the check cannot read.")
            continue
        if ref is not None and ref != tag:
            found.append(f"README.md links to {link}, at a ref other than {tag}.")
        if path is not None:
            path = unquote(path)
            if path.startswith("/") or ".." in path.split("/") or not _exists_exactly(root, path):
                found.append(f"README.md links to {path or '.'}, which the checkout does not have.")
    for match in _TARGETS.finditer(text):
        value = next(group for group in match.groups() if group is not None)
        # A srcset lists candidates separated by commas, each a URL and an optional descriptor.
        for target in (item.split()[0] for item in value.split(",") if item.split()):
            if not target.startswith(("#", "//")) and not _SCHEME.match(target):
                found.append(f"README.md links to {target}, a relative link PyPI does not resolve.")
    return found


def main() -> int:
    if len(sys.argv) != 2:
        print("::error::usage: python .github/check_readme_links.py VERSION")
        return 1
    readme = Path("README.md")
    if not readme.is_file():
        print("::error::README.md is missing.")
        return 1
    found = problems(readme.read_text(encoding="utf-8"), f"v{sys.argv[1]}")
    for line in found:
        print(f"::error::{line}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
