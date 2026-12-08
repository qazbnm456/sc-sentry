"""Check that README.md, which is the PyPI page, links only to what ships with the release.

A version on PyPI is never uploaded again, so a link on its page that moves or breaks stays that
way. `release.yml` runs it from the repository root with the version:

    python .github/check_readme_links.py 1.0.0

It prints one `::error::` line for each link it refuses and exits 1 if there was any.
`tests/test_readme_links.py` holds the cases it decides.

The README is rendered by `readme_renderer`, as PyPI renders it, and every `href` and `src` of the
result is read after the renderer has undone Markdown escapes and HTML entities, with the path
percent decoded and a backslash in it read as a slash. A URL written inside code, such as a `curl`
or `pip install git+https://...` command, is read the same way, because a reader copies it; so is an
`ssh://`, `git://` or `git@github.com:` URL. A ref after `@` is read only in such a VCS URL and on
jsDelivr, where it means a ref, and elsewhere it names a page GitHub does not have.

A link to this repository on `github.com`, `raw.githubusercontent.com`, `raw.github.com`,
`codeload.github.com` or a `jsdelivr.net` host is read for the ref it names, and that ref has to be
the release's tag, spelled `vX.Y.Z` or `refs/tags/vX.Y.Z`. The path names its kind of page in the
case GitHub serves, so `BLOB` is not `blob`. A file it names has to be one git tracks, a directory
has to hold one, and a heading it names in a Markdown file has to be one that file has. A `compare`
link needs two sides, a `vX.Y.Z` base and the tag as its head; the base is checked for its form
only, because a release checkout holds no other tags. Pages that name no ref, such as the repository
itself, its issues or its releases list, are allowed, and so is a clone URL with no ref. Anything
else on the repository is refused, including `releases/latest`, a branch, a commit, a release asset
and `api.github.com`, and so is a link on any other host whose path names the repository, such as a
mirror, so a link form the check does not know fails instead of passing. A relative link is refused,
because it does not resolve on PyPI, and a link to a heading has to name a heading the page has. A
README that does not render is refused.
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
# A URL inside code ends where the command around it would end it.
_URL_IN_CODE = re.compile(
    r"(?:git\+)?(?:https?|ssh|git)://[^\s<>\"'`]+|git@github\.com:[^\s<>\"'`]+", re.IGNORECASE
)
_VCS_SCHEMES = {"ssh", "git"}
_MENTION = re.compile(rf"(?:^|/){OWNER}/{REPO}(?:\.git)?(?:[/@#?]|$)", re.IGNORECASE)
_GITHUB = {"github.com", "raw.githubusercontent.com", "raw.github.com", "codeload.github.com"}
# Pages of the repository that name no ref, so a branch moving does not move them.
_NO_REF = {"issues", "pulls", "pull", "discussions", "actions", "wiki", "security", "stargazers"}
_FILE_KINDS = {"blob", "raw", "edit", "blame"}


class _Page(HTMLParser):
    """The links of rendered HTML: `href` and `src` values, URLs inside code, and heading ids."""

    def __init__(self) -> None:
        super().__init__()
        self.targets: list[str] = []
        self.ids: set[str] = set()
        self._code = 0
        self._text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"code", "pre"}:
            self._code += 1
        for name, value in attrs:
            if name in {"href", "src"} and value is not None:
                self.targets.append(value)
            elif name == "id" and value is not None:
                self.ids.add(value)

    def handle_endtag(self, tag: str) -> None:
        if tag in {"code", "pre"} and self._code:
            self._code -= 1
            if not self._code:
                self._read_code()

    def handle_data(self, data: str) -> None:
        if self._code:
            self._text.append(data)

    def _read_code(self) -> None:
        # The whole block is read at once, because highlighting splits a URL across many spans.
        text, self._text = "".join(self._text), []
        for url in _URL_IN_CODE.findall(text):
            # Punctuation that closes the sentence or command is not part of the URL.
            url = url.rstrip(".,;:!?)]}")
            if url.lower().startswith("git@github.com:"):
                url = "ssh://git@github.com/" + url[len("git@github.com:") :]
            self.targets.append(url)


def _page(text: str) -> _Page | None:
    """The links of README text `text` as PyPI renders it, or None if it does not render."""
    html = render(text, variant="GFM")
    if html is None or (text.strip() and not html.strip()):
        return None
    page = _Page()
    page.feed(html)
    return page


class Tree:
    """The files git tracks in a checkout, the directories that hold them, and where they are."""

    def __init__(self, files: set[str], root: Path = Path()) -> None:
        self.files = files
        self.root = root
        self.dirs = {"/".join(f.split("/")[:i]) for f in files for i in range(f.count("/") + 1)}

    @classmethod
    def of(cls, root: Path) -> "Tree":
        out = subprocess.run(
            ["git", "ls-files", "-z"], cwd=root, capture_output=True, text=True, check=True
        )
        return cls({name for name in out.stdout.split("\0") if name}, root)

    def headings(self, path: str) -> set[str]:
        """The heading anchors GitHub gives a tracked Markdown file, or none if it cannot render."""
        page = _page((self.root / path).read_text(encoding="utf-8"))
        return {i.removeprefix("user-content-") for i in page.ids} if page is not None else set()


def _ref(parts: list[str]) -> tuple[str, list[str]] | None:
    """The ref at the head of `parts` and what follows it, or None for a branch or nothing."""
    if parts[:2] == ["refs", "tags"] and len(parts) > 2:
        return parts[2], parts[3:]
    if not parts or parts[0] == "refs":
        return None
    return parts[0], parts[1:]


def _repository(host: str, parts: list[str], vcs: bool) -> list[str] | None:
    """What follows the repository in a link to it, or None for a link elsewhere.

    A ref written after `@`, as jsDelivr and a VCS URL such as `pip install git+https://...@ref`
    spell it, comes back as `["@", ref, ...]`. A link to the repository on a host the check cannot
    read, or with `@` where it names no ref, comes back as `["?"]`.
    """
    jsdelivr = host == "jsdelivr.net" or host.endswith(".jsdelivr.net")
    if jsdelivr:
        if parts[:1] != ["gh"]:
            return ["?"] if _MENTION.search("/" + "/".join(parts)) else None
        parts = parts[1:]
    elif host == "api.github.com" and parts[:1] == ["repos"]:
        parts = parts[1:]
    elif host not in _GITHUB:
        return ["?"] if _MENTION.search("/" + "/".join(parts)) else None
    if len(parts) < 2 or parts[0].lower() != OWNER:
        return None
    repo, at, ref = parts[1].partition("@")
    if repo.lower().removesuffix(".git") != REPO:
        return None
    if at and not (vcs or jsdelivr):
        return ["?"]
    return ["@", ref, *parts[2:]] if at else parts[2:]


def _judge(
    host: str, rest: list[str], url_query: str, fragment: str, tag: str, tree: Tree
) -> str | None:
    """Why a link to the repository is refused, or None if it links to what ships with `tag`."""
    moving = f"at a ref other than {tag}"
    unknown = f"a page of the repository on {host} that the check cannot read"
    missing = "a file the tag does not hold"
    if rest[:1] == ["?"] or host == "api.github.com":
        return unknown
    if any(value != [tag] for key, value in parse_qs(url_query).items() if key == "ref"):
        return moving
    if rest[:1] == ["@"]:
        named = _ref(rest[1:])
        if named is None or named[0] != tag:
            return moving
        path = "/".join(named[1])
        return None if not path or path in tree.files else missing
    if host in {"raw.githubusercontent.com", "raw.github.com"}:
        named = _ref(rest)
        if named is None or named[0] != tag:
            return moving
        return None if "/".join(named[1]) in tree.files else missing
    if host == "codeload.github.com":
        named = _ref(rest[1:])
        return None if named is not None and named == (tag, []) else moving
    if not rest:
        return None
    kind = rest[0]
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
        if path not in held:
            return missing
        plain = "plain" in parse_qs(url_query)
        markdown = path.lower().endswith(".md")
        heading = kind == "blob" and bool(fragment) and markdown and not plain
        if heading and unquote(fragment) not in tree.headings(path):
            return f"a heading {path} does not have"
        return None
    return unknown


def problems(text: str, tag: str, tree: Tree) -> list[str]:
    """What is wrong with the links of README text `text` for a release tagged `tag`."""
    page = _page(text)
    if page is None:
        return ["README.md does not render, so its links cannot be read."]
    found = []
    for target in page.targets:
        vcs = target.strip().lower().startswith("git+")
        url = urlsplit(target.strip()[4:] if vcs else target.strip())
        vcs = vcs or url.scheme.lower() in _VCS_SCHEMES
        if not url.scheme and not url.netloc:
            if not url.path and url.fragment:
                if unquote(url.fragment) not in page.ids:
                    found.append(f"README.md links to {target}, a heading the page does not have.")
            else:
                found.append(f"README.md links to {target}, a relative link PyPI does not resolve.")
            continue
        if url.scheme.lower() not in {"http", "https", ""} | _VCS_SCHEMES:
            continue
        host = (url.hostname or "").rstrip(".").removeprefix("www.")
        # Decoded before it is split, and a backslash read as a slash, as a browser reads a web
        # URL: a link spelled to hide its path is then read for the path it would reach.
        parts = [part for part in unquote(url.path).replace("\\", "/").split("/") if part]
        rest = _repository(host, parts, vcs)
        if rest is None:
            continue
        reason = _judge(host, rest, url.query, url.fragment, tag, tree)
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
