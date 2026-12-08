"""Check that README.md, which is the PyPI page, links only to what ships with the release.

A version on PyPI is never uploaded again, so a link on its page that moves or breaks stays that
way. Run from the repository root with the version, as `release.yml` does:
`python .github/check_readme_links.py 1.0.0`. It prints one `::error::` line for each link it
refuses and exits 1 if there was any.

Every link to this repository that names a ref has to name the release's tag: `blob`, `tree`, `raw`,
`edit`, `blame`, `commits`, `archive`, `releases/tag`, `releases/download`, both sides of `compare`,
`raw.githubusercontent.com` and `codeload.github.com`. `releases/latest` moves with every release,
so it counts as a ref other than the tag. A link that names a file has to name one that exists in
the checkout, with no absolute path and no `..` segment. A relative link is refused, because it does
not resolve on PyPI. A link to the repository with no ref, such as its issues or the repository
itself, and a link to a heading on the page are left alone; PyPI keeps the page's heading anchors.
"""

import re
import sys
from pathlib import Path
from urllib.parse import unquote

# What ends a bare URL in Markdown or HTML: whitespace, a bracket, a quote or a backtick.
_END = r"\s()<>\[\]\"'`"
_REPO = re.compile(
    r"(?i)(?:https?://)?(?:www\.)?(github\.com|raw\.githubusercontent\.com|codeload\.github\.com)"
    r"/qazbnm456/sc-sentry(?:\.git)?"
    rf"(?=[/?#{_END}]|$)([^{_END}]*)"
)
# Link targets written relative to the page: Markdown inline and reference links, and HTML.
_TARGETS = re.compile(
    r"\]\(\s*<?([^\s)>]*)|^\s{0,3}\[[^\]]+\]:\s*<?([^\s>]+)|(?:href|src)\s*=\s*(?:[\"']([^\"']*)|([^\s>\"']+))",
    re.IGNORECASE | re.MULTILINE,
)
_SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*:", re.IGNORECASE)
_REF_KINDS = {"blob", "tree", "raw", "edit", "blame", "commits"}
_FILE_KINDS = {"blob", "tree", "raw", "edit", "blame"}


def _ref_and_path(host: str, parts: list[str]) -> tuple[str | None, str | None]:
    """The ref a repository link names and the file it names, either of which may be absent."""
    if host.lower().startswith("raw."):
        if parts[:2] == ["refs", "tags"] or parts[:2] == ["refs", "heads"]:
            parts = parts[2:]
        return (parts[0] if parts else None), "/".join(parts[1:])
    if host.lower().startswith("codeload."):
        return (parts[-1] if parts else None), None
    if not parts:
        return None, None
    kind = parts[0].lower()
    if kind in _REF_KINDS and len(parts) > 1:
        return parts[1], ("/".join(parts[2:]) if kind in _FILE_KINDS else None)
    if kind == "archive" and len(parts) > 1:
        return re.sub(r"\.(zip|tar\.gz)$", "", parts[-1]), None
    if kind == "releases" and len(parts) > 1 and parts[1] == "latest":
        return "latest", None
    if kind == "releases" and len(parts) > 2 and parts[1] in {"tag", "download"}:
        return parts[2], None
    if kind == "compare" and len(parts) > 1:
        sides = re.split(r"\.\.\.?", re.sub(r"\.(diff|patch)$", "", "/".join(parts[1:])))
        moving = [side for side in sides if not re.fullmatch(r"v\d+\.\d+\.\d+", side)]
        return (moving[0] if moving else sides[-1]), None
    return None, None


def problems(text: str, tag: str) -> list[str]:
    """What is wrong with the links in `text` for a release tagged `tag`, one line each."""
    found = []
    for match in _REPO.finditer(text):
        host, rest = match.group(1), match.group(2)
        rest = re.split(r"[?#]", rest, maxsplit=1)[0].rstrip(".,;:!?")
        ref, path = _ref_and_path(host, rest.split("/")[1:] if rest else [])
        link = match.group(0).rstrip(".,;:!?")
        if ref is not None and ref != tag:
            found.append(f"README.md links to {link}, at a ref other than {tag}.")
        if path is not None:
            path = unquote(path)
            if path.startswith("/") or ".." in path.split("/") or not Path(path or ".").exists():
                found.append(f"README.md links to {path or '.'}, which the checkout does not have.")
    for match in _TARGETS.finditer(text):
        target = next(group for group in match.groups() if group is not None)
        if target and not target.startswith(("#", "//")) and not _SCHEME.match(target):
            found.append(f"README.md links to {target}, a relative link PyPI does not resolve.")
    return found


def main() -> int:
    if len(sys.argv) != 2:
        print("::error::usage: python .github/check_readme_links.py VERSION")
        return 1
    tag = f"v{sys.argv[1]}"
    readme = Path("README.md")
    if not readme.is_file():
        print("::error::README.md is missing.")
        return 1
    found = problems(readme.read_text(encoding="utf-8"), tag)
    for line in found:
        print(f"::error::{line}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
