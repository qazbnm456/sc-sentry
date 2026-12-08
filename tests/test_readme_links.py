"""The README link check that `release.yml` runs, on each link form it decides.

The check refuses a README whose links would move or break on a PyPI page that is never uploaded
again, so a case that passes here and should not is a dead link on a published page.
"""

import importlib.util
import tomllib
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[1]
U = "https://github.com/qazbnm456/sc-sentry"
TAG = "v1.0.0"


def _check() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check", ROOT / ".github/check_readme_links.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CHECK = _check()
TREE = CHECK.Tree.of(ROOT)

ALLOWED = [
    f"[x]({U}/blob/{TAG}/LICENSE)",
    f"[x]({U}/tree/{TAG})",
    f"[x]({U}/tree/{TAG}/docs)",
    f"[x]({U}/blob/{TAG}/docs/how-it-works.md?plain=1#L3)",
    f"See {U}/blob/{TAG}/LICENSE.",
    f"See {U}/tree/{TAG}.",
    f"See <{U}/blob/{TAG}/LICENSE>",
    f"Run `{U}/blob/{TAG}/LICENSE`",
    f"<a href='{U}/blob/{TAG}/LICENSE'>x</a>",
    f"<a href={U}/blob/{TAG}/LICENSE>x</a>",
    f"[x]({U}/blob/{TAG}/LICENSE)\r\nmore\r\n",
    f"https://raw.githubusercontent.com/qazbnm456/sc-sentry/{TAG}/LICENSE",
    f"https://RAW.githubusercontent.com/qazbnm456/sc-sentry/{TAG}/LICENSE",
    f"https://raw.githubusercontent.com/qazbnm456/sc-sentry/refs/tags/{TAG}/LICENSE",
    f"https://codeload.github.com/qazbnm456/sc-sentry/tar.gz/{TAG}",
    f"[x]({U}/releases/tag/{TAG})",
    f"[x]({U}/archive/{TAG}.tar.gz)",
    f"[x]({U}/compare/v0.7.0...{TAG})",
    f"[x]({U}/compare/v0.7.0...{TAG}.diff)",
    f"[x]({U}/commit/{TAG})",
    f"[x]({U})",
    f"[x]({U}/issues)",
    f"[x]({U}/issues/12)",
    f"[x]({U}/pull/3/files)",
    f"[x]({U}/releases)",
    "[x](https://github.com/qazbnm456/sc-sentry-other/blob/main/LICENSE)",
    "[x](https://pypi.org/project/sc-sentry/)",
    "[x](mailto:a@b.c)",
    "## How it works\n\nSee [x](#how-it-works).",
    f"[x](https://cdn.jsdelivr.net/gh/qazbnm456/sc-sentry@{TAG}/LICENSE)",
    f"[x](//github.com/qazbnm456/sc-sentry/blob/{TAG}/LICENSE)",
    f'<img srcset="{U}/raw/main/a.png 1x" src="{U}/raw/{TAG}/LICENSE">',
    f"[x]({U}/blob/{TAG}/docs/development.md#the-model-stack)",
    f"[x](https://fastly.jsdelivr.net/gh/qazbnm456/sc-sentry@{TAG}/LICENSE)",
    f"```console\n$ git clone {U}\n$ git clone {U}.git\n```",
    f"```console\n$ curl -O {U}/raw/{TAG}/LICENSE\n```",
    f"Run `pip install git+{U}@{TAG}`.",
    "Point it at `https://example.com/v1/` or `http://127.0.0.1:8000/v1`.",
    "[x](https://github.com/qazbnm456/contract-assay)",
    f'```python\nURL = "{U}/blob/{TAG}/LICENSE"\n```',
    f"```console\n$ pip install git+ssh://git@github.com/qazbnm456/sc-sentry.git@{TAG}\n```",
    "```console\n$ git clone git@github.com:qazbnm456/sc-sentry.git\n```",
    "## Über\n\n[x](#%C3%BCber)",
    "no links at all",
]

REFUSED = [
    f"[x]({U}/blob/main/LICENSE)",
    f"[x]({U}/blob/v1x0x0/LICENSE)",
    f"[x]({U}/blob/{TAG}/docs/gone.md)",
    f"[x]({U}/blob/{TAG}/license)",
    f"[x]({U}/blob/{TAG}//etc/passwd)",
    f"[x]({U}/blob/{TAG}/../../../../../../etc/passwd)",
    f"[x]({U}/blob/{TAG}/docs/../LICENSE)",
    f"[x]({U}/blob/{TAG}/docs/*.md)",
    f"[x]({U}/tree/{TAG}/.git)",
    f"[x]({U}/raw/{TAG}/docs)",
    f"[x]({U}/tree/{TAG}.)",
    f"[x]({U}/tree/main)",
    f"[x]({U}/tree/main#readme)",
    f"[x]({U}/edit/main/README.md)",
    f"[x]({U}/commits/main)",
    f"[x]({U}/commit/main)",
    f"[x]({U}/zipball/main)",
    f"[x]({U}/tarball/main)",
    f"[x]({U}/releases/tag/v0.9.0)",
    f"[x]({U}/releases/download/v0.9.0/a.whl)",
    f"[x]({U}/releases/download/{TAG}/a.whl)",
    f"[x]({U}/releases/latest)",
    f"[x]({U}/releases/Latest)",
    f"[x]({U}/releases/latest/download/a.whl)",
    f"[x]({U}/archive/refs/tags/v0.9.0.zip)",
    f"[x]({U}/archive/refs/heads/{TAG}.zip)",
    f"[x]({U}/archive/main/{TAG}.zip)",
    f"[x]({U}/compare/v0.7.0...main)",
    f"[x]({U}/compare/main...{TAG})",
    f"[x]({U}/compare/main..{TAG})",
    f"[x]({U}/compare/{TAG})",
    f"[x]({U}/some/form/nobody/knows)",
    f"[x][r]\n\n[r]: {U}/blob/main/LICENSE",
    f'<a href="{U}/blob/main/LICENSE">x</a>',
    "[x](https://github.com/qazbnm456/SC-Sentry/blob/main/LICENSE)",
    "[x](https://www.github.com/qazbnm456/sc-sentry/blob/main/LICENSE)",
    "[x](https://github.com:443/qazbnm456/sc-sentry/blob/main/LICENSE)",
    f"[x]({U}.git/blob/main/LICENSE)",
    "[x](https://github.com/qazbnm456/sc-sentry&#47;blob&#47;main&#47;LICENSE)",
    "[x](https://github.com/qazbnm456/sc-sentry\\blob\\main\\LICENSE)",
    "[x](https://github.com/qazbnm456/sc\\-sentry/blob/main/LICENSE)",
    "[x](https://github\\.com/qazbnm456/sc-sentry/blob/main/LICENSE)",
    "[x](https://github.com/qazbnm456/sc%2Dsentry/blob/main/LICENSE)",
    "[x](https://github.com//qazbnm456/sc-sentry/blob/main/LICENSE)",
    "[x](https://github.com./qazbnm456/sc-sentry/blob/main/LICENSE)",
    "[x](https://user@github.com/qazbnm456/sc-sentry/blob/main/LICENSE)",
    f"[x]({U}/blob/{TAG}/LICENSE?ref=main)",
    "[x](https://api.github.com/repos/qazbnm456/sc-sentry/zipball/main)",
    "[x](https://api.github.com/repos/qazbnm456/sc-sentry/contents/README.md?ref=main)",
    "[x](https://cdn.jsdelivr.net/gh/qazbnm456/sc-sentry@main/LICENSE)",
    "[x](https://cdn.jsdelivr.net/gh/qazbnm456/sc-sentry/LICENSE)",
    f"[x]({U}/compare/v9.9.9...main)",
    "[x](#nope)",
    f"[x]({U}/blob/{TAG}/docs/development.md#no-such-heading)",
    f"[x]({U}/BLOB/{TAG}/LICENSE)",
    f"[x]({U}/Tree/{TAG})",
    f"[x]({U}/Issues)",
    f"[x]({U}/Compare/v0.7.0...{TAG})",
    f"[x]({U}/releases/TAG/{TAG})",
    "[x](https://fastly.jsdelivr.net/gh/qazbnm456/sc-sentry@main/LICENSE)",
    "[x](https://gcore.jsdelivr.net/gh/qazbnm456/sc-sentry@main/LICENSE)",
    "[x](https://cdn.statically.io/gh/qazbnm456/sc-sentry/main/LICENSE)",
    "[x](https://raw.githack.com/qazbnm456/sc-sentry/main/LICENSE)",
    "[x](https://github.dev/qazbnm456/sc-sentry/blob/main/LICENSE)",
    "[x](https://media.githubusercontent.com/media/qazbnm456/sc-sentry/main/a.png)",
    f"Run `curl -O {U}/raw/main/LICENSE`.",
    f"```console\n$ curl -O {U}/raw/main/LICENSE\n```",
    f"```console\n$ pip install git+{U}@main\n```",
    f"Run `pip install git+{U}.git@main#egg=sc-sentry`.",
    f"<pre>see {U}/blob/main/LICENSE</pre>",
    f"```python\n# pip install git+{U}@main\n```",
    f"```toml\nurl = {U}/raw/main/LICENSE\n```",
    f"```javascript\nfetch({U}/raw/main/LICENSE)\n```",
    '```json\n{"u": 1} // https://github.com/qazbnm456/sc-sentry/raw/main/LICENSE\n```',
    "Run `pip install git+ssh://git@github.com/qazbnm456/sc-sentry.git@main`.",
    "Run `pip install git+git://github.com/qazbnm456/sc-sentry.git@main`.",
    "```console\n$ git clone -b main git@github.com:qazbnm456/sc-sentry.git@main\n```",
    f"[x]({U}@{TAG})",
    f"[x]({U}@{TAG}/LICENSE)",
    f"[x](https://raw.githubusercontent.com/qazbnm456/sc-sentry@{TAG}/LICENSE)",
    "https://raw.githubusercontent.com/qazbnm456/sc-sentry/main/LICENSE",
    "https://raw.githubusercontent.com/qazbnm456/sc-sentry/refs/heads/main/LICENSE",
    f"https://raw.githubusercontent.com/qazbnm456/sc-sentry/refs/heads/{TAG}/LICENSE",
    "https://codeload.github.com/qazbnm456/sc-sentry/zip/refs/heads/main",
    "[x](docs/benchmark.md)",
    "[x][r]\n\n[r]: docs/benchmark.md",
    "![x](img/logo.png)",
    '<img src="img/logo.png">',
    "<a href=docs/x.md>x</a>",
]


@pytest.mark.parametrize("text", ALLOWED)
def test_a_link_to_what_ships_with_the_release_is_allowed(text: str) -> None:
    assert CHECK.problems(text, TAG, TREE) == []


@pytest.mark.parametrize("text", REFUSED)
def test_a_link_that_moves_or_breaks_is_refused(text: str) -> None:
    assert len(CHECK.problems(text, TAG, TREE)) == 1


def test_the_readme_links_only_to_what_ships_with_its_version() -> None:
    version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    assert CHECK.problems((ROOT / "README.md").read_text(), f"v{version}", TREE) == []


def test_a_readme_that_does_not_render_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(CHECK, "render", lambda *_, **__: None)
    assert len(CHECK.problems("# A page", TAG, TREE)) == 1
