#!/usr/bin/env python3
"""Compare inspect unsafe-block spans to the pinned V AST on tracked sources."""

import argparse
import json
import os
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(*command, **kwargs):
    result = subprocess.run(command, capture_output=True, **kwargs)
    if result.returncode or result.stderr:
        message = (result.stderr or result.stdout).decode(errors="replace").strip()
        raise ValueError(f"{' '.join(map(str, command))}: exit {result.returncode}: {message}")
    return result.stdout


def official_sites(probe, path, source):
    ast = json.loads(run(probe, "ast", path))
    files = ast["files"]
    if len(files) != 1 or files[0]["kind"] != "file":
        raise ValueError("expected one official AST file node")
    spans = Counter()
    nodes = list(files)
    while nodes:
        node = nodes.pop()
        nodes.extend(node.get("children", []))
        if node["kind"] != "block" or node.get("value") != "unsafe":
            continue
        start, end = (node["pos"][key] for key in ("offset", "end"))
        # Unlike other AST nodes, the pinned compiler's unsafe end is inclusive.
        if not 0 <= start < end < len(source) or source[start:start + 6] != b"unsafe" or source[end] != ord("}"):
            raise ValueError(f"unrecognized official unsafe span {start}:{end}")
        spans[start, end + 1] += 1
    return spans


def location(source, offset):
    newline = b"\n"
    return f"{source.count(newline, 0, offset) + 1}:{offset - source.rfind(newline, 0, offset)}"


def tracked_sources(repo, revision=None):
    if revision is None:
        raw = run("git", "-C", repo, "ls-files", "-z", "--", "*.v")
    else:
        raw = run("git", "-C", repo, "ls-tree", "-rz", "--name-only", revision)
    paths = {rel for rel in raw.split(b"\0") if rel.endswith(b".v")}
    if not paths:
        raise ValueError(f"{repo}: no tracked V source")
    return [os.fsdecode(rel) for rel in sorted(paths)]


def snapshot(repo, destination):
    revision = run("git", "-C", repo, "rev-parse", "HEAD").decode().strip()
    paths = tracked_sources(repo, revision)
    target = destination / repo.name
    for name in paths:
        path = target / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(run("git", "-C", repo, "show", f"{revision}:{name}"))
    print(f"{repo.name}: corpus commit {revision}")
    return target, paths


def compare(probe, version, commit, repo, paths, max_other):
    expected = actual = missing = extra = errors = 0
    idioms = Counter()
    for name in paths:
        path = repo / name
        source = path.read_bytes()
        try:
            ast_sites = official_sites(probe, path, source)
            expected += ast_sites.total()
        except (ValueError, KeyError) as err:
            print(f"{repo.name}/{name}: AST ERROR: {err}")
            errors += 1
            continue
        try:
            observed = Counter()
            for line in run(probe, version, commit, path).decode().splitlines():
                start, end, idiom = line.split()
                if idiom not in {"teardown_release", "nil_literal", "slice_flag", "pointer_cast", "c_call", "other"}:
                    raise ValueError(f"unrecognized unsafe idiom {idiom!r}")
                observed[int(start), int(end)] += 1
                idioms[idiom] += 1
        except ValueError as err:
            print(f"{repo.name}/{name}: INSPECT ERROR: {err}")
            observed = Counter()
            errors += 1
        actual += observed.total()
        for label, difference in (("MISSING", ast_sites - observed), ("EXTRA", observed - ast_sites)):
            for (start, end), count in sorted(difference.items()):
                print(f"{repo.name}/{name}:{location(source, start)}: {label} [{start},{end}) x{count}")
        missing += (ast_sites - observed).total()
        extra += (observed - ast_sites).total()
    print(f"{repo.name}: files={len(paths)} ast={expected} inspect={actual} missing={missing} extra={extra} errors={errors}")
    print(f"{repo.name}: idioms={dict(sorted(idioms.items()))}")
    return (expected > 0 and not (errors or missing or extra)
            and (max_other is None or 100 * idioms["other"] < max_other * actual))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--v", default=os.environ.get("V", "v"))
    p.add_argument("--max-other-percent", type=int, choices=range(1, 101), metavar="PERCENT")
    p.add_argument("--check-ratchet-repo", type=Path,
                   help="self-test the baseline mechanism on this corpus (not a stored-baseline gate)")
    p.add_argument("repos", nargs="+", type=Path)
    args = p.parse_args()
    version = (ROOT / ".v-version").read_text().strip()
    commit = (ROOT / "tools/v-commit").read_text().strip()
    try:
        reported = run(args.v, "version").decode().split()
        if (len(reported) != 3 or reported[:2] != ["V", version]
                or len(reported[2]) < 7 or not commit.startswith(reported[2])):
            raise ValueError(f"expected V {version} at {commit}, got {' '.join(reported)}")
        build = ROOT / ".build"
        build.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=build) as temp:
            probe = Path(temp) / "unsafe_ast_probe"
            env = dict(os.environ, V_C_ERROR_BUG_REPORT_DISABLED="1")
            env["VMODULES"] = os.pathsep.join((str(ROOT.parent), env.get("VMODULES", str(Path.home() / ".vmodules"))))
            run(args.v, "-W", "-o", probe, ROOT / "tools/unsafe_ast_probe.v", env=env, cwd=ROOT)
            corpora = {}
            for i, path in enumerate(args.repos):
                repo = path.resolve()
                corpora[repo] = ((repo, tracked_sources(repo)) if repo == ROOT
                                 else snapshot(repo, Path(temp) / str(i)))
            results = [compare(probe, version, commit, repo, paths, args.max_other_percent)
                       for repo, paths in corpora.values()]
            if args.check_ratchet_repo and all(results):
                repo, sources = corpora[args.check_ratchet_repo.resolve()]
                paths = [Path(repo.name) / name for name in sources
                         if not name.startswith(("tools/", "examples/")) and not name.endswith(("_test.v", "_test.c.v"))]
                if not paths:
                    raise ValueError(f"{repo}: no tracked production sources")
                print(run(probe, "ratchet", version, commit, *paths, cwd=repo.parent).decode(), end="")
    except (OSError, ValueError, KeyError) as err:
        p.exit(2, f"{err}\n")
    return 0 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
