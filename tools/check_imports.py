#!/usr/bin/env python3
"""Local V import DAG and strict allow-list audit for radoxv/inspect."""
import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXCLUDED = {
    'vendor', 'drift_tests', 'dist', 'build', 'profiles',
    'governance', 'verifier', 'bridges', 'tools', '__pycache__',
}
IMPORT = re.compile(r'^\s*import\s+([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)(?:\s|;|$|\{)', re.M)
MODULE = re.compile(r'^\s*module\s+([A-Za-z_]\w*)', re.M)
VMOD_NAME = re.compile(r"^\s*name:\s*'([^']+)'", re.M)
VMOD_DEPS_BLOCK = re.compile(r'^\s*dependencies:\s*\[([^\]]*)\]', re.M | re.S)
SINGLE_QUOTED = re.compile(r"'([^']*)'")
BLOCK_COMMENT = re.compile(r'/\*.*?\*/', re.S)
LINE_COMMENT = re.compile(r'//[^\n]*')


def strip_comments(src: str) -> str:
    return LINE_COMMENT.sub('', BLOCK_COMMENT.sub('', src))


ALLOWED_VMOD_DEPENDENCIES = {
    'https://github.com/radoxv/base',
    'https://github.com/radoxv/memory',
    'https://github.com/radoxv/kernels',
    'https://github.com/radoxv/codec',
    'https://github.com/radoxv/state',
    'https://github.com/radoxv/bench',
}

# Strict per-module allowed runtime imports (Phase-07 Acyclic 3-Layer DAG):
# - Layer 0: inspect (core AST/IR parser, CallGraph, Finding/Rule/Scan, Digest, ToolchainPin)
# - Layer 1: inspect.architecture, inspect.api, inspect.effects, inspect.lifetimes,
#            inspect.builds, inspect.spec
# - Layer 2: inspect.generate (inspect + inspect.api),
#            inspect.profile (inspect + inspect.builds),
#            inspect.artifacts (inspect + inspect.builds),
#            inspect.proof (inspect + inspect.spec)
# - Allowed external compiled dependencies ONLY:
#   radoxv/bench, radoxv/codec, radoxv/kernels, radoxv/memory, radoxv/state
#   (+ permitted transitive lower layers: radoxv/base, radoxv/collections,
#   radoxv/storage, radoxv/tasks, radoxv/check) + audited V 0.5.3 vlib.
ALLOWED_RUNTIME_IMPORTS = {
    'inspect': {
        'base.errors',
        'kernels.bytes',
        'memory',
    },
    'inspect.architecture': {
        'inspect',
        'base.errors',
        'memory',
    },
    'inspect.api': {
        'inspect',
        'base.errors',
        'codec.schema',
        'memory',
        'memory.layout',
    },
    'inspect.effects': {
        'inspect',
        'base.errors',
        'memory',
    },
    'inspect.lifetimes': {
        'inspect',
        'base.errors',
        'memory',
        'memory.layout',
    },
    'inspect.generate': {
        'inspect',
        'inspect.api',
        'base.errors',
        'codec.schema',
        'memory',
        'memory.layout',
    },
    'inspect.builds': {
        'inspect',
        'base.errors',
        'codec',
        'kernels.bits',
        'memory',
    },
    'inspect.profile': {
        'inspect',
        'inspect.builds',
        'base.errors',
        'bench',
        'bench.analysis',
        'kernels.cpu',
        'math',
        'memory',
    },
    'inspect.artifacts': {
        'inspect',
        'inspect.builds',
        'base.clock',
        'base.errors',
        'codec.json',
        'memory',
    },
    'inspect.bom': {
        'inspect',
        'base.errors',
        'codec.json',
        'kernels.bytes',
        'memory',
    },
    'inspect.spec': {
        'inspect',
        'base.errors',
        'memory',
        'state',
    },
    'inspect.proof': {
        'inspect',
        'inspect.spec',
        'base.errors',
        'memory',
    },
}

ALLOWED_ENTRYPOINT_IMPORTS = {
    'inspect',
    'inspect.architecture',
    'inspect.api',
    'inspect.effects',
    'inspect.lifetimes',
    'inspect.generate',
    'inspect.builds',
    'inspect.profile',
    'inspect.artifacts',
    'inspect.bom',
    'inspect.spec',
    'inspect.proof',
    'base.clock',
    'base.errors',
    'base.realtime',
    'bench',
    'bench.analysis',
    'check',
    'check.numerics',
    'codec',
    'codec.json',
    'codec.schema',
    'kernels.bits',
    'kernels.bytes',
    'kernels.cpu',
    'math',
    'memory',
    'memory.layout',
    'state',
}

ALLOWED_TEST_IMPORTS = ALLOWED_ENTRYPOINT_IMPORTS

FORBIDDEN_TEST_IMPORTS = {
    'rand',
}

FORBIDDEN_PREFIXES = (
    'drift_v',
    'flow',
    'query',
    'observe',
    'energy',
    'simulation',
    'ai',
    'quantum',
    'science',
    'embedded',
    'iot',
    'robotics',
    'app',
    'ui',
    'terminal',
    'geo',
    'security',
    'log',
    'build',
)


def root_module_name(root: Path) -> str:
    vmod = root / 'v.mod'
    if vmod.is_file():
        m = VMOD_NAME.search(vmod.read_text(encoding='utf-8'))
        if m:
            return m[1]
    return root.name


def module_key_for_path(root: Path, root_mod: str, path: Path) -> str:
    rel_parts = path.parent.relative_to(root).parts
    if not rel_parts:
        return root_mod
    if rel_parts[0] == root_mod:
        return '.'.join(rel_parts)
    return '.'.join((root_mod, *rel_parts))


def scan(root: Path):
    root_mod = root_module_name(root)
    paths = [
        p for p in root.rglob('*.v')
        if not any(x.startswith('.') or x in EXCLUDED for x in p.relative_to(root).parts)
    ]
    modules = {}
    file_mod = {}
    for p in paths:
        clean_src = strip_comments(p.read_text(encoding='utf-8'))
        m = MODULE.search(clean_src)
        if m and m[1] != 'main' and not p.name.endswith('_test.v'):
            key = module_key_for_path(root, root_mod, p)
            modules.setdefault(key, set()).add(m[1])
            file_mod[p] = key

    edges, entrypoints, external, violations = set(), set(), set(), []
    vmod_path = root / 'v.mod'
    if not vmod_path.is_file():
        violations.append('v.mod: missing module manifest')
    else:
        vmod_txt = vmod_path.read_text(encoding='utf-8')
        dm = VMOD_DEPS_BLOCK.search(vmod_txt)
        if not dm:
            violations.append('v.mod: missing dependencies list')
        else:
            declared = set(SINGLE_QUOTED.findall(dm[1]))
            unexpected = sorted(declared - ALLOWED_VMOD_DEPENDENCIES)
            for dep in unexpected:
                violations.append(f'v.mod: disallowed external dependency {dep}')
            missing_deps = sorted(ALLOWED_VMOD_DEPENDENCIES - declared)
            for dep in missing_deps:
                violations.append(f'v.mod: missing expected dependency {dep}')

    for mod_key in sorted(modules):
        if mod_key not in ALLOWED_RUNTIME_IMPORTS:
            violations.append(f'undeclared production module {mod_key}')
    for expected_mod in sorted(ALLOWED_RUNTIME_IMPORTS):
        if expected_mod not in modules:
            violations.append(f'missing expected production module {expected_mod}')

    for p in paths:
        rel = str(p.relative_to(root)).replace('\\', '/')
        clean_src = strip_comments(p.read_text(encoding='utf-8'))
        imports_in_file = IMPORT.findall(clean_src)
        for dst in imports_in_file:
            if any(dst == pref or dst.startswith(pref + '.') for pref in FORBIDDEN_PREFIXES):
                violations.append(f'{rel} imports forbidden dependency {dst}')
            if p.name.endswith('_test.v'):
                if dst in FORBIDDEN_TEST_IMPORTS or any(dst.startswith(f + '.') for f in FORBIDDEN_TEST_IMPORTS):
                    violations.append(f'{rel} imports disallowed nondeterministic vlib module {dst} in native test')
                if dst not in ALLOWED_TEST_IMPORTS:
                    violations.append(f'{rel} imports unallowlisted module {dst} in native test')
        if p.name.endswith('_test.v'):
            continue
        src = file_mod.get(p, '')
        for dst in imports_in_file:
            if src in modules:
                allowed = ALLOWED_RUNTIME_IMPORTS.get(src)
                if allowed is None:
                    violations.append(f'{rel}: undeclared production module {src}')
                elif dst not in allowed:
                    violations.append(f'{rel}: disallowed runtime import {dst} from {src}')
                if dst in modules:
                    edges.add((src, dst))
                else:
                    external.add((rel, dst))
            elif dst in modules:
                entrypoints.add((rel, dst))
            else:
                if dst not in ALLOWED_ENTRYPOINT_IMPORTS:
                    violations.append(f'{rel}: disallowed entrypoint import {dst}')
                external.add((rel, dst))

    adj = {n: [] for n in modules}
    for a, b in edges:
        adj[a].append(b)
    visiting, done = set(), set()

    def visit(n):
        if n in visiting:
            violations.append(f'local import cycle through {n}')
            return
        if n in done:
            return
        visiting.add(n)
        for x in adj[n]:
            visit(x)
        visiting.remove(n)
        done.add(n)

    for n in sorted(adj):
        visit(n)

    return {
        'scope': 'direct local source imports with strict 3-layer Phase-07 DAG (bench + codec + kernels + memory + state + base + check only) and vlib allow-list enforcement',
        'modules': sorted(modules),
        'runtime_import_candidates': sorted(edges),
        'entrypoint_import_candidates': sorted(entrypoints),
        'allowed_external_and_vlib_imports': sorted(external),
        'violations': sorted(violations),
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', type=Path, default=ROOT)
    a = p.parse_args()
    report = scan(a.root.resolve())
    print(json.dumps(report, indent=2))
    raise SystemExit(1 if report['violations'] else 0)


if __name__ == '__main__':
    main()
