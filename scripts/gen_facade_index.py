#!/usr/bin/env python3
"""Generate docs/generated/FACADE_INDEX.md from crates/aether-facade/src/lib.rs.

The facade source is the authoritative API contract; this index exists so that
humans and agents can scan the surface without opening the source, and so that
no hand-maintained table can drift from the code.

    python3 scripts/gen_facade_index.py          # (re)write the index
    python3 scripts/gen_facade_index.py --check  # exit 1 if the index is stale

Standard library only; the parser understands the facade's own style
(one item per line, rustfmt formatting) and is not a general Rust parser.
"""
from __future__ import annotations

import difflib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "crates" / "aether-facade" / "src" / "lib.rs"
OUT = ROOT / "docs" / "generated" / "FACADE_INDEX.md"

STRING_RE = re.compile(r'"(?:\\.|[^"\\])*"')


def code_only(line: str) -> str:
    """Strip string literal contents and // comments so braces can be counted."""
    line = STRING_RE.sub('""', line)
    idx = line.find("//")
    return line if idx < 0 else line[:idx]


def norm(text: str) -> str:
    text = re.sub(r"\s+", " ", text).strip()
    text = text.replace("( ", "(").replace(" )", ")").replace(",)", ")")
    return text


def parse(src: str):
    lines = src.splitlines()
    depth = 0
    pending_cfg: str | None = None
    test_cfg = False
    block = None  # (kind, name, cfg)
    sections: dict[tuple, list] = {}
    free_fns: list[str] = []
    types: list[tuple] = []  # (kind, name, members)
    i = 0
    while i < len(lines):
        raw = lines[i]
        code = code_only(raw)
        stripped = code.strip()

        if depth == 0:
            m = re.match(r'#\[cfg\((.*)\)\]', stripped)
            if m:
                pending_cfg = m.group(1)
                test_cfg = "test" in pending_cfg
            elif stripped.startswith("#[") or not stripped:
                pass
            elif test_cfg:
                # skip the whole #[cfg(test)] item
                pass
            else:
                m_impl = re.match(r'impl(?:<[^>]*>)?\s+(\w+)\s*\{', stripped)
                m_trait = re.match(r'pub trait (\w+)', stripped)
                m_struct = re.match(r'pub struct (\w+)', stripped)
                m_enum = re.match(r'pub enum (\w+)', stripped)
                m_fn = re.match(r'pub fn ', stripped)
                if m_impl:
                    block = ("impl", m_impl.group(1), pending_cfg)
                    sections.setdefault(block, [])
                elif m_trait:
                    block = ("trait", m_trait.group(1), pending_cfg)
                    sections.setdefault(block, [])
                elif m_struct or m_enum:
                    kind = "struct" if m_struct else "enum"
                    name = (m_struct or m_enum).group(1)
                    block = (kind, name, pending_cfg)
                    types.append((kind, name, pending_cfg, []))
                elif m_fn:
                    sig, j = collect_sig(lines, i)
                    free_fns.append(sig)
                    for k in range(i, j + 1):
                        depth += code_only(lines[k]).count("{") - code_only(lines[k]).count("}")
                    pending_cfg = None
                    i = j + 1
                    continue
                pending_cfg = None if stripped.endswith(("{", ";", "}")) else pending_cfg

        elif depth == 1 and block is not None and not test_cfg:
            kind = block[0]
            if kind in ("impl", "trait") and re.match(r'(pub )?fn ', stripped):
                if kind == "trait" or stripped.startswith("pub fn"):
                    sig, j = collect_sig(lines, i)
                    sections[block].append(sig)
                    for k in range(i, j + 1):
                        depth += code_only(lines[k]).count("{") - code_only(lines[k]).count("}")
                    i = j + 1
                    continue
            elif kind == "struct":
                m = re.match(r'pub (\w+):\s*(.+?),?$', stripped)
                if m:
                    types[-1][3].append(f"{m.group(1)}: {m.group(2).rstrip(',')}")
            elif kind == "enum":
                m = re.match(r'([A-Z]\w*)\s*(\{|,|$)', stripped)
                if m:
                    types[-1][3].append(m.group(1) + (" { … }" if m.group(2) == "{" else ""))

        depth += code.count("{") - code.count("}")
        if depth == 0:
            block = None
            if stripped == "}" and test_cfg:
                test_cfg = False
        i += 1
    return free_fns, sections, types


def collect_sig(lines: list[str], i: int) -> tuple[str, int]:
    parts = []
    j = i
    while True:
        c = code_only(lines[j])
        cut = len(c)
        for ch in ("{", ";"):
            # signature ends at the first top-level '{' or ';'
            pos = c.find(ch)
            if pos >= 0:
                cut = min(cut, pos)
        parts.append(c[:cut])
        if cut < len(c):
            break
        j += 1
    sig = norm(" ".join(parts))
    sig = re.sub(r'^pub fn ', '', sig)
    sig = re.sub(r'^fn ', '', sig)
    # stub parameters are `_name`; index the public name so implementing a
    # stub does not churn the index
    sig = re.sub(r'(?<=[(\s,])_(?=[a-z])', '', sig)
    return sig, j


def render(free_fns, sections, types) -> str:
    out = [
        "# FACADE_INDEX — generated, do not edit",
        "",
        "Source of truth: `crates/aether-facade/src/lib.rs`.",
        "Regenerate with `python3 scripts/gen_facade_index.py`; every gate runs it with `--check`.",
        "",
    ]
    if free_fns:
        out += ["## Free functions", ""]
        out += [f"- `{s}`" for s in free_fns]
        out.append("")
    for (kind, name, cfg), sigs in sections.items():
        if not sigs:
            continue
        feature = ""
        if cfg:
            fm = re.search(r'feature = "([^"]+)"', cfg)
            feature = f" — feature `{fm.group(1)}`" if fm else f" — `cfg({cfg})`"
        title = f"trait `{name}`" if kind == "trait" else f"`{name}`"
        out += [f"## {title}{feature}", ""]
        out += [f"- `{s}`" for s in sigs]
        out.append("")
    out += ["## Types", "", "| kind | name | fields / variants |", "|---|---|---|"]
    for kind, name, cfg, members in types:
        out.append(f"| {kind} | `{name}` | {', '.join(f'`{m}`' for m in members)} |")
    out.append("")
    return "\n".join(out)


def main() -> int:
    src = SRC.read_text(encoding="utf-8")
    # Feature names live inside string literals, which code_only() blanks out;
    # re-read cfg attributes from the raw text for rendering.
    free_fns, sections, types = parse(src)
    raw_cfgs = {}
    for name in [k[1] for k in sections]:
        m = re.search(r'#\[cfg\(([^\n]*)\)\]\s*\n(?:#\[[^\n]*\]\s*\n)*\s*impl\s+' + name + r'\b', src)
        if m:
            raw_cfgs[name] = m.group(1)
    sections = {(k, n, raw_cfgs.get(n)): v for (k, n, _c), v in sections.items()}
    text = render(free_fns, sections, types)

    if "--check" in sys.argv:
        current = OUT.read_text(encoding="utf-8") if OUT.exists() else ""
        if current != text:
            sys.stdout.writelines(difflib.unified_diff(
                current.splitlines(True), text.splitlines(True),
                str(OUT), "generated"))
            print("\nFACADE_INDEX.md is stale: run python3 scripts/gen_facade_index.py")
            return 1
        print("FACADE_INDEX.md is up to date")
        return 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
