#!/usr/bin/env python3
"""Check tRPC router/procedure parity between upstream Dokploy OSS and dogploy."""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys
from collections import Counter
from typing import Dict, List, Optional, Set, Tuple

PROPRIETARY_ROUTERS: Set[str] = {
    "audit-log",
    "cloud-server",
    "custom-role",
    "forward-auth",
    "license-key",
    "resource-limit-profile",
    "scim",
    "sso",
    "whitelabeling",
}
EXCLUDED_BILLING_ROUTERS: Set[str] = {"stripe"}

REGISTER_RE = re.compile(
    r'\bregister_(?:query|mutation|procedure|subscription)(?:_typed|_super)?\s*\(\s*"([^"]+)"'
)
IMPORT_RE = re.compile(
    r'import\s*\{([^}]+)\}\s*from\s*["\'](\./routers/[^"\']+)["\']'
)
KEY_VAL_RE = re.compile(r'^(?:["\']([^"\']+)["\']|([A-Za-z_$][A-Za-z0-9_$]*))\s*:')
SHORTHAND_RE = re.compile(r'^([A-Za-z_$][A-Za-z0-9_$]*)$')
PROC_BUILDER_RE = re.compile(r'^\s*([A-Za-z_$][A-Za-z0-9_$]*)')
METHOD_CALL_RE = re.compile(r'\.\s*(query|mutation|subscription)\s*\(')


def kebab_to_camel(name: str) -> str:
    parts = name.split("-")
    return parts[0] + "".join(part.capitalize() for part in parts[1:])


def strip_comments_and_find_chars(src: str) -> str:
    """Return a copy of TS source with comments replaced by spaces, preserving strings and template literals."""
    out: List[str] = []
    i = 0
    n = len(src)
    # Stack tracks template literal interpolation brace depth
    template_brace_stack: List[int] = []

    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""

        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
            continue

        if ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n and not (src[i] == "*" and i + 1 < n and src[i + 1] == "/"):
                out.append("\n" if src[i] == "\n" else " ")
                i += 1
            if i < n:
                out.append("  ")
                i += 2
            continue

        if ch in ("'", '"'):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = src[i]
                out.append(c)
                i += 1
                if c == "\\" and i < n:
                    out.append(src[i])
                    i += 1
                elif c == quote:
                    break
            continue

        if ch == "`":
            out.append(ch)
            i += 1
            while i < n:
                c = src[i]
                if c == "\\" and i + 1 < n:
                    out.append(c)
                    out.append(src[i + 1])
                    i += 2
                    continue
                if c == "$" and i + 1 < n and src[i + 1] == "{":
                    out.append("${")
                    i += 2
                    template_brace_stack.append(1)
                    break
                out.append(c)
                i += 1
                if c == "`":
                    break
            continue

        if template_brace_stack:
            if ch == "{":
                template_brace_stack[-1] += 1
            elif ch == "}":
                template_brace_stack[-1] -= 1
                if template_brace_stack[-1] == 0:
                    template_brace_stack.pop()
                    out.append("}")
                    i += 1
                    while i < n:
                        c = src[i]
                        if c == "\\" and i + 1 < n:
                            out.append(c)
                            out.append(src[i + 1])
                            i += 2
                            continue
                        if c == "$" and i + 1 < n and src[i + 1] == "{":
                            out.append("${")
                            i += 2
                            template_brace_stack.append(1)
                            break
                        out.append(c)
                        i += 1
                        if c == "`":
                            break
                    continue

        out.append(ch)
        i += 1

    return "".join(out)


def mask_strings(clean_src: str) -> str:
    """Replace contents of string and template literals with spaces (preserving delimiters/length)."""
    out: List[str] = []
    i = 0
    n = len(clean_src)
    template_brace_stack: List[int] = []

    while i < n:
        ch = clean_src[i]
        if ch in ("'", '"'):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = clean_src[i]
                if c == "\\" and i + 1 < n:
                    out.append(" ")
                    out.append("\n" if clean_src[i + 1] == "\n" else " ")
                    i += 2
                    continue
                if c == quote:
                    out.append(c)
                    i += 1
                    break
                out.append("\n" if c == "\n" else " ")
                i += 1
            continue

        if ch == "`":
            out.append(ch)
            i += 1
            while i < n:
                c = clean_src[i]
                if c == "\\" and i + 1 < n:
                    out.append("  ")
                    i += 2
                    continue
                if c == "$" and i + 1 < n and clean_src[i + 1] == "{":
                    out.append("  ")
                    i += 2
                    template_brace_stack.append(1)
                    break
                if c == "`":
                    out.append(c)
                    i += 1
                    break
                out.append("\n" if c == "\n" else " ")
                i += 1
            continue

        if template_brace_stack:
            if ch == "{":
                template_brace_stack[-1] += 1
                out.append(" ")
                i += 1
                continue
            if ch == "}":
                template_brace_stack[-1] -= 1
                out.append(" ")
                i += 1
                if template_brace_stack[-1] == 0:
                    template_brace_stack.pop()
                    while i < n:
                        c = clean_src[i]
                        if c == "\\" and i + 1 < n:
                            out.append("  ")
                            i += 2
                            continue
                        if c == "$" and i + 1 < n and clean_src[i + 1] == "{":
                            out.append("  ")
                            i += 2
                            template_brace_stack.append(1)
                            break
                        if c == "`":
                            out.append(c)
                            i += 1
                            break
                        out.append("\n" if c == "\n" else " ")
                        i += 1
                continue
            out.append("\n" if ch == "\n" else " ")
            i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def extract_router_object_body(src: str, file_label: str) -> Tuple[str, str]:
    """Extract (raw_no_comments_body, masked_body) inside createTRPCRouter({ ... })."""
    clean = strip_comments_and_find_chars(src)
    masked = mask_strings(clean)

    match = re.search(r'\bcreateTRPCRouter\s*\(\s*\{', masked)
    if not match:
        raise ValueError(f"Could not find createTRPCRouter({{...}}) in {file_label}")

    start = match.end()
    depth = 1
    i = start
    while i < len(masked) and depth > 0:
        c = masked[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
        i += 1

    if depth != 0:
        raise ValueError(f"Unbalanced braces in createTRPCRouter in {file_label}")

    end = i - 1
    return clean[start:end], masked[start:end]


def split_top_level_entries(raw_body: str, masked_body: str) -> List[Tuple[str, str]]:
    """Split object literal body into (raw_entry, masked_entry) pairs at nesting depth 0."""
    entries: List[Tuple[str, str]] = []
    start = 0
    brace = 0
    paren = 0
    bracket = 0

    for i, c in enumerate(masked_body):
        if c == "{":
            brace += 1
        elif c == "}":
            brace -= 1
        elif c == "(":
            paren += 1
        elif c == ")":
            paren -= 1
        elif c == "[":
            bracket += 1
        elif c == "]":
            bracket -= 1
        elif c == "," and brace == 0 and paren == 0 and bracket == 0:
            raw_seg = raw_body[start:i].strip()
            mask_seg = masked_body[start:i].strip()
            if raw_seg:
                entries.append((raw_seg, mask_seg))
            start = i + 1

    raw_tail = raw_body[start:].strip()
    mask_tail = masked_body[start:].strip()
    if raw_tail:
        entries.append((raw_tail, mask_tail))

    return entries


def find_top_level_method(masked_expr: str) -> Optional[str]:
    """Find the tRPC terminal method (.query / .mutation / .subscription) at nesting depth 0."""
    brace = 0
    paren = 0
    bracket = 0
    depth0_chars: List[str] = []
    for c in masked_expr:
        if c == "{":
            brace += 1
            depth0_chars.append(" ")
        elif c == "}":
            brace -= 1
            depth0_chars.append(" ")
        elif c == "(":
            if brace == 0 and paren == 0 and bracket == 0:
                depth0_chars.append("(")
            else:
                depth0_chars.append(" ")
            paren += 1
        elif c == ")":
            paren -= 1
            depth0_chars.append(" ")
        elif c == "[":
            bracket += 1
            depth0_chars.append(" ")
        elif c == "]":
            bracket -= 1
            depth0_chars.append(" ")
        elif brace == 0 and paren == 0 and bracket == 0:
            depth0_chars.append(c)
        else:
            depth0_chars.append(" ")

    flattened = "".join(depth0_chars)
    matches = list(METHOD_CALL_RE.finditer(flattened))
    if not matches:
        return None
    return matches[-1].group(1)


def parse_root_ts(root_path: pathlib.Path) -> Tuple[Dict[str, str], Set[str], Set[str]]:
    """Return (oss_router_key_to_filename, proprietary_keys, excluded_billing_keys)."""
    text = root_path.read_text(encoding="utf-8")
    clean = strip_comments_and_find_chars(text)

    symbol_to_relpath: Dict[str, str] = {}
    for m in IMPORT_RE.finditer(clean):
        symbols_raw, relpath = m.group(1), m.group(2)
        for item in symbols_raw.split(","):
            item = item.strip()
            if not item:
                continue
            if " as " in item:
                _, alias = item.split(" as ", 1)
                sym = alias.strip()
            else:
                sym = item
            symbol_to_relpath[sym] = relpath

    raw_body, masked_body = extract_router_object_body(text, str(root_path))
    entries = split_top_level_entries(raw_body, masked_body)

    oss_routers: Dict[str, str] = {}
    proprietary_keys: Set[str] = set()
    billing_keys: Set[str] = set()

    for raw_entry, _ in entries:
        m = KEY_VAL_RE.match(raw_entry)
        if m:
            key = m.group(1) or m.group(2)
            sym = raw_entry[m.end():].strip()
        else:
            ms = SHORTHAND_RE.match(raw_entry)
            if not ms:
                raise ValueError(f"Unrecognized router mount entry in root.ts: {raw_entry!r}")
            key = ms.group(1)
            sym = key

        relpath = symbol_to_relpath.get(sym)
        if not relpath:
            raise ValueError(f"Router symbol {sym!r} (key {key!r}) not found in root.ts imports")

        if relpath.startswith("./routers/proprietary/"):
            stem = pathlib.Path(relpath).stem
            proprietary_keys.add(stem)
            proprietary_keys.add(key)
            continue

        stem = pathlib.Path(relpath).stem
        if stem in PROPRIETARY_ROUTERS:
            proprietary_keys.add(stem)
            proprietary_keys.add(key)
            continue

        if stem in EXCLUDED_BILLING_ROUTERS:
            billing_keys.add(stem)
            billing_keys.add(key)
            continue

        oss_routers[key] = f"{stem}.ts"

    return oss_routers, proprietary_keys, billing_keys


def parse_router_file(router_path: pathlib.Path) -> Dict[str, Dict[str, object]]:
    """Extract procedures from a single router file."""
    text = router_path.read_text(encoding="utf-8")
    raw_body, masked_body = extract_router_object_body(text, str(router_path))
    entries = split_top_level_entries(raw_body, masked_body)

    procedures: Dict[str, Dict[str, object]] = {}
    for raw_entry, mask_entry in entries:
        m = KEY_VAL_RE.match(raw_entry)
        if not m:
            raise ValueError(f"Unrecognized entry in {router_path.name}: {raw_entry[:80]!r}")
        proc_name = m.group(1) or m.group(2)
        expr_start = m.end()
        expr_mask = mask_entry[expr_start:] if len(mask_entry) == len(raw_entry) else mask_strings(raw_entry[expr_start:])

        kind = find_top_level_method(expr_mask)
        if kind is None:
            raise ValueError(
                f"Could not determine procedure kind (.query/.mutation/.subscription) "
                f"for {router_path.name}:{proc_name}"
            )

        bm = PROC_BUILDER_RE.match(expr_mask)
        builder = bm.group(1) if bm else "unknown"

        procedures[proc_name] = {
            "kind": kind,
            "builder": builder,
            "implemented": False,
        }

    return procedures


def normalize_router_name(name: str) -> str:
    return name.lower().replace("-", "").replace("_", "")


def strip_rust_comments(src: str) -> str:
    """Strip Rust // and nested /* ... */ comments while preserving string/char literals."""
    out: List[str] = []
    i = 0
    n = len(src)

    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""

        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
            continue

        if ch == "/" and nxt == "*":
            depth = 1
            out.append("  ")
            i += 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                else:
                    out.append("\n" if src[i] == "\n" else " ")
                    i += 1
            continue

        # Raw string literals: r"...", r#"..."#, br#"..."#, cr#"..."#
        raw_prefix_len = 0
        if ch == "r":
            raw_prefix_len = 1
        elif ch in ("b", "c") and nxt == "r":
            raw_prefix_len = 2
        if raw_prefix_len and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            j = i + raw_prefix_len
            while j < n and src[j] == "#":
                j += 1
            if j < n and src[j] == '"':
                hashes = "#" * (j - (i + raw_prefix_len))
                close_seq = '"' + hashes
                out.append(src[i : j + 1])
                i = j + 1
                end = src.find(close_seq, i)
                if end == -1:
                    out.append(src[i:])
                    i = n
                else:
                    out.append(src[i : end + len(close_seq)])
                    i = end + len(close_seq)
                continue

        # Normal / byte / C string literals
        if ch == '"':
            out.append(ch)
            i += 1
            while i < n:
                c = src[i]
                out.append(c)
                i += 1
                if c == "\\" and i < n:
                    out.append(src[i])
                    i += 1
                elif c == '"':
                    break
            continue

        # Char literals (avoid consuming lifetime annotations like 'a or 'static)
        if ch == "'":
            if nxt == "\\" and i + 2 < n:
                k = i + 2
                if src[k] == "u" and k + 1 < n and src[k + 1] == "{":
                    end_brace = src.find("}", k + 2)
                    if end_brace != -1 and end_brace + 1 < n and src[end_brace + 1] == "'":
                        out.append(src[i : end_brace + 2])
                        i = end_brace + 2
                        continue
                elif src[k] == "x" and k + 3 < n and src[k + 3] == "'":
                    out.append(src[i : k + 4])
                    i = k + 4
                    continue
                elif k + 1 < n and src[k + 1] == "'":
                    out.append(src[i : k + 2])
                    i = k + 2
                    continue
            elif i + 2 < n and src[i + 1] != "\n" and src[i + 2] == "'":
                out.append(src[i : i + 3])
                i += 3
                continue

        out.append(ch)
        i += 1

    return "".join(out)


def scan_implemented(crates_dir: pathlib.Path) -> List[str]:
    """Scan Rust sources under crates_dir for registered tRPC procedures."""
    if not crates_dir.exists():
        return []
    found: Set[str] = set()
    for rs_file in sorted(crates_dir.rglob("*.rs")):
        rel_parts = rs_file.relative_to(crates_dir).parts
        if "tests" in rel_parts:
            continue
        text = strip_rust_comments(rs_file.read_text(encoding="utf-8"))
        for m in REGISTER_RE.finditer(text):
            found.add(m.group(1))
    return sorted(found)


def get_upstream_commit(upstream: pathlib.Path) -> Optional[str]:
    try:
        res = subprocess.run(
            ["git", "-C", str(upstream), "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
        )
        return res.stdout.strip()
    except (subprocess.SubprocessError, OSError):
        return None


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Index upstream OSS Dokploy tRPC procedures and enforce proprietary exclusions."
    )
    parser.add_argument("--upstream", required=True, type=pathlib.Path, help="Path to Dokploy upstream clone")
    parser.add_argument("--output", type=pathlib.Path, help="Path to write JSON parity report")
    parser.add_argument(
        "--implemented",
        type=pathlib.Path,
        default=pathlib.Path("crates"),
        help="Path to Rust crates directory to scan for registered procedures (default: crates)",
    )
    args = parser.parse_args()

    api_dir = args.upstream / "apps" / "dokploy" / "server" / "api"
    root_ts = api_dir / "root.ts"
    routers_dir = api_dir / "routers"

    if not root_ts.is_file():
        print(f"ERROR: upstream root.ts not found: {root_ts}", file=sys.stderr)
        return 2

    oss_routers, proprietary_keys, billing_keys = parse_root_ts(root_ts)

    forbidden_routers: Set[str] = set()
    for name in PROPRIETARY_ROUTERS | EXCLUDED_BILLING_ROUTERS | proprietary_keys | billing_keys:
        forbidden_routers.add(normalize_router_name(name))
        forbidden_routers.add(normalize_router_name(kebab_to_camel(name)))

    # Also verify any files present in proprietary/ are added to forbidden set
    prop_dir = routers_dir / "proprietary"
    if prop_dir.is_dir():
        for pf in prop_dir.glob("*.ts"):
            forbidden_routers.add(normalize_router_name(pf.stem))
            forbidden_routers.add(normalize_router_name(kebab_to_camel(pf.stem)))

    implemented_list = scan_implemented(args.implemented)
    proprietary_leaks: List[str] = []
    implemented_set: Set[str] = set(implemented_list)

    for full_name in implemented_list:
        router_name = full_name.split(".", 1)[0]
        if normalize_router_name(router_name) in forbidden_routers:
            proprietary_leaks.append(full_name)

    routers_report: Dict[str, Dict[str, object]] = {}
    kind_counts: Counter[str] = Counter()
    builder_counts: Counter[str] = Counter()
    total_procs = 0
    total_impl = 0
    expected_full_names: Set[str] = set()

    for router_key in sorted(oss_routers):
        filename = oss_routers[router_key]
        router_path = routers_dir / filename
        if not router_path.is_file():
            print(f"ERROR: router file missing for key {router_key!r}: {router_path}", file=sys.stderr)
            return 2

        procs = parse_router_file(router_path)
        router_impl = 0
        for proc_name, meta in procs.items():
            full_name = f"{router_key}.{proc_name}"
            expected_full_names.add(full_name)
            is_impl = full_name in implemented_set
            meta["implemented"] = is_impl
            if is_impl:
                router_impl += 1
            kind_counts[str(meta["kind"])] += 1
            builder_counts[str(meta["builder"])] += 1

        total_procs += len(procs)
        total_impl += router_impl
        routers_report[router_key] = {
            "file": filename,
            "procedure_count": len(procs),
            "implemented_count": router_impl,
            "procedures": dict(sorted(procs.items())),
        }

    # Check if any non-proprietary .ts files exist on disk without being mounted in root.ts
    mounted_files = set(oss_routers.values())
    unmounted_files = sorted(
        f.name
        for f in routers_dir.glob("*.ts")
        if f.stem not in EXCLUDED_BILLING_ROUTERS
        and f.stem not in PROPRIETARY_ROUTERS
        and f.name not in mounted_files
    )

    unmatched_implemented = sorted(
        name
        for name in implemented_list
        if name not in expected_full_names and name not in proprietary_leaks
    )

    report = {
        "upstream_commit": get_upstream_commit(args.upstream),
        "excluded_proprietary_routers": sorted(PROPRIETARY_ROUTERS),
        "excluded_billing_routers": sorted(EXCLUDED_BILLING_ROUTERS),
        "unmounted_oss_router_files": unmounted_files,
        "summary": {
            "total_oss_routers": len(routers_report),
            "total_oss_procedures": total_procs,
            "total_implemented_procedures": total_impl,
            "proprietary_leaks": len(proprietary_leaks),
            "by_kind": dict(sorted(kind_counts.items())),
            "by_builder": dict(sorted(builder_counts.items())),
        },
        "proprietary_leaks": proprietary_leaks,
        "unmatched_implemented": unmatched_implemented,
        "routers": routers_report,
    }

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(
        f"OSS routers: {len(routers_report)}, procedures: {total_procs}, "
        f"implemented: {total_impl}, proprietary leaks: {len(proprietary_leaks)}"
    )
    if unmounted_files:
        print(f"WARNING: unmounted non-proprietary router files: {unmounted_files}", file=sys.stderr)
    if unmatched_implemented:
        print(
            f"WARNING: unmatched implemented procedures not in upstream OSS index: {unmatched_implemented}",
            file=sys.stderr,
        )
    if proprietary_leaks:
        print(
            f"ERROR: forbidden proprietary/billing procedures implemented in Rust: {proprietary_leaks}",
            file=sys.stderr,
        )
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
