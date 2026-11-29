#!/usr/bin/env python3
"""
Generate src/detectors/gitleaks-rules.generated.ts from Gitleaks' default config.

    uv run --python 3.12 --no-project python scripts/sync_gitleaks.py [--ref master]

Needs Python 3.11+ (tomllib) and network access. Converts Go RE2 syntax to
JavaScript RegExp syntax:

  (?i) at start          -> "i" flag
  X(?i)Y  (mid-pattern)  -> X(?i:Y)   (scoped to the enclosing group, per alternative)
  (?s:.)                 -> [\\s\\S]
  (?P<name>              -> (?<name>
  [:alnum:]              -> A-Za-z0-9
  \\z                    -> $

Gitleaks is MIT licensed, Copyright (c) 2019 Zachary Rice. See THIRD_PARTY_NOTICES.md.
"""

import argparse
import json
import re
import sys
import tomllib
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "src" / "detectors" / "gitleaks-rules.generated.ts"
RAW_URL = "https://raw.githubusercontent.com/gitleaks/gitleaks/{ref}/config/gitleaks.toml"
API_URL = "https://api.github.com/repos/gitleaks/gitleaks/commits/{ref}"

# Rules to leave out of the bundle, e.g. ones validate-gitleaks.mjs reports as too slow
# for JavaScript's backtracking regex engine. Add the id and the reason.
SKIP_RULES: dict[str, str] = {}

POSIX = {
    "[:alnum:]": "A-Za-z0-9",
    "[:alpha:]": "A-Za-z",
    "[:digit:]": "0-9",
    "[:xdigit:]": "0-9A-Fa-f",
    "[:upper:]": "A-Z",
    "[:lower:]": "a-z",
    "[:space:]": "\\s",
    "[:word:]": "\\w",
    "[:punct:]": "!-\\/:-@\\[-`{-~",
}


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "pi-leak-guard-sync"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()


def find_bare_flag(s: str):
    """Find the first unescaped '(?flags)' outside a character class. Returns (start, end, flags)."""
    i, in_class = 0, False
    while i < len(s):
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if in_class:
            if c == "]":
                in_class = False
            i += 1
            continue
        if c == "[":
            in_class = True
            i += 1
            if i < len(s) and s[i] == "^":
                i += 1
            if i < len(s) and s[i] == "]":
                i += 1
            continue
        if c == "(":
            m = re.match(r"\(\?(-?[imsU]+)\)", s[i:])
            if m:
                return i, i + m.end(), m.group(1).replace("U", "")
        i += 1
    return None


def scope_inline_flags(s: str) -> str:
    """Rewrite mid-pattern '(?i)' into '(?i:...)' groups covering the rest of the enclosing group."""
    while True:
        hit = find_bare_flag(s)
        if not hit:
            return s
        start, end, flags = hit
        depth, i, in_class, close, splits = 0, end, False, len(s), []
        while i < len(s):
            c = s[i]
            if c == "\\":
                i += 2
                continue
            if in_class:
                if c == "]":
                    in_class = False
                i += 1
                continue
            if c == "[":
                in_class = True
                i += 1
                if i < len(s) and s[i] == "^":
                    i += 1
                if i < len(s) and s[i] == "]":
                    i += 1
                continue
            if c == "(":
                depth += 1
            elif c == ")":
                if depth == 0:
                    close = i
                    break
                depth -= 1
            elif c == "|" and depth == 0:
                splits.append(i)
            i += 1
        if not flags or flags == "-":
            s = s[:start] + s[end:]
            continue
        segments, prev = [], end
        for sp in splits + [close]:
            segments.append(s[prev:sp])
            prev = sp + 1
        wrapped = "|".join(f"(?{flags}:{seg})" if seg else "" for seg in segments)
        s = s[:start] + wrapped + s[close:]


def convert(regex: str):
    """Go RE2 -> (javascript source, flags)."""
    flags = set()
    s = regex
    m = re.match(r"^\(\?([imsU]+)\)", s)
    if m:
        flags |= set(m.group(1)) - {"U"}
        s = s[m.end():]
    s = s.replace("(?P<", "(?<")
    s = s.replace("(?s:.)", "[\\s\\S]")
    for k, v in POSIX.items():
        s = s.replace(k, v)
    s = re.sub(r"(?<!\\)\\z", "$", s)
    s = scope_inline_flags(s)
    s = collapse_duplicate_prefix(s)
    return s, "".join(sorted(flags))


# Some generated Gitleaks rules start with the same lazy prefix twice, e.g.
#   [\w.-]{0,50}?(?i:[\w.-]{0,50}?(?:meraki)...
# RE2 handles that in linear time; JavaScript backtracks ~50x50 times per position,
# which made cisco-meraki-api-key take >300 ms on an 8 kB line. The outer copy is
# redundant (it only widens where the match may start), so drop it.
DUP_PREFIX_RE = re.compile(r"^(\[\\w\.-\]\{0,\d+\}\?)(\(\?-?[ims]+:)\1")


def collapse_duplicate_prefix(s: str) -> str:
    return DUP_PREFIX_RE.sub(lambda m: m.group(2) + m.group(1), s, count=1)


def convert_allowlist(al: dict):
    # Path/commit-only conditions cannot be evaluated on pasted text or tool output.
    has_paths = bool(al.get("paths") or al.get("commits"))
    if has_paths and str(al.get("condition", "OR")).upper() == "AND":
        return None
    regexes = []
    for r in al.get("regexes", []) or []:
        src, fl = convert(r)
        regexes.append({"source": src, "flags": fl})
    stopwords = [w.lower() for w in (al.get("stopwords", []) or [])]
    if not regexes and not stopwords:
        return None
    return {"target": al.get("regexTarget", "secret"), "regexes": regexes, "stopwords": stopwords}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ref", default="master", help="gitleaks git ref (branch, tag or commit), or 'latest' for the latest release")
    ap.add_argument("--summary", help="write a Markdown change summary (for PR bodies) to this path")
    args = ap.parse_args()

    if args.ref == "latest":
        args.ref = json.loads(fetch("https://api.github.com/repos/gitleaks/gitleaks/releases/latest"))["tag_name"]

    previous = load_previous_rules()

    raw = fetch(RAW_URL.format(ref=args.ref))
    cfg = tomllib.loads(raw.decode("utf-8"))
    try:
        sha = json.loads(fetch(API_URL.format(ref=args.ref)))["sha"]
    except Exception:  # noqa: BLE001
        sha = args.ref

    rules, skipped = [], []
    for r in cfg.get("rules", []):
        rid = r.get("id")
        if not r.get("regex") or r.get("skipReport") or r.get("required") or rid in SKIP_RULES:
            skipped.append(rid)
            continue
        src, fl = convert(r["regex"])
        allowlists = []
        for al in r.get("allowlists", []) or []:
            c = convert_allowlist(al)
            if c:
                allowlists.append(c)
        rule = {
            "id": rid,
            "source": src,
            "flags": fl,
            "keywords": [k.lower() for k in r.get("keywords", []) or []],
            "allowlists": allowlists,
        }
        if r.get("secretGroup"):
            rule["secretGroup"] = int(r["secretGroup"])
        if r.get("entropy"):
            rule["entropy"] = float(r["entropy"])
        rules.append(rule)

    glob_src = cfg.get("allowlist") or {}
    glob = convert_allowlist({k: v for k, v in glob_src.items() if k != "paths"}) or {
        "target": "secret",
        "regexes": [],
        "stopwords": [],
    }

    meta = {
        "repo": "https://github.com/gitleaks/gitleaks",
        "ref": args.ref,
        "commit": sha,
        "minVersion": cfg.get("minVersion"),
        "ruleCount": len(rules),
        "skipped": skipped,
    }

    body = (
        "// AUTO-GENERATED by scripts/sync_gitleaks.py. Do not edit by hand.\n"
        f"// Source: gitleaks/gitleaks@{sha} config/gitleaks.toml\n"
        "// Gitleaks rules: Copyright (c) 2019 Zachary Rice, MIT License. See THIRD_PARTY_NOTICES.md.\n"
        "// Regex syntax converted from Go RE2 to JavaScript.\n\n"
        'import type { GitleaksAllowlist, GitleaksMeta, GitleaksRule } from "./gitleaks-types.ts";\n\n'
        f"export const GITLEAKS_META: GitleaksMeta = {json.dumps(meta, indent=2)};\n\n"
        f"export const GITLEAKS_GLOBAL_ALLOWLIST: GitleaksAllowlist = {json.dumps(glob, indent=2)};\n\n"
        f"export const GITLEAKS_RULES: GitleaksRule[] = {json.dumps(rules, indent=1)};\n"
    )
    OUT.write_text(body, encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}: {len(rules)} rules from gitleaks@{sha[:12]} (skipped {len(skipped)}: {skipped})")

    summary = change_summary(previous, rules, sha)
    print(summary)
    if args.summary:
        Path(args.summary).write_text(summary, encoding="utf-8")
    return 0


def load_previous_rules():
    """Rules from the currently committed generated file, keyed by id (empty if none)."""
    if not OUT.exists():
        return {}
    text = OUT.read_text(encoding="utf-8")
    marker = "export const GITLEAKS_RULES: GitleaksRule[] = "
    i = text.find(marker)
    if i == -1:
        return {}
    data = text[i + len(marker):].strip().rstrip(";")
    try:
        return {r["id"]: r for r in json.loads(data)}
    except json.JSONDecodeError:
        return {}


def change_summary(previous: dict, rules: list, sha: str) -> str:
    current = {r["id"]: r for r in rules}
    added = sorted(set(current) - set(previous))
    removed = sorted(set(previous) - set(current))
    changed = sorted(k for k in set(current) & set(previous) if current[k] != previous[k])
    lines = [
        f"Sync Gitleaks rules to gitleaks/gitleaks@{sha[:12]}.",
        "",
        f"- rules: {len(previous)} -> {len(current)}",
        f"- added ({len(added)}): {', '.join(added) or 'none'}",
        f"- removed ({len(removed)}): {', '.join(removed) or 'none'}",
        f"- changed ({len(changed)}): {', '.join(changed) or 'none'}",
    ]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    sys.exit(main())
