"""No cleanup command exists. Reports are stdout-only."""
from __future__ import annotations

import argparse
import json
import os
import stat
import sys
import tempfile
from pathlib import Path

from . import __version__
from .report import make_report
from .scanner import AuditError, Scanner, build_roots, parse_root_spec


def _size(value: int) -> str:
    for unit in ("B", "KiB", "MiB", "GiB", "TiB", "PiB"):
        if abs(value) < 1024 or unit == "PiB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.2f} {unit}"
        value /= 1024
    raise AssertionError


def _print_report(data: dict) -> None:
    print("CacheBudget | Read-only allocation audit")
    print(f"Inventory: {'observed complete' if data['complete'] else 'PARTIAL / UNCERTAIN'}  |  Volumes: {data['volume_count']}")
    print()
    print(f"{'Root / role':<36} {'Logical names':>16} {'Known allocated':>17}")
    for root in data["roots"]:
        label = root["label"] + " / " + root["role"]
        print(f"{label:<36} {_size(root['logical_name_bytes']):>16} {_size(root['known_unique_allocated_bytes']):>17}")
        if root["uncertain_groups"] or root["skipped"]:
            print(f"  uncertain groups: {root['uncertain_groups']}; skipped: " +
                  ", ".join(f"{key}={value}" for key, value in root["skipped"].items()))
        if "path" in root:
            print("  " + repr(root["path"]))
    print()
    print("What-if: unlink every regular file name under selected candidate roots")
    print("Conditional allocation    Blocked by others    Blocked outside audit")
    for row in data["scenarios"]:
        print("  " + " + ".join(row["selected"]))
        print(f"    {_size(row['conditional_last_link_allocated_bytes']):>14}    "
              f"{_size(row['blocked_by_other_roots_allocated_bytes']):>17}    "
              f"{_size(row['blocked_by_outside_allocated_bytes']):>20}")
        for reason in row["explanations"]:
            if reason["reason"] == "unverified_metadata":
                print(f"      ? Unverified identities: {reason['identity_observations']}")
            elif reason["reason"] == "remaining_roots":
                print(f"      - {_size(reason['allocated_bytes'])} also in {', '.join(reason['other_roots'])}")
            else:
                extra = ", also in " + ", ".join(reason["other_roots"]) if reason["other_roots"] else ""
                print(f"      - {_size(reason['allocated_bytes'])} has unobserved hard links{extra}")
        if row["uncertain_groups"]:
            print(f"      {row['uncertain_groups']} uncertain groups not credited.")
    print(f"All-candidate combination bonus: {_size(data['all_candidates_combination_bonus_bytes'])}")
    print()
    print("Conditional estimate, NOT guaranteed free space. No files deleted.")
    if not data["complete"]:
        print("WARNING: incomplete or uncertain inventory.")


def _show(data: dict, as_json: bool) -> None:
    if as_json:
        print(json.dumps(data, ensure_ascii=True, indent=2, sort_keys=True))
    else:
        _print_report(data)


def _audit(args: argparse.Namespace) -> int:
    specs = [parse_root_spec(v, "candidate") for v in args.candidate]
    specs += [parse_root_spec(v, "retain") for v in args.retain]
    roots = build_roots(specs)
    # Validate selection before scanning.
    from .scanner import Inventory, RootStats
    make_report(Inventory(roots, {r.name: RootStats() for r in roots}, [], 0), args.select, explain=args.explain)
    inv = Scanner(max_entries=args.max_entries, max_depth=args.max_depth, max_seconds=args.max_seconds).scan(roots)
    report = make_report(inv, args.select, explain=args.explain, show_paths=args.show_paths)
    _show(report, args.json)
    return 130 if inv.stopped_reason == "cancelled" else (0 if report["complete"] else 1)


def _demo(args: argparse.Namespace) -> int:
    # Only this command creates test files, all beneath its owned temp folder.
    with tempfile.TemporaryDirectory(prefix="cachebudget-demo-") as td:
        root = Path(os.path.realpath(td))
        for name in ("uv-cache", "build-cache", "app-venv", "outside"):
            (root / name).mkdir()
        cache, build, app, outside = [root / n for n in ("uv-cache", "build-cache", "app-venv", "outside")]
        def file(name: str, directory: Path, mib: int) -> Path:
            p = directory / name
            with p.open("xb") as stream:
                for _ in range(mib):
                    stream.write(os.urandom(1024 * 1024))
            return p
        try:
            os.link(file("package", cache, 4), app / "package")
            file("orphan", cache, 2)
            os.link(file("joint", cache, 3), build / "joint")
            os.link(file("unknown", cache, 1), outside / "unknown")
            file("bundle", build, 1)
        except OSError:
            raise AuditError("Demo needs a local filesystem supporting hard links and 11 MiB of temporary space.") from None
        roots = build_roots([(p.name, str(p), role) for p, role in
                             ((cache, "candidate"), (build, "candidate"), (app, "retain"))])
        report = make_report(Scanner().scan(roots))
        _show(report, args.json)
        return 0 if report["complete"] else 1


def _discover(args: argparse.Namespace) -> int:
    # Probe only known directory names, never recurse or execute a package manager.
    home = Path.home()
    env = os.environ
    base = Path(env.get("XDG_CACHE_HOME") or home / ".cache") if os.name != "nt" else Path(env.get("LOCALAPPDATA") or home / "AppData" / "Local")
    if sys.platform == "darwin" and not env.get("XDG_CACHE_HOME"):
        base = home / "Library" / "Caches"
    pnpm_default = (base / "pnpm" / "store" if os.name == "nt" else
                    home / "Library" / "pnpm" / "store" if sys.platform == "darwin" else
                    Path(env.get("XDG_DATA_HOME") or home / ".local" / "share") / "pnpm" / "store")
    choices = {
        "uv-cache": Path(env.get("UV_CACHE_DIR") or (base / "uv" / ("cache" if os.name == "nt" else ""))),
        "pip-cache": Path(env.get("PIP_CACHE_DIR") or (base / "pip" / ("Cache" if os.name == "nt" else ""))),
        "hf-hub": Path(env.get("HF_HUB_CACHE") or (Path(env.get("HF_HOME") or home / ".cache" / "huggingface") / "hub")),
        "pnpm-store-hint": Path(env.get("PNPM_STORE_DIR") or pnpm_default),
    }
    result = []
    from .scanner import _check_components
    for label, path in choices.items():
        present = False
        try:
            absolute = os.path.abspath(path)
            if os.name == "nt":
                from .winmeta import is_local_drive
                if not Path(absolute).drive or Path(absolute).anchor.startswith(chr(92) * 2) or not is_local_drive(Path(absolute).anchor):
                    raise AuditError("Not a confirmed local drive.")
            _check_components(absolute, label)
            present = True
        except (AuditError, OSError):
            pass
        item = {"label": label, "directory_present_hint": present}
        if args.show_paths:
            item["hint_path"] = str(path)
        result.append(item)
    if args.json:
        print(json.dumps({"hints_only": True, "roots": result}, indent=2, ensure_ascii=True))
    else:
        print("Conventional cache directory hints (not authoritative package-manager configuration):")
        for item in result:
            print(f"  {item['label']:<24} {'present' if item['directory_present_hint'] else 'not confirmed'}" +
                  ("  " + repr(item["hint_path"]) if "hint_path" in item else ""))
        print("Use explicit verified paths in audit. No cache content was scanned.")
    return 0


def _report_file(path: str) -> dict:
    try:
        from .metadata import skipped_link
        from .scanner import _check_components
        expanded = os.path.expanduser(path)
        if ".." in Path(expanded).parts:
            raise ValueError
        absolute = os.path.abspath(expanded)
        if os.name == "nt":
            from .winmeta import is_local_drive
            anchor = Path(absolute).anchor
            if not anchor or anchor.startswith(chr(92) * 2) or not is_local_drive(anchor):
                raise ValueError
        _check_components(str(Path(absolute).parent), "report")
        initial = os.lstat(absolute)
        if skipped_link(initial) or not stat.S_ISREG(initial.st_mode) or initial.st_size > 10 * 1024 * 1024:
            raise ValueError
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(absolute, flags)
        try:
            actual = os.fstat(fd)
            if not stat.S_ISREG(actual.st_mode) or skipped_link(actual) or actual.st_size > 10 * 1024 * 1024 or (actual.st_dev, actual.st_ino) != (initial.st_dev, initial.st_ino):
                raise ValueError
            with os.fdopen(fd, "rb", closefd=False) as stream:
                raw = stream.read(10 * 1024 * 1024 + 1)
        finally:
            os.close(fd)
        if len(raw) > 10 * 1024 * 1024:
            raise ValueError
        data = json.loads(raw)
        if not isinstance(data, dict) or data.get("schema_version") != 1 or type(data.get("complete")) is not bool:
            raise ValueError
        if len(data["roots"]) > 32 or len(data["scenarios"]) > 256:
            raise ValueError
        root_labels = set()
        folded_labels = set()
        for root in data["roots"]:
            label = root["label"]
            if parse_root_spec(label + "=x", "candidate")[0] != label or label.casefold() in folded_labels:
                raise ValueError
            root_labels.add(label)
            folded_labels.add(label.casefold())
            for key in ("logical_name_bytes", "known_unique_allocated_bytes", "file_names"):
                if type(root[key]) is not int or not 0 <= root[key] < 2**100:
                    raise ValueError
        seen = set()
        for scenario in data["scenarios"]:
            selected = scenario["selected"]
            if not isinstance(selected, list) or not selected or len(set(selected)) != len(selected) or not set(selected) <= root_labels:
                raise ValueError
            key = tuple(sorted(selected))
            if key in seen:
                raise ValueError
            seen.add(key)
            if type(scenario["conditional_last_link_allocated_bytes"]) is not int or not 0 <= scenario["conditional_last_link_allocated_bytes"] < 2**100:
                raise ValueError
        return data
    except (OSError, ValueError, KeyError, TypeError, OverflowError, RecursionError):
        raise AuditError("Invalid, oversized, unsupported, or unreadable report.") from None


def _diff(args: argparse.Namespace) -> int:
    before, after = _report_file(args.before), _report_file(args.after)
    def index(d, table, key):
        return {key(row): row for row in d[table]}
    old = index(before, "roots", lambda x: x["label"])
    new = index(after, "roots", lambda x: x["label"])
    rows = []
    for label in sorted(old.keys() | new.keys()):
        b, a = old.get(label), new.get(label)
        rows.append({"label": label, "status": "compared" if b and a else ("added" if a else "removed"),
                     "delta_logical_name_bytes": a["logical_name_bytes"] - b["logical_name_bytes"] if a and b else None,
                     "delta_known_unique_allocated_bytes": a["known_unique_allocated_bytes"] - b["known_unique_allocated_bytes"] if a and b else None})
    old_cases = index(before, "scenarios", lambda x: tuple(sorted(x["selected"])))
    new_cases = index(after, "scenarios", lambda x: tuple(sorted(x["selected"])))
    cases = [{"selected": list(key), "delta_conditional_last_link_allocated_bytes":
              new_cases[key]["conditional_last_link_allocated_bytes"] - old_cases[key]["conditional_last_link_allocated_bytes"]}
             for key in sorted(old_cases.keys() & new_cases.keys())]
    result = {"schema_version": 1, "comparison_by_alias_only": True, "both_complete": before["complete"] and after["complete"],
              "roots": rows, "matching_scenarios": cases,
              "warning": "Alias-matched observations only; root identity, scan limits, and actual free-space changes are not verified."}
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print("Snapshot comparison (by alias only, not physical identity)")
        for row in rows:
            print(f"  {row['label']}: " + (_size(row["delta_known_unique_allocated_bytes"]) + " known allocated delta" if row["status"] == "compared" else row["status"]))
        for row in cases:
            print(f"  {' + '.join(row['selected'])}: {_size(row['delta_conditional_last_link_allocated_bytes'])} conditional delta")
        print(result["warning"])
        if not result["both_complete"]:
            print("WARNING: at least one snapshot was partial or uncertain.")
    return 0 if result["both_complete"] else 1


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cachebudget", description="Read-only developer cache accounting. Never deletes user files.")
    p.add_argument("--version", action="version", version=__version__)
    commands = p.add_subparsers(dest="command", required=True)
    audit = commands.add_parser("audit", help="scan explicit disjoint candidate and retained directories")
    audit.add_argument("--candidate", action="append", required=True, metavar="NAME=PATH")
    audit.add_argument("--retain", action="append", default=[], metavar="NAME=PATH")
    audit.add_argument("--select", action="append", metavar="NAME[,NAME]")
    audit.add_argument("--json", action="store_true")
    audit.add_argument("--show-paths", action="store_true", help="opt in to root paths in reports")
    audit.add_argument("--explain", type=int, default=5)
    audit.add_argument("--max-entries", type=int, default=500000)
    audit.add_argument("--max-depth", type=int, default=96)
    audit.add_argument("--max-seconds", type=float, default=60)
    audit.set_defaults(handler=_audit)
    demo = commands.add_parser("demo", help="make and audit a disposable synthetic hard-link fixture")
    demo.add_argument("--json", action="store_true")
    demo.set_defaults(handler=_demo)
    discover = commands.add_parser("discover", help="show conventional cache path hints without scanning")
    discover.add_argument("--json", action="store_true")
    discover.add_argument("--show-paths", action="store_true")
    discover.set_defaults(handler=_discover)
    diff = commands.add_parser("diff", help="compare two explicit JSON audit reports by label")
    diff.add_argument("before")
    diff.add_argument("after")
    diff.add_argument("--json", action="store_true")
    diff.set_defaults(handler=_diff)
    return p


def main(argv: list[str] | None = None) -> int:
    try:
        args = parser().parse_args(argv)
        return args.handler(args)
    except AuditError as exc:
        print("cachebudget: " + str(exc), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("cachebudget: cancelled", file=sys.stderr)
        return 130
    except (OSError, UnicodeError):
        print("cachebudget: filesystem or output error (path omitted)", file=sys.stderr)
        return 2
