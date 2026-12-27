import contextlib
import io
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cachebudget.cli import main
from cachebudget.metadata import FileMeta
from cachebudget.report import make_report
from cachebudget.scanner import AuditError, Group, Inventory, RootStats, Scanner, build_roots


class Fixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="cachebudget-test-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(os.path.realpath(self.temp.name))
        self.a, self.b, self.keep, self.outside = [self.base / p for p in ("a", "b", "keep", "unscanned.private")]
        for p in (self.a, self.b, self.keep, self.outside):
            p.mkdir()

    def file(self, location, name="private-filename.token", n=8192):
        p = location / name
        p.write_bytes(os.urandom(n))
        return p

    def link(self, source, dest):
        try:
            os.link(source, dest)
        except OSError as exc:
            self.skipTest(f"Fixture filesystem does not support hard links: {type(exc).__name__}")

    def roots(self):
        return build_roots([("a", str(self.a), "candidate"), ("b", str(self.b), "candidate"),
                            ("keep", str(self.keep), "retain")])

    def audit(self, **kwargs):
        return make_report(Scanner(**kwargs).scan(self.roots()))

    def invoke(self, *args, expect=0):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            result = main(list(args))
        self.assertEqual(result, expect, err.getvalue() + out.getvalue())
        return out.getvalue(), err.getvalue()

    def command(self, *extra):
        return ["audit", "--candidate", f"a={self.a}", "--candidate", f"b={self.b}",
                "--retain", f"keep={self.keep}", *extra]

    def test_cross_root_physical_identity(self):
        own = self.file(self.a, "own")
        shared = self.file(self.a, "shared")
        joint = self.file(self.a, "joint")
        outside = self.file(self.a, "outside")
        other = self.file(self.b, "other")
        self.link(shared, self.keep / "shared")
        self.link(joint, self.b / "joint")
        self.link(outside, self.outside / "outside")
        self.link(own, self.a / "own-again")
        inv = Scanner().scan(self.roots())
        self.assertFalse(inv.partial, "Native filesystem must expose identity/link/allocation on test hosts")
        by_roots = {tuple(sorted(g.counts.items())): g.meta.allocated for g in inv.groups}
        own_alloc = by_roots[(("a", 2),)]
        shared_alloc = by_roots[(("a", 1), ("keep", 1))]
        joint_alloc = by_roots[(("a", 1), ("b", 1))]
        outside_alloc = by_roots[(("a", 1),)]
        other_alloc = by_roots[(("b", 1),)]
        data = make_report(inv)
        a,b,both = data["scenarios"]
        self.assertEqual(a["conditional_last_link_allocated_bytes"], own_alloc)
        self.assertEqual(a["blocked_by_other_roots_allocated_bytes"], shared_alloc + joint_alloc)
        self.assertEqual(a["blocked_by_outside_allocated_bytes"], outside_alloc)
        self.assertEqual(b["conditional_last_link_allocated_bytes"], other_alloc)
        self.assertEqual(both["conditional_last_link_allocated_bytes"], own_alloc + other_alloc + joint_alloc)
        self.assertEqual(both["blocked_by_other_roots_allocated_bytes"], shared_alloc)
        self.assertEqual(both["blocked_by_outside_allocated_bytes"], outside_alloc)
        self.assertEqual(data["all_candidates_combination_bonus_bytes"], joint_alloc)
        self.assertEqual(data["overall_known_unique_allocated_bytes"], sum(by_roots.values()))
        self.assertTrue(all(p.exists() for p in (own, shared, joint, outside, other)))
        self.assertEqual(own.stat().st_nlink, 2)

    def test_allocated_partition(self):
        self.file(self.a)
        self.link(self.a / "private-filename.token", self.keep / "z")
        self.file(self.b)
        for row in self.audit()["scenarios"]:
            self.assertEqual(row["known_unique_allocated_bytes"], sum(row[k] for k in (
                "conditional_last_link_allocated_bytes", "blocked_by_other_roots_allocated_bytes",
                "blocked_by_outside_allocated_bytes")))

    def test_retain_cannot_select_and_no_scan_started(self):
        with patch("cachebudget.cli.Scanner.scan", side_effect=AssertionError("unexpected scan")):
            _, err = self.invoke(*self.command("--select", "keep"), expect=2)
        self.assertIn("candidate labels", err)

    def test_privacy_and_explicit_path_opt_in(self):
        self.file(self.a)
        report, _ = self.invoke(*self.command("--json"))
        self.assertNotIn(str(self.base), report)
        self.assertNotIn("private-filename", report)
        self.assertNotIn("unscanned.private", report)
        self.assertFalse(json.loads(report)["paths_included"])
        with_paths, _ = self.invoke(*self.command("--json", "--show-paths"))
        self.assertEqual(json.loads(with_paths)["roots"][0]["path"], str(self.a))

    def test_same_root_and_nested_rejected(self):
        child = self.a / "child"
        child.mkdir()
        for right in (self.a, child):
            with self.assertRaises(AuditError):
                build_roots([("one", str(self.a), "candidate"), ("other", str(right), "retain")])

    def test_home_and_volume_root_rejected(self):
        for path in (Path.home(), Path(self.base.anchor)):
            with self.assertRaises(AuditError):
                build_roots([("one", str(path), "candidate")])

    def test_duplicate_labels_rejected(self):
        with self.assertRaises(AuditError):
            build_roots([("A", str(self.a), "candidate"), ("a", str(self.b), "retain")])

    def test_symlink_entries_and_root_ancestor_excluded(self):
        secret = self.file(self.outside)
        try:
            (self.a / "file-link").symlink_to(secret)
            (self.a / "dir-link").symlink_to(self.outside, target_is_directory=True)
        except OSError:
            self.skipTest("Symlink creation unavailable on this host.")
        report = self.audit()
        row = report["roots"][0]
        self.assertEqual(row["file_names"], 0)
        self.assertEqual(row["skipped"]["link_or_reparse"], 2)
        with self.assertRaises(AuditError):
            build_roots([("one", str(self.a / "dir-link"), "candidate")])

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX special-file fixture")
    def test_fifo_not_opened(self):
        os.mkfifo(self.a / "fifo")
        row = self.audit()["roots"][0]
        self.assertEqual(row["file_names"], 0)
        self.assertEqual(row["skipped"]["special_file"], 1)

    def test_entry_limit_returns_partial(self):
        for n in range(5):
            self.file(self.a, str(n))
        out, _ = self.invoke(*self.command("--json", "--max-entries", "2"), expect=1)
        data = json.loads(out)
        self.assertFalse(data["complete"])
        self.assertEqual(data["stopped_reason"], "entry_limit")
        self.assertLessEqual(sum(r["entries"] for r in data["roots"]), 2)

    def test_depth_limit_returns_partial(self):
        p = self.a / "nested" / "nested"
        p.mkdir(parents=True)
        self.file(p)
        data = self.audit(max_depth=1)
        self.assertFalse(data["complete"])
        self.assertEqual(data["roots"][0]["skipped"]["depth_limit"], 1)

    def test_time_limit_returns_partial(self):
        # Windows monotonic resolution can leave two adjacent reads equal.
        # Simulate a coarse clock and an exact measured budget boundary.
        self.file(self.a)
        ticks = iter((100.0, 100.0, 101.0))
        data = self.audit(max_seconds=1.0, _clock=lambda: next(ticks, 101.0))
        self.assertFalse(data["complete"])
        self.assertEqual(data["stopped_reason"], "time_limit")
        self.assertEqual(sum(r["entries"] for r in data["roots"]), 0)

    def test_sub_tick_observation_is_not_invented_elapsed_time(self):
        # A tiny requested limit does not prove expiry if all OS clock reads
        # are the same tick; a real subsequent tick will trigger the stop.
        data = self.audit(max_seconds=1e-12, _clock=lambda: 100.0)
        self.assertTrue(data["complete"])
        self.assertIsNone(data["stopped_reason"])
        self.assertEqual(data["elapsed_seconds"], 0.0)

    def test_deadline_expired_on_final_metadata_boundary(self):
        # Three empty roots finish inside one coarse tick, but the final
        # cooperative clock check observes that the deadline has just elapsed.
        ticks = iter((100.0, 100.0, 100.0, 100.0, 101.0))
        data = self.audit(max_seconds=1.0, _clock=lambda: next(ticks, 101.0))
        self.assertFalse(data["complete"])
        self.assertEqual(data["stopped_reason"], "time_limit")

    def test_interrupted_walk_preserves_cancel_reason_and_partial_flag(self):
        with patch.object(Scanner, "_walk_fd", side_effect=KeyboardInterrupt), patch.object(Scanner, "_walk_path", side_effect=KeyboardInterrupt):
            data = self.audit(max_seconds=60, _clock=lambda: 100.0)
        self.assertFalse(data["complete"])
        self.assertEqual(data["stopped_reason"], "cancelled")
        self.assertTrue(all(r["partial"] for r in data["roots"]))

    def test_whole_scan_never_reads_regular_contents(self):
        self.file(self.a)
        with patch("builtins.open", side_effect=AssertionError("regular file opened")), patch("pathlib.Path.open", side_effect=AssertionError("file opened")):
            data = self.audit()
        self.assertEqual(data["roots"][0]["file_names"], 1)

    def test_unknown_or_inconsistent_metadata_not_credited(self):
        group = Group(FileMeta(("test", 1), 9000, 12288, 3, (1, 1)))
        group.add("a", group.meta)
        group.add("a", FileMeta(("test", 1), 9001, 12288, 3, (2, 1)))
        unknown = Group(FileMeta(None, 123, None, None, (1,1), True))
        unknown.add("a", unknown.meta)
        roots = self.roots()
        report = make_report(Inventory(roots, {r.name: RootStats() for r in roots}, [group, unknown], 0))
        self.assertFalse(report["complete"])
        self.assertEqual(report["scenarios"][0]["conditional_last_link_allocated_bytes"], 0)
        self.assertEqual(report["scenarios"][0]["uncertain_groups"], 2)

    def test_select_subset_and_explain_cutoff(self):
        file = self.file(self.a)
        self.link(file, self.keep / "other")
        out,_ = self.invoke(*self.command("--json", "--select", "a", "--explain", "0"))
        data = json.loads(out)
        self.assertEqual(len(data["scenarios"]), 1)
        self.assertEqual(data["scenarios"][0]["explanations"], [])
        self.assertEqual(data["scenarios"][0]["explanations_omitted"], 1)

    def test_snapshot_diff_by_labels_only(self):
        self.file(self.a)
        prior, _ = self.invoke(*self.command("--json"))
        self.file(self.a, "another")
        later, _ = self.invoke(*self.command("--json"))
        before, after = self.base / "before.json", self.base / "after.json"
        before.write_text(prior, encoding="utf8")
        after.write_text(later, encoding="utf8")
        out, _ = self.invoke("diff", str(before), str(after), "--json")
        result = json.loads(out)
        self.assertTrue(result["comparison_by_alias_only"])
        self.assertEqual(result["roots"][0]["delta_logical_name_bytes"], 8192)
        self.assertNotIn(str(self.base), out)

    def test_diff_schema_error_does_not_leak_path(self):
        malformed = self.base / "private-report.json"
        malformed.write_text('{"schema_version":1,"complete":true,"roots":[{"label":"bad\\ncontrol"}]}', encoding="utf8")
        _,err = self.invoke("diff", str(malformed), str(malformed), expect=2)
        self.assertNotIn("private-report", err)

    def test_parent_component_rejected_before_lexical_collapse(self):
        child = self.base / "child"
        child.mkdir()
        raw = str(child) + os.sep + ".." + os.sep + "a"
        with self.assertRaises(AuditError):
            build_roots([("one", raw, "candidate")])

    @unittest.skipUnless(hasattr(os,"mkfifo"), "POSIX FIFO fixture")
    def test_diff_refuses_fifo(self):
        fifo = self.base / "pipe"
        os.mkfifo(fifo)
        self.invoke("diff", str(fifo), str(fifo), expect=2)

    def test_diff_refuses_casefold_duplicate_alias(self):
        out,_ = self.invoke(*self.command("--json"))
        data = json.loads(out)
        replacement = dict(data["roots"][0], label="A")
        data["roots"].append(replacement)
        bad = self.base / "bad.json"
        bad.write_text(json.dumps(data), encoding="utf8")
        self.invoke("diff", str(bad), str(bad), expect=2)

    def test_zero_byte_file(self):
        self.file(self.a, n=0)
        row = self.audit()["roots"][0]
        self.assertEqual(row["logical_name_bytes"], 0)
        self.assertEqual(row["file_names"], 1)

    @unittest.skipUnless(os.name == "posix", "POSIX allocated-block observation")
    def test_sparse_bytes_distinct_from_logical(self):
        p = self.a / "sparse"
        with p.open("wb") as f:
            f.seek(10 * 1024 * 1024)
            f.write(b"x")
        row = self.audit()["roots"][0]
        self.assertEqual(row["logical_name_bytes"], 10 * 1024 * 1024 + 1)
        self.assertEqual(row["known_unique_allocated_bytes"], p.stat().st_blocks * 512)

    def test_demo_uses_synthetic_hardlinks(self):
        # Real hard-link fixture first, to detect filesystems lacking support.
        self.link(self.file(self.a), self.b / "test")
        out, err = self.invoke("demo", "--json")
        data = json.loads(out)
        self.assertGreater(data["all_candidates_combination_bonus_bytes"], 0)
        self.assertFalse(data["paths_included"])

    def test_invalid_option_cannot_read_root(self):
        with patch("cachebudget.cli.Scanner.scan", side_effect=AssertionError("unexpected scan")):
            self.invoke(*self.command("--max-seconds", "nan"), expect=2)
            self.invoke(*self.command("--select", "a,a"), expect=2)


if __name__ == "__main__":
    unittest.main()
