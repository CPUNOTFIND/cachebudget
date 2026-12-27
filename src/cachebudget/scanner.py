"""Bounded, metadata-only scans of explicit, disjoint local folders."""
from __future__ import annotations

import os
import re
import stat
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .metadata import FileMeta, directory_id, file_meta, posix_meta, skipped_link


class AuditError(ValueError):
    pass


@dataclass(frozen=True)
class Root:
    name: str
    path: str
    role: str
    device: int
    identity: tuple[int, int] | None


@dataclass
class RootStats:
    entries: int = 0
    file_names: int = 0
    logical_bytes: int = 0
    dirs: int = 0
    skipped: Counter = field(default_factory=Counter)
    partial: bool = False

    def skip(self, reason: str, partial: bool = False) -> None:
        self.skipped[reason] += 1
        self.partial |= partial


@dataclass
class Group:
    meta: FileMeta
    counts: Counter = field(default_factory=Counter)
    unstable: bool = False

    def add(self, root: str, value: FileMeta) -> None:
        if value != self.meta:
            self.unstable = True
        self.counts[root] += 1
        if self.meta.links is not None and self.observed > self.meta.links:
            self.unstable = True

    @property
    def observed(self) -> int:
        return sum(self.counts.values())


@dataclass
class Inventory:
    roots: list[Root]
    stats: dict[str, RootStats]
    groups: list[Group]
    elapsed_seconds: float
    stopped_reason: str | None = None

    @property
    def partial(self) -> bool:
        return bool(self.stopped_reason) or any(s.partial for s in self.stats.values())


def parse_root_spec(spec: str, role: str) -> tuple[str, str, str]:
    name, sep, path = spec.partition("=")
    if not sep or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,47}", name) or not path or "\x00" in path:
        raise AuditError("Use NAME=PATH with a 1–48 character ASCII label (letters, numbers, dot, dash, underscore).")
    return (name, path, role)


def _check_components(path: str, label: str) -> os.stat_result:
    chain = list(reversed(Path(path).parents)) + [Path(path)]
    final = None
    for component in chain:
        try:
            info = os.lstat(component)
        except OSError:
            raise AuditError(f"Root '{label}' is inaccessible or does not exist.") from None
        if skipped_link(info) or not stat.S_ISDIR(info.st_mode):
            raise AuditError(f"Root '{label}' has a symlink, junction, reparse point, non-directory, or offline ancestor; choose its actual local directory.")
        final = info
    assert final is not None
    return final


def build_roots(specs: list[tuple[str, str, str]]) -> list[Root]:
    if not specs or not any(role == "candidate" for _, _, role in specs):
        raise AuditError("Supply at least one explicit --candidate NAME=PATH.")
    if len(specs) > 32:
        raise AuditError("At most 32 explicit roots per audit.")
    result: list[Root] = []
    labels: set[str] = set()
    for label, raw, role in specs:
        if label.casefold() in labels:
            raise AuditError(f"Duplicate root label '{label}'.")
        if role not in ("candidate", "retain"):
            raise AuditError("Unexpected root role.")
        labels.add(label.casefold())
        expanded = os.path.expanduser(raw)
        if ".." in Path(expanded).parts:
            raise AuditError(f"Root '{label}' contains a parent traversal component; supply its explicit directory.")
        path = os.path.abspath(expanded)
        if os.name == "nt" and (path.startswith("\\\\") or not Path(path).drive):
            raise AuditError(f"Root '{label}' is not a supported local drive path (UNC/network paths are not accepted).")
        if os.name == "nt":
            from .winmeta import is_local_drive
            if not is_local_drive(Path(path).anchor):
                raise AuditError(f"Root '{label}' is not on a confirmed local drive.")
        norm = os.path.normcase(path)
        if Path(path).parent == Path(path):
            raise AuditError(f"Refusing a filesystem root for '{label}'; select specific cache or project folders.")
        home = os.path.normcase(os.path.abspath(os.path.expanduser("~")))
        try:
            home_ancestor = os.path.commonpath([norm, home]) == norm
        except ValueError:
            home_ancestor = False
        if home_ancestor:
            raise AuditError(f"Refusing home or one of its ancestors for '{label}'; choose explicit cache/project folders.")
        info = _check_components(path, label)
        identity = directory_id(info)
        for previous in result:
            other = os.path.normcase(previous.path)
            try:
                common = os.path.commonpath([norm, other])
            except ValueError:
                common = None
            if common in (norm, other) or identity is not None and identity == previous.identity:
                raise AuditError(f"Roots '{previous.name}' and '{label}' overlap or alias. Choose disjoint folders.")
        result.append(Root(label, path, role, info.st_dev, identity))
    return result


class Scanner:
    def __init__(self, *, max_entries: int = 500_000, max_depth: int = 96, max_seconds: float = 60.0, _clock: Callable[[], float] | None = None):
        if not 1 <= max_entries <= 10_000_000 or not 1 <= max_depth <= 128 or not 0 < max_seconds <= 3600:
            raise AuditError("Scan limits must be positive and within the documented maxima.")
        self.max_entries = max_entries
        self.max_depth = max_depth
        self.max_seconds = max_seconds
        # A deterministic clock can be injected for deadline regressions.
        # Runtime still uses the OS monotonic clock, not wall time.
        self._clock = _clock if _clock is not None else time.monotonic
        self.groups: dict[tuple, Group] = {}
        self.unknowns: list[Group] = []
        self.seen_dirs: set[tuple] = set()
        self.entries = 0
        self.start = 0.0
        self.stopped: str | None = None

    def scan(self, roots: list[Root]) -> Inventory:
        self.groups.clear()
        self.unknowns.clear()
        self.seen_dirs.clear()
        self.entries, self.stopped = 0, None
        self.start = self._clock()
        stats = {r.name: RootStats() for r in roots}
        try:
            for root in roots:
                state = stats[root.name]
                if self._stopped():
                    state.skip("not_scanned_budget", True)
                    continue
                if os.name == "posix" and os.scandir in os.supports_fd and os.open in os.supports_dir_fd:
                    try:
                        fd = self._open_root_posix(root)
                    except OSError:
                        state.skip("root_changed_or_unreadable", True)
                        continue
                    try:
                        self._walk_fd(root, state, fd, 0)
                    finally:
                        os.close(fd)
                else:
                    self._walk_path(root, state, root.path, 0, root.identity)
        except KeyboardInterrupt:
            self.stopped = "cancelled"
            for root in roots:
                stats[root.name].partial = True
        elapsed = self._clock() - self.start
        # A final metadata call/close may have used the remaining budget with
        # no next entry to trigger _stopped(). Label it as over-budget too.
        if self.stopped is None and elapsed >= self.max_seconds:
            self.stopped = "time_limit"
        return Inventory(roots, stats, [*self.groups.values(), *self.unknowns], elapsed, self.stopped)

    def _stopped(self) -> bool:
        if self.stopped is None and self._clock() - self.start >= self.max_seconds:
            self.stopped = "time_limit"
        return self.stopped is not None

    def _charge(self, state: RootStats) -> bool:
        if self._stopped():
            state.partial = True
            return False
        if self.entries >= self.max_entries:
            self.stopped = "entry_limit"
            state.partial = True
            return False
        self.entries += 1
        state.entries += 1
        return True

    def _record_file(self, name: str, state: RootStats, meta: FileMeta) -> None:
        state.file_names += 1
        state.logical_bytes += meta.logical
        if meta.identity is None:
            # An unknown identity cannot safely be deduplicated or credited
            # toward last-link allocation. Preserve its observed logical size.
            self.unknowns.append(Group(meta, Counter({name: 1}), True))
            state.skip("identity_unavailable", True)
            return
        g = self.groups.setdefault(meta.identity, Group(meta))
        g.add(name, meta)
        if meta.allocated is None or meta.links is None or meta.uncertain:
            state.skip("allocation_or_link_metadata_unavailable", True)

    def _visit_dir(self, root: Root, state: RootStats, info: os.stat_result, depth: int) -> bool:
        if skipped_link(info) or not stat.S_ISDIR(info.st_mode):
            state.skip("link_or_reparse")
            return False
        if info.st_dev != root.device:
            state.skip("different_filesystem")
            return False
        if depth > self.max_depth:
            state.skip("depth_limit", True)
            return False
        ident = directory_id(info)
        if ident is None:
            # Without directory identity, duplicate subtree accounting cannot
            # be verified on unusual shares. Bound by depth and budgets but
            # do not enter potentially aliased/unidentifiable directories.
            state.skip("directory_identity_unavailable", True)
            return False
        if ident in self.seen_dirs:
            state.skip("directory_alias", True)
            return False
        self.seen_dirs.add(ident)
        state.dirs += 1
        return True

    @staticmethod
    def _open_root_posix(root: Root) -> int:
        # Open every ancestor with NOFOLLOW and fd-relative lookup, so a
        # concurrent symlink swap cannot redirect traversal outside a root.
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        path = Path(root.path)
        fd = os.open(path.anchor, flags)
        try:
            for component in path.parts[1:]:
                child = os.open(component, flags, dir_fd=fd)
                os.close(fd)
                fd = child
            if directory_id(os.fstat(fd)) != root.identity:
                raise OSError("root_changed")
            return fd
        except BaseException:
            os.close(fd)
            raise

    def _walk_fd(self, root: Root, state: RootStats, fd: int, depth: int) -> None:
        try:
            info = os.fstat(fd)
            if not self._visit_dir(root, state, info, depth):
                return
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
            with os.scandir(fd) as listing:
                for entry in listing:
                    if not self._charge(state):
                        break
                    try:
                        child = os.stat(entry.name, dir_fd=fd, follow_symlinks=False)
                    except OSError:
                        state.skip("entry_unreadable_or_changed", True)
                        continue
                    if skipped_link(child):
                        state.skip("link_or_reparse")
                    elif child.st_dev != root.device:
                        state.skip("different_filesystem")
                    elif stat.S_ISREG(child.st_mode):
                        self._record_file(root.name, state, posix_meta(child))
                    elif stat.S_ISDIR(child.st_mode):
                        if depth >= self.max_depth:
                            state.skip("depth_limit", True)
                            continue
                        try:
                            sub = os.open(entry.name, flags, dir_fd=fd)
                        except OSError:
                            state.skip("directory_unreadable_or_changed", True)
                            continue
                        try:
                            if directory_id(os.fstat(sub)) != directory_id(child):
                                state.skip("directory_changed", True)
                            else:
                                self._walk_fd(root, state, sub, depth + 1)
                        finally:
                            os.close(sub)
                    else:
                        state.skip("special_file")
        except OSError:
            state.skip("directory_unreadable_or_changed", True)

    def _walk_path(self, root: Root, state: RootStats, path: str, depth: int, expected: tuple | None) -> None:
        # Windows directory listing is path-based. Reparse checks plus identity
        # checks before/after traversal are best-effort race detection, not a
        # sandbox against a hostile process replacing path components.
        try:
            info = os.lstat(path)
            if directory_id(info) != expected or not self._visit_dir(root, state, info, depth):
                if directory_id(info) != expected:
                    state.skip("directory_changed", True)
                return
            with os.scandir(path) as listing:
                for entry in listing:
                    if not self._charge(state):
                        break
                    try:
                        if directory_id(os.lstat(path)) != expected or skipped_link(os.lstat(path)):
                            state.skip("directory_changed", True)
                            break
                        child = os.lstat(entry.path)
                    except OSError:
                        state.skip("entry_unreadable_or_changed", True)
                        continue
                    if skipped_link(child):
                        state.skip("link_or_reparse")
                    elif child.st_dev != root.device:
                        state.skip("different_filesystem")
                    elif stat.S_ISREG(child.st_mode):
                        self._record_file(root.name, state, file_meta(entry.path, child))
                    elif stat.S_ISDIR(child.st_mode):
                        if depth >= self.max_depth:
                            state.skip("depth_limit", True)
                            continue
                        self._walk_path(root, state, entry.path, depth + 1, directory_id(child))
                    else:
                        state.skip("special_file")
            if directory_id(os.lstat(path)) != expected or skipped_link(os.lstat(path)):
                state.skip("directory_changed", True)
        except OSError:
            state.skip("directory_unreadable_or_changed", True)
