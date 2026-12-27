"""File identity and allocation metadata. No regular file content is read."""
from __future__ import annotations

import os
import stat
from dataclasses import dataclass

REPARSE_POINT = 0x400
OFFLINE = 0x1000
RECALL_ON_OPEN = 0x40000
RECALL_ON_DATA_ACCESS = 0x400000


@dataclass(frozen=True)
class FileMeta:
    identity: tuple | None
    logical: int
    allocated: int | None
    links: int | None
    stamp: tuple[int, int]
    uncertain: bool = False


def skipped_link(s: os.stat_result) -> bool:
    """Include Windows junctions, placeholder/reparse points, and symlinks."""
    attrs = getattr(s, "st_file_attributes", 0)
    return stat.S_ISLNK(s.st_mode) or bool(attrs & (REPARSE_POINT | OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS))


def stamp(s: os.stat_result) -> tuple[int, int]:
    return (s.st_mtime_ns, s.st_ctime_ns)


def directory_id(s: os.stat_result) -> tuple[int, int] | None:
    return (s.st_dev, s.st_ino) if s.st_ino > 0 else None


def posix_meta(s: os.stat_result) -> FileMeta:
    identity = ("posix", s.st_dev, s.st_ino) if s.st_ino > 0 else None
    blocks = getattr(s, "st_blocks", None)
    allocated = int(blocks) * 512 if isinstance(blocks, int) and blocks >= 0 else None
    links = s.st_nlink if s.st_nlink > 0 else None
    return FileMeta(identity, max(0, s.st_size), allocated, links, stamp(s), identity is None or links is None)


def file_meta(path: str, s: os.stat_result) -> FileMeta:
    if os.name == "nt":
        from .winmeta import windows_meta
        return windows_meta(path, s)
    return posix_meta(s)
