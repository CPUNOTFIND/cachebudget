# Accounting contract (schema v1)

For each observed regular file name record size, OS-reported allocation, link count, stable identity, and metadata stamps. Group by stable file identity: POSIX device/inode; Windows volume serial + 128-bit file identifier from the native file ID information structure. Each identity tracks counts per audit root. If repeated observations disagree, exclude the group from credited allocation.

For a selected set S, let n be the reported number of hard links, o the number of names observed in all roots, s the number observed in S, and A the OS-reported allocated bytes. For eligible groups with 0 < s <= o <= n:

- conditional last-link allocation: s = n; sum A
- outside blocker: s < n and o < n; sum A
- other-root blocker: s < n and o = n; sum A

Identity sets are disjoint in that scenario. If o > n, metadata is inconsistent. Missing identity, link count or allocation, uncertainty, or inconsistent observations are not credited. For outside blockers the number of links not observed is n − o; this says nothing about their names or paths.

On POSIX allocated bytes are `st_blocks * 512` (size and block count are distinct). On Windows `FILE_STANDARD_INFO.AllocationSize` is the filesystem's allocation report, not a unique physical extent count; metadata is obtained using `FILE_READ_ATTRIBUTES`. NTFS compressed or sparse allocation semantics can differ from other filesystem measurements. Native file IDs are never exported. We don't manufacture an allocation value from apparent size.

A single root's logical amount counts file names, not identities. Global known unique allocation deduplicates across roots. A partial scan can omit names and estimates; even a complete scan is not atomic and cannot prove other names haven't appeared after measurement. The wall-clock budget is cooperative between metadata requests, not a timeout for the OS or attached drive. Adjacent monotonic reads may be identical on coarse platform clocks; elapsed time is never fabricated. The final clock check also reports an over-budget scan.

Example: one 4 MiB inode linked under a candidate cache and retained venv remains blocked if the candidate is selected alone. A different 3 MiB inode linked across two candidate caches contributes nothing to either individual scenario but 3 MiB to the combination. This is a hard-link model, not a proof of correct cleanup or physical storage release.

Non-goals: content deduplication, reflink/clone detection, filesystem snapshots, packages/lockfiles/in-use classification, following symlinks, deleting/repairing/moving caches, scheduling cleanup, monitoring file changes, checking free-space before/after removal, enumerating outside links, or reporting directory overhead.
