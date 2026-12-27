# CacheBudget

**Before clearing a dev cache, find out what its hard links actually share.**

A dependency cache can look huge while consuming far less exclusive storage. Conversely, deleting two caches together may release allocation that deleting either one alone would not. CacheBudget measures the file identities and allocated bytes that your filesystem reports, then compares **read-only what-if scenarios** against directories you explicitly want to keep.

No cleanup command, no dependency-manager changes, no telemetry, no account, and no file-content hashing. The default report uses your chosen aliases, not paths or file names.

![CacheBudget output rendered from an actual synthetic hard-link demo](docs/demo.png)

Above: a real local demo creates 11 MiB of temporary data with hard links. The cache reports 10 MiB of logical names, but its conditional last-link allocation is only 2 MiB. Selecting both candidate caches increases the estimate to 6 MiB. Your filesystem may report different allocations.

## Install

Python 3.10+; no third-party runtime dependencies. This is a source release; it is not yet published on PyPI.

```sh
python -m pip install .
cachebudget demo
```

Or run from a checkout without installing:

```sh
# Linux/macOS
PYTHONPATH=src python -m cachebudget demo
```

```powershell
# Windows PowerShell
$env:PYTHONPATH = "src"
python -m cachebudget demo
```

The demo writes and automatically removes *only its own temporary synthetic fixture*. The audit operation does not create or remove files.

## Audit a real setup

Choose **specific, disjoint folders**; use actual cache paths from your package manager. Use arbitrary non-sensitive aliases (e.g. `uv-cache`, `project`). Candidate means "compare this folder in a hypothetical unlink scenario," **not** "safe to delete."

For example, on Linux/macOS:

```sh
cachebudget audit \
  --candidate "uv-cache=$HOME/.cache/uv" \
  --retain "venv=$HOME/work/sample/.venv"
```

On Windows PowerShell, use your actual local paths:

```powershell
cachebudget audit `
  --candidate "pnpm-store=D:\DevCaches\pnpm\store" `
  --candidate "uv-cache=D:\DevCaches\uv" `
  --retain "project=D:\Projects\Example\node_modules" `
  --max-seconds 120
```

Default scenarios compare each candidate plus all candidates jointly. To choose particular combinations:

```sh
cachebudget audit --candidate "a=/path/to/cache-a" \
  --candidate "b=/path/to/cache-b" --retain "app=/path/to/app" \
  --select a --select a,b
```

Root names and arguments are case-sensitive for selections; aliases must be unique case-insensitively. A retained root can never be selected. The scanner will not accept your entire filesystem, home directory, overlapping roots, symlink roots, parent-traversal components (`..`), or Windows UNC/remote drive mappings.

### Discovery and snapshots

```sh
cachebudget discover
cachebudget discover --show-paths
cachebudget audit --candidate "a=/path/to/cache-a" --json > before.json
# After your own explicitly chosen maintenance (not performed by CacheBudget):
cachebudget audit --candidate "a=/path/to/cache-a" --json > after.json
cachebudget diff before.json after.json
```

Discovery is a small set of conventional directory **hints**, not authoritative package-manager configuration. It does not run a package manager or recursively scan a cache. Use `uv cache dir`, `pnpm store path`, or your manager's official documentation independently if a hint is wrong. None of those commands are run by CacheBudget.

Diff accepts explicit local regular JSON files (not symlinks or pipes) up to 10 MiB and compares report aliases only. It does not confirm that alias names still represent the same directories, that scan boundaries are identical, or that filesystem free space increased. The JSON schema is versioned (`schema_version: 1`); use [examples/demo-report.json](examples/demo-report.json) as a sample.

## Read the numbers correctly

| Field | Meaning |
| --- | --- |
| Logical names | Sum of apparent file sizes for all observed regular file names. Hard-linked names count more than once. |
| Known allocated | Allocation reported by the OS, deduplicated by a stable observable file identity in that root/scenario. |
| Conditional allocation | The portion whose **all reported hard-link names** were observed under the selected candidate roots. It might become unlinked if those names are removed independently. |
| Blocked by others | Allocation with known links under unselected audited roots. |
| Blocked outside audit | Allocation with at least one unobserved hard link, possibly anywhere on the same filesystem. Location is deliberately unknown. |
| Combination bonus | Conditional allocation for all candidates minus the sum of individual candidate estimates; shows cross-cache hard links. |

Categories partition stable, known allocation for a given scenario. Unavailable identity, allocation, link count, or inconsistent observations are **not credited**. Outside blockers take priority if an identity also has a known link in another root. Root rows may share identities, so do not add their allocated totals; use the report's overall unique allocation.

**Not equivalent to `df` or guaranteed releasable bytes.** This tool does not detect shared extent ownership from reflinks, clones, deduplication, compression, snapshots, VM backing stores, open file handles, resident NTFS data, filesystem metadata, directory allocation or index overhead. It does not know which dependencies you still need. The allocation numbers are those provided by the platform; an identity whose last hard-link name would disappear is not proof of actual reclaimed physical space. See [Accounting details](docs/ACCOUNTING.md).

## Safety and boundaries

- Audit reads directory/file metadata only. On Windows regular files are opened with **read attributes** access, not data access. Linux/macOS use `lstat` or descriptor-relative metadata.
- Skips symlinks, junctions, reparse points, recognized offline/recall placeholders, special files, and entries on a different device from the selected root. Windows checks the drive type; on POSIX a user-selected directory can reside on a mounted remote filesystem, so choose local paths.
- Refuses broad root/home and overlapping/aliased directories. POSIX descriptor-relative directory walking uses no-follow checks where available. Windows path-based walking has best-effort consistency checks, not isolation against concurrent hostile directory replacement.
- Scans are bounded by default: 500,000 entries, depth 96, 60 seconds. Overrides: `--max-entries` (1–10,000,000), `--max-depth` (1–128), `--max-seconds` (>0–3600); a blocked OS metadata request cannot be interrupted by the wall-clock budget. The cooperative deadline uses the OS monotonic clock and can only observe elapsed clock ticks; a final over-budget observation is labeled partial. Maximum 32 roots, 64 explicit scenarios. For large caches start smaller.
- Partial scans and unknown values are explicit (exit code 1); invalid invocation or filesystem/setup failure returns 2; interrupted audit returns 130.
- File names, literal paths, device serials, inode IDs, hashes and file contents are not exported by default. Aliases are user-provided; choose anonymous ones. Only explicit `--show-paths` adds root/hint paths. CLI history and operating-system logs may still record the arguments you supplied. The process makes no network requests.

See [SECURITY](SECURITY.md). Avoid auditing live/mutating caches if possible. CacheBudget is informational; use the relevant package manager's supported cleanup mechanism after deciding independently.

## Who is this for?

- uv/pnpm developers trying to understand why a cache appears to use many GB, yet some data is hard-linked into kept projects;
- disk-constrained developers comparing candidate cache folders without granting a cleaner deletion permission;
- contributors comparing allocation before/after a cache policy change in reproducible, path-redacted snapshots.

Tools such as `du`, `diskusage`, `dua`, and package-manager-specific cache inspectors are useful; CacheBudget is intentionally a small complementary scenario calculator, not another general-purpose disk explorer or cleaner. [Research and alternatives](docs/RESEARCH.md) links to real public issues and explains the distinction.

## Development

```sh
python -m pip install -e .
python -m unittest discover -s tests -v
cachebudget demo --json
```

CI definition covers Linux, Windows and macOS. The source release was verified on Linux with actual hard-link, sparse, exclusion, and privacy fixtures. Windows native NTFS and macOS runtime results have **not yet** been independently verified unless the CI results for the specific release show otherwise. Each filesystem has different metadata behavior; unknown support is reported rather than guessed.

MIT. Contributions with small, synthetic reproductions and real filesystem measurements are welcome.
