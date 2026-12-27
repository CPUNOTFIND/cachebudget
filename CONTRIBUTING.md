# Contributing

Use Python 3.10+ and run `python -m unittest discover -s tests -v` after installing locally. Keep changes small and tested with temporary synthetic fixtures. A Windows hard-link test should use a local filesystem exposing file IDs, allocation and link counts; symlink tests may skip if privilege is unavailable. macOS and Linux tests must account for sparse and cloned file behavior without promising physical free-space accuracy.

Keep the API read-only and the default report path-minimal. Do not add cleanup execution, automatic root scans, dependency installation, network operations, or reports of secret file names. Changes introducing new aggregate metrics should explain the actual OS measurement and unknown cases. A new platform's support must be qualified by real test evidence rather than just code paths.
