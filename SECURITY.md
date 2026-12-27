# Safety and reporting

The project does not store a credential, upload a report, contact a server, or modify audited files. "Audit" and "discover" only ask local filesystem APIs for metadata. The demo creates and removes its own isolated temporary test data; do not confuse it with an audit. Diff explicitly reads two JSON files provided by the caller.

An audit trusts the local OS metadata for a non-atomic observation. It skips common link/reparse/placeholder paths and does not follow them intentionally. On Windows, use trusted, inactive directories: path-based traversal is not a defense against a malicious concurrent process changing ancestors. On POSIX, descriptor-relative no-follow traversal keeps an already opened directory stable but does not turn an actively changing filesystem into a consistent snapshot. Bind mounts and remote filesystem behavior depend on the host. Skip/uncertainty counters and budgets are not an authorization boundary.

Never run elevated just to get a more complete report. Do not treat any number as approval to remove a file. Use local, narrow, explicit folders; never add user, credential, or system roots for curiosity.

Privacy: default structured and human reports omit literal paths, individual names, native IDs, and contents. The report includes aliases, aggregate sizes/counts, and scan duration; anonymize aliases and consider whether those aggregates are sensitive before sharing. Explicit `--show-paths` disables path redaction. Shell history or OS logging of arguments is outside the tool.

For bugs, file a synthetic reproducer after the repository is published; do not include private paths, tokens, real project files or cache contents. A responsible report should describe platform, filesystem, Python version, synthetic expected/actual allocation and whether the scan was partial.
