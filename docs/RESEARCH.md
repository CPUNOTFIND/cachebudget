# Why this project exists

Public, independent reports illustrate both disk-pressure and measurement problems. These are motivating examples, not statements that the projects are currently broken.

| Public signal | Motivation |
| --- | --- |
| [astral-sh/uv#11432](https://github.com/astral-sh/uv/issues/11432) | Large cache disk-usage concerns. Users need a way to explain where allocation is shared and where it is not. |
| [astral-sh/uv#6613](https://github.com/astral-sh/uv/issues/6613) | Cross-drive hard links are not possible; fallback copies can change storage behavior. |
| [astral-sh/uv#18779](https://github.com/astral-sh/uv/issues/18779) | Size reporting around prune and hard-linked files. Upstream reporting has since been corrected; no reason to replicate a now-fixed prune bug. |
| [pnpm/pnpm#6880](https://github.com/pnpm/pnpm/issues/6880) | Hard-link double counting makes interpretation of sizes confusing. |
| [pnpm/pnpm#7192](https://github.com/pnpm/pnpm/issues/7192) | Cloned/reflink files demonstrate the limits of link-count-only accounting. |
| [huggingface/huggingface_hub#4488](https://github.com/huggingface/huggingface_hub/issues/4488) | Windows symlink fallback/copy behavior. Warning wording was addressed upstream; the actual filesystem behavior still matters. |

Use the existing upstream tools and authoritative documentation to locate and maintain caches:

- [uv cache docs](https://github.com/astral-sh/uv/blob/main/docs/concepts/cache.md), [releases](https://github.com/astral-sh/uv/releases), [repository licensing](https://github.com/astral-sh/uv).
- [pnpm store settings](https://github.com/pnpm/pnpm/blob/main/pnpm/docs/settings/store.md), [releases](https://github.com/pnpm/pnpm/releases), [repository licensing](https://github.com/pnpm/pnpm).
- [Hugging Face Hub cache guide](https://github.com/huggingface/huggingface_hub/blob/main/docs/source/en/guides/manage-cache.md), [releases](https://github.com/huggingface/huggingface_hub/releases), [repository licensing](https://github.com/huggingface/huggingface_hub).

Related projects include [cache-commander](https://github.com/juliensimon/cache-commander), [Jharu](https://github.com/riponcm/Jharu), [dua-cli](https://github.com/Byron/dua-cli), [diskghost](https://github.com/kingchenc/diskghost), and [StorageSifter](https://github.com/Fopull-LLC/StorageSifter). These provide useful cache discovery, storage visualization, interactive deletion, duplicate analysis, or snapshots; some already handle hard links. CacheBudget does not claim to invent hard-link accounting. Its chosen scope is explicit multi-root candidate-versus-retain scenarios, conditional last-link estimates and explanations, aggregate path-redacted output, and no deletion command. The feature set is intentionally narrower.

Implementation references:

- [Python os metadata and descriptor APIs](https://docs.python.org/3/library/os.html)
- [Microsoft FILE_STANDARD_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_standard_info)
- [Microsoft FILE_ID_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_id_info)
- [Microsoft GetFileInformationByHandleEx](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getfileinformationbyhandleex)

This is independently written MIT-licensed source; no code from the linked projects was imported. Their licenses apply to their work. Public issue discussion informs the product choice; it is not copied into implementation or treated as permission to use someone else's private data.
