# Changelog

## 0.1.1

- Replace the subnanosecond real-clock assumption in the deadline regression with a deterministic coarse monotonic clock. Windows clock granularity can leave consecutive reads equal.
- Check the final cooperative scan boundary for an observed deadline expiration even when no subsequent entry remains. Preserve entry/depth/cancellation semantics.
- Add deterministic exact-boundary, same-clock-tick, final-boundary and cancellation regressions. No cleanup operation, accounting or privacy behavior changed.

v0.1.0 remains the original release. The wall-clock limit is cooperative and cannot interrupt an outstanding OS request.
