---
"ha-apple-find": patch
---

Reduce CPU usage when polling Find My items by reusing cached keys across polls, batching hash lookups, and resolving keys only for matching reports.
