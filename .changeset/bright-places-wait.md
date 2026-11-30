---
"ha-apple-find": minor
---

Offer an opt-in SQLite archive for validated tracker fixes and an authenticated history query for compatible dashboards. The archive is off by default. Enable it and set its retention in the integration options, where the suggested value is 30 days.

Use `apple_find` as the private workspace and atomically move the legacy directory into place on upgrade when the destination is empty.

Keep live trackers and Home Assistant backup hooks working when the archive database fails.
