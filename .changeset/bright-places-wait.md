---
"ha-apple-find": minor
---

Keep validated tracker fixes in a local SQLite archive and expose an authenticated history query for compatible dashboards. Configure the archive's retention in the integration options, with 30 days by default.

Use `apple_find` as the private workspace and atomically move the legacy directory into place on upgrade when the destination is empty.

Keep live trackers and Home Assistant backup hooks working when the archive database fails.
