---
"ha-apple-find": patch
---

Fix sign-in when Apple returns the session token only during trusted-device verification. Include the failed step and numeric response codes in debug logs without recording credentials or raw exception messages.
