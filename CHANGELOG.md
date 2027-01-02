# ha-apple-find

## 0.11.1

### Patch Changes

- 56e1d39: Add regression tests for Find My item polling in GitHub Actions. Check that polling results stay consistent and compare CPU time against a baseline on the same runner with a 15% regression threshold.
- 56e1d39: Reduce CPU usage when polling Find My items by reusing cached keys across polls, batching hash lookups, and resolving keys only for matching reports.

## 0.11.0

### Minor Changes

- 099d552: Use the first matching advertisement from any registered Home Assistant Bluetooth proxy to detect items at home. Keep the latest Bluetooth timestamp across scan pauses and reconnects. Proxies at other properties can now cause items detected there to appear at home.

### Patch Changes

- f44a2a4: Schedule an immediate refresh on the first device push and batch follow-up notifications within three seconds. Avoid forcing duplicate Home Assistant tracker state changes while preserving new timestamps for stationary devices.

## 0.10.5

### Patch Changes

- e25fe2c: Keep the sign-in session open for one additional trusted-device prompt when Apple accepts the code but requests verification again.
- 0808709: Bound the Find My item report search for items that have not been seen for a long time or never. Each poll searches the newest two weeks of keys and sweeps one older week from the last sighting, instead of deriving and requesting every key since pairing on every poll.

## 0.10.4

### Patch Changes

- 51cda7c: Request fresh Family Sharing device positions in a separate selected-device session. Keep the push connection active and give related updates time to arrive before issuing duplicate location requests.

## 0.10.3

### Patch Changes

- 10041d6: Use the manual refresh sequence for overdue devices. Read back delayed locations every ten seconds through 70 seconds and keep valid updates returned for other devices in the same response.

## 0.10.2

### Patch Changes

- 0f91771: Request a fresh device location when the saved polling interval passes without a new sample, even with push connected. Keep the last valid device and contact positions visible with their original `last_seen` timestamps when updates stop.

## 0.10.1

### Patch Changes

- 6f6fd87: Keep the last confirmed home state when a tag goes quiet. Item trackers now report the observation time of the displayed location in `last_seen`, with separate Bluetooth and cloud timestamps.

## 0.10.0

### Minor Changes

- e0e8321: Use existing Home Assistant Bluetooth adapters and home-confirmed proxies to detect nearby Find My items automatically. Show Bluetooth and cloud observation times separately, and keep Bluetooth-only sightings out of GPS history.

## 0.9.1

### Patch Changes

- 98540e3: Fix sign-in when Apple returns the session token only during trusted-device verification. Include the failed step and numeric response codes in debug logs without recording credentials or raw exception messages.

## 0.9.0

### Minor Changes

- 2126742: Add a battery percentage sensor for devices that report a charge level. Expose altitude and vertical accuracy in meters on trackers when the location report includes a valid altitude.
- 9d8aeae: Reduce background device locating with per-target polling intervals, arrival-aware checks and APNs location updates. Add a Refresh data button to each device and shared contact that waits for a new location sample and retrieves available device battery data.

### Patch Changes

- 53c428c: Check for a new device location every 10 seconds after pressing Refresh data. The button requests active locating once and uses read-only checks until a new sample arrives or the wait expires.

## 0.8.0

### Minor Changes

- b8459d3: Offer an opt-in SQLite archive for validated tracker fixes and an authenticated history query for compatible dashboards. The archive is off by default. Enable it and set its retention in the integration options, where the suggested value is 30 days.

  Use `apple_find` as the private workspace and atomically move the legacy directory into place on upgrade when the destination is empty.

  Keep live trackers and Home Assistant backup hooks working when the archive database fails.

- be112d1: Add AirTag and compatible Find My accessory tracking with batched report queries, accessory attributes, and an optional authorization flow. Summarize automatic discovery once after sign-in and show manual setup results in the configuration dialog.

### Patch Changes

- 331bd5a: Match iCloud Contacts names once per submission. Keep the app-specific password in the current dialog for retries, clear it after success or dismissal, and remove passwords stored by earlier versions.
- 9c1e369: Restore one background attempt to register an APNs receiver when a saved receiver is missing or fails. Report background registration results once in Home Assistant and show manual retry results in the configuration dialog.

## 0.7.6

### Patch Changes

- 12e93ef: Release cancelled verification sessions and let users sign in again in the same setup flow when a verification session ends.

  Log the failed registration command when Find My enrollment fails after sign-in.

  Complete sign-in as soon as the account session is saved. Discover devices and shared contacts in the background after setup. Reuse existing friend registrations and link to the public tracking issue in settings and in the notification when automatic registration fails.

  Group newly registered device, control and contact entities into one Home Assistant notification per five-minute window.

  Give iCloud contact name matching and shared friend locations separate settings screens. Changing the contact password updates the running integration without restarting friend registration.

## 0.7.5

### Patch Changes

- 50c7150: Fix Apple ID sign-in failures caused by GrandSlam returning HTTP 503 for the `macOS` client label. Use the compatible `Mac OS X` label for new and existing ADI identities without requiring users to reset their integration.

## 0.7.4

### Patch Changes

- 0ae4d5b: Fix Chinese text appearing in the English Apple Account sign-in and two-factor authentication forms. Apple Find now provides translations for 65 Home Assistant locales, including setup, iCloud Contacts options, reauthentication, and entity labels.

## 0.7.3

### Patch Changes

- Check Apple for device locations every 15 seconds under normal conditions,
  matching the interval for automatically discovered contacts. Back off when
  Apple rate-limits requests.

See [GitHub Releases](https://github.com/tellok/ha-apple-find/releases) for the
full 0.7.3 release notes and earlier versions.
