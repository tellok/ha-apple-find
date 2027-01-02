# Apple Find for Home Assistant

<img src="custom_components/apple_find/brand/icon.png" alt="macOS Find My app icon" width="96">

Apple Find is a custom integration for Home Assistant Core. Its People and Devices clients share one Apple session and provisioned CoreADI state on the HA host. The integration discovers personal and Family Sharing devices, receives authenticated shared contact positions over Apple Push Notification service (APNs), and responds to device refresh notifications. Scheduled checks read cached cloud data first and request a fresh fix for each overdue device.

[![Open Apple Find in Home Assistant](https://my.home-assistant.io/badges/marketplace_repository.svg)](https://my.home-assistant.io/redirect/marketplace_repository/?owner=tellok&repository=ha-apple-find&category=integration)

> [!WARNING]
> **Apple currently blocks new Find My People registrations.** A change on Apple's servers prevents installations that need a new registration from receiving shared locations for friends and other contacts, including family members. These installations can still track your own devices and devices visible through Family Sharing.
>
> If this installation already has a valid Find My People registration, shared locations continue to update normally. Keep its saved registration when upgrading. [View registration issue details and updates on GitHub](https://github.com/tellok/ha-apple-find/issues/14).

**Common uses**

- **Find a misplaced device by sound.** Press **Play Sound** in Home Assistant to make a supported Apple device ring and help you locate it nearby.
- **Check where you left a device.** See the last reported location of your iPhone, iPad, or Mac on the Home Assistant map.
- **See where family and friends are.** View the latest locations of people who already share their location with you through Apple Find My.
- **Keep a record of daily outings and trips.** Let Home Assistant record your daily routes and those of family members who share their location with you. Use [Location History Card](https://github.com/tellok/ha-location-history-card) to replay those routes on a map. When you travel, retrace your route and stops to put together a travel route guide.
- **Replay driving routes.** Home Assistant records positions as Apple supplies newer samples. Use [Location History Card](https://github.com/tellok/ha-location-history-card) to compare tracks or replay a time range.

  [View an example driving route](docs/images/apple-find-driving-route.png). Place and tracker labels were changed for privacy.

**Highlights Compared to Other iCloud Find My Integrations**

- **People, devices, AirTags, and compatible third-party accessories in one integration.**
  - See friends who share their location with you, even outside Family Sharing. They don't need to install another app or give you their Apple Account password. This requires an existing Find My People registration, as noted above.
  - Track your own Apple devices and those visible through Family Sharing.
  - Authorize your AirTags and compatible third-party Find My accessories in Home Assistant without manually extracting keys, importing files, or pairing them again.
- **Automatic device and entity discovery.** Once you grant access, Apple Find adds the devices it discovers and creates their supported trackers, sensors, and controls. There's no need to configure each device individually.
- **No always-on Mac or extra servers.** Apple Find runs directly in Home Assistant Core without a separate anisette server, MQTT bridge, or background script to manage.
- **Native Apple push notifications.** Apple Find receives shared locations and device update notifications through APNs, so updates can arrive between scheduled checks.
- **Automatic Bluetooth proxy support.** Apple Find uses your existing Home Assistant Bluetooth adapters and proxies without extra configuration. With good coverage, it can detect an AirTag or compatible accessory arriving home within seconds.
- **On-demand location refresh.** Request a fresh location with the **Refresh data** button and set a separate polling interval for each device or shared contact.
- **Years of location history.** With enough storage, the optional SQLite archive can keep years of location data for route playback and analysis without extending retention for the rest of Home Assistant's Recorder database.

## Screenshots

These screenshots use fictional contacts, devices, and locations around Central Park.

### Contacts and devices

![Apple Find integration page with separate Contacts and Devices groups](docs/images/apple-find-integration.webp)

### Map

![Home Assistant map showing the latest locations of fictional contacts and devices](docs/images/apple-find-map.webp)

### Play Sound

![Example iPhone device page with the Play Sound button](docs/images/apple-find-play-sound.webp)

## Status

Verified on Linux/aarch64 on the Home Assistant host:

- Provision an emulated macOS ADI identity and generate anisette headers.
- Obtain Apple validation data for IDS registration.
- Authenticate an Apple Account with trusted-device 2FA and receive both `mmeFMFAppToken` and `searchPartyToken`.
- Register a Linux IDS receiver for Find My and confirm the receiver's courier token and secure location capabilities through Apple's IDS directory.
- Connect to APNs using a signed connect frame and the existing receiver certificate and token. Verify that the IDS directory returns the public device key and signed prekey corresponding to the Linux receiver's local keys.
- Resolve an existing share through the native Find My People service and submit an accepted SearchParty key-distribution request.
- Receive and authenticate a real Find My IDS message for the configured share, then decrypt its P-224 location key. The observed message used NGM validator version 13.
- Fetch and decrypt fresh location reports with that key. The encrypted payload uses seconds since 2001, and the outer gateway timestamp uses Unix milliseconds. The collector uses the encrypted timestamp, verifies report identity, and publishes latitude, longitude, horizontal accuracy and the optional native floor.

The current macOS Find My daemon was observed issuing `SubscribeAndFetch` with the context `com.apple.findmy.findmylocateagent`. Its request obtains the client ID from AuthKit's device UUID and the token from FindMyDevice's APNs public token. The latter is formatted as uppercase hex, verified against the native formatter with synthetic data. The collector uses these representations and the account's native Friends service hostname.

## Components

- `scripts/apple_probe.py` runs GrandSlam and a scoped MobileMe login with an interactive 2FA prompt. It saves session state and removes the password from the saved account.
- `scripts/emulated_anisette.py` obtains a new OTP as needed from the bundled CoreADI emulator. Home Assistant creates a new ADI identity during first sign-in and stores it with the Apple session.
- `scripts/people_bootstrap.py`, `scripts/ids_enroll.py`, `scripts/ids_register.py` and `scripts/ids_receiver.py` implement the IDS delegate, certificate, registration and receipt stages.
- `custom_components/apple_find/backend` implements native People, Devices, and Apple authorization. HA Core owns the collectors. Both use one CoreADI provider and discover contacts and devices for the authorized account.
- `custom_components/apple_find/device_tracker.py` validates normalized location snapshots. When a collector writes new location data, it immediately notifies Home Assistant to refresh the affected trackers. The shared contact list is refreshed every five minutes. A SearchParty hint queues a check of existing shares. Location requests back off on errors.
- The command-line probes in `scripts` can still be used independently for development.

The emulation and native protocol probes reference the [Zerotistic protocol analysis](https://zerotistic.blog/posts/find-my-people-linux/), [pypush](https://github.com/JJTech0130/pypush), [rustpush](https://github.com/stek29/rustpush) and [os-findmy-e](https://github.com/sacca97/os-findmy-e). See [bundled assets and sources](custom_components/apple_find/assets/README.md).

Apple Find's original code and documentation are available under the [MIT License](LICENSE). Bundled third-party code, binaries, certificates, and artwork remain subject to their respective terms. See the [bundled asset notes](custom_components/apple_find/assets/README.md) for source and license information.

## Location updates and battery use

Each device and shared contact has a **Polling interval** number and a **Refresh data** button. The interval defaults to 600 seconds and accepts 20 to 86,400 seconds. Existing manual contact intervals are retained within these limits. The **Me** tracker and its controls follow the device selected by Apple for location sharing. Its interval and refresh button operate on that device. AirTags and other Find My accessories use their existing report scan.

- A device's interval also controls active location requests, even with APNs connected. Once the last sample reaches that age, HA reads the latest reports first. If the fix is still overdue, HA uses the same refresh process as the **Refresh data** button, with passive checks every ten seconds through 70 seconds. A button press during an automatic refresh joins the existing request. A cached reply cannot trigger another automatic locate until the interval passes. Short intervals can increase battery use.
- For a Family Sharing device, HA requests a fix for the selected device in a separate `initClient` call. The existing push session continues to receive notifications and read reports. Apple may update other family devices at the same time. When several are due, HA allows up to ten seconds for those fixes to arrive before requesting the remaining devices individually. It never substitutes a shared contact's position for a device fix.
- With a working APNs connection, HA checks every four minutes and handles push notifications between checks. Contact FMIP notifications carry encrypted locations. The first device notification schedules an immediate passive `refreshClient` read. Apple Find batches further hints within three seconds. Home Assistant skips identical tracker states and still records a new sample time when the position stays the same. Apple controls the timing and availability of new samples.
- During a push outage, each target follows its saved interval. A target moving toward the outside edge of Home or a configured work zone switches to at most 60 seconds within one kilometre of the boundary. It returns to its own interval on arrival, retreat, leaving the approach band, or after ten minutes without a fresh approach sample. Choose work zones under **Configure → Work zones**. HA can detect an approach after it receives two usable samples. Friend reads require a previously established Apple identity and a verified share key.
- Passive checks due within three seconds of each other share a request to the same service. Apple can return multiple devices in one account response. HA saves every valid newer position returned, including fixes for other devices. A passive response can cover several pending checks if it includes those devices.
- **Refresh data** requests a fix once for the selected device. If the first reply contains a cached location, HA reads the available device data every 10 seconds through the 70-second mark with `shouldLocate: false`. A device push can trigger an earlier read. For a shared contact, HA requests the position immediately and repeats the shallow query at 12, 30 and 60 seconds as needed. The button finishes when HA receives a position sampled since the press, or reports a timeout after 75 seconds. Simultaneous presses on the same target share the request. A device's battery percentage can update before its location. Apple's observed People reports supply location only.
- Device and contact trackers expose Apple's sample time in `last_seen`. The last valid location remains visible across missed updates and restarts. After the freshness window, the tracker sets `position_stale: true` and keeps the original `last_seen`. Automations that need a recent fix should check the age of `last_seen` before relying on the zone or coordinates.

```mermaid
flowchart TD
    A{APNs connected?} -->|Yes| B[4-minute maintenance check]
    A -->|No| C{Approaching Home or work?}
    C -->|Yes| D[Shorter of 60 seconds and configured interval]
    C -->|No| E[Configured interval]
    B --> F[Group due targets by service]
    D --> F
    E --> F
    F --> G[Read Apple reports]
    H[Contact FMIP] --> I[Decrypt and verify share]
    J[Device FMIP hints] --> K[Coalesce hints and refresh devices]
    K --> G
    L[Refresh data button] --> M[Request target and wait for a fresh fix]
    M --> G
    I --> N[Publish newer position to HA]
    G --> N
    G --> O[Update reported device battery]
    P[Device sample reaches configured interval] --> G
    G --> Q{Device fix still overdue?}
    Q -->|Yes| R[Locate selected device and check for a new fix]
```

## Test

The CI image includes Home Assistant Core and its Bluetooth dependencies. The tests simulate advertisements and require no Bluetooth hardware.

```sh
docker build -f .github/actions/integration-check/Dockerfile -t apple-find-tests:local .
docker run --rm -v "$PWD:/workspace:ro" apple-find-tests:local python -m pytest -q -rs -p no:cacheprovider
```

### Item polling test gate and regression check

- **Triggers and exceptions**:
  - Version PRs run version and formatting checks only (no integration check action).
  - Shallow `release` checks run the default `integration-check` action (`require-item-polling: 'false'`) with the unlocked `docker build` and `pytest` path, without dual-SHA snapshots or performance timing.
  - Regular `Validate integration` runs (`push` ignoring `release/version-update`, `pull_request`, and non-version `workflow_dispatch`) run `node --test .github/scripts/pr.test.cjs .github/scripts/item-polling-workflow.test.cjs`, enable `require-item-polling: 'true'` (locked `linux/amd64` image and required item polling JUnit groups), and run paired CPU timing, evidence collection, and artifact upload in separate workflow steps.
- **Commands**:
  ```sh
  # Offline driver self-check (no Docker required)
  python3 -B scripts/benchmark_item_polling.py self-check

  # Verify JUnit includes required item polling groups (point at an existing pytest.xml)
  python3 -B .github/scripts/check_junit.py path/to/pytest.xml --require-item-polling

  # CI entrypoints (run inside the Validate job with the locked image and snapshots)
  python3 -B .github/scripts/item_polling_ci.py run
  python3 -B .github/scripts/item_polling_ci.py collect
  ```
  `collect` validates and copies allowlisted evidence to `${RUNNER_TEMP}/item-polling-upload/{result.json,regression.json,summary.md}` (`result.json` and `summary.md` are written even on controlled failures; `regression.json` exists only when the driver report passes outer checks). If `collect` fails on missing or corrupt reports, the upload step still runs when `polling` has started and `!cancelled()`, using `if-no-files-found: error`. Low-level `benchmark_item_polling.py regression` runs require `--image-id`, manifest files, and an environment probe JSON supplied by the CI runner.
- **Scenarios and invariants**:

  | Scenario | Verification and counter rules | Timing |
  | --- | --- | --- |
  | `s1` | Cold-round equivalence and four counters `B <= A` (no `from_json_calls=0` rule) | Not timed |
  | `s2` (`M=1`) | Equivalence, four counters `B <= A`, hot `from_json_calls=0`, batch keypair reuse `> 0` | `3 ABBA + 3 BAAB` |
  | `s3a` (`M=1`) | Equivalence, four counters `B <= A`, hot `from_json_calls=0` | `3 ABBA + 3 BAAB` |
  | `s3b` | Equivalence, four counters `B <= A`, hot `from_json_calls=0`, hit rate `>= 95%` (positive denominator) over 0-based `rounds[5:11]` | Not timed |

  Hot-round invariants strictly block candidate `B`. If only observable baseline `A` violates them, the gate records `baseline_invariant_regressed` and still compares `A` and `B`.
- **Same-host comparison and baseline selection**: `A` and `B` run serially in one Job on the same locked image (`--user "$(id -u):$(id -g)"`, read-only source mounts). `.github/scripts/pr.cjs` selects:
  - **Native PR / target refresh**: `A = base`, `B = merge` (actual two-parent `[base, head]` merge commit).
  - **Manual `workflow_dispatch` (no `pr` input)**: `A = first parent`, `B = selected SHA`.
  - **`push` (`before -> after`)**: deleted branches are skipped; normal pushes require `before` to be an ancestor of `B` (missing or non-ancestor `before` blocks). Only newly created branches (`created`) or forced pushes (`forced`) with missing or non-ancestor `before` fall back to the unique default-branch `merge-base` distinct from `B`, or to `B`'s first parent when on the default branch or no unique distinct `merge-base` exists.
  - **Generation transition**: When `A` is legacy `O` (`4e7cd8ce`) or matches its five tracked paths, the gate runs **`A -> B` equivalence/counters first, then `P` (`5fe5c801`) `-> B`**.
- **Decision rules and noise**: Each block compares paired hot-round total CPU sums (`sum(B) / sum(A)`). Same-version drift `> 15%` triggers a refill block in the same direction (up to `MAX_BLOCKS = 8` total). Over the 6 valid balanced blocks (`3 ABBA + 3 BAAB`), compute **inclusive** quantiles (`Q1`, `median`, `Q3`):
  1. First check `(Q3 - Q1) / median <= 10%`; otherwise fail with `INCONCLUSIVE` (`high_relative_iqr`).
  2. Then compare against `T = 1.15` (`scripts/item_polling_policy.json`, `s2_multiplier = 1`): `Q3 <= 1.15` passes, `Q1 > 1.15` fails with `REGRESSION`, and quartiles crossing `1.15` fail with `INCONCLUSIVE` (`quartiles_cross_threshold`). Never relax thresholds automatically.
- **Initial calibration (GitHub Actions `ubuntu-latest`)**: Run `53240918518` (attempt 1, 13/13 Jobs and ZIP SHA-256 verified; `linux/amd64`, Python `3.14.11`, glibc `2.41`; policy `scripts/item_polling_policy.json`, `M = 1`, `T = 1.15`). Calibration runs `3+1` (3 train + 1 holdout) same-version `P/P` Jobs and `3+1` pure-CPU slowdown Jobs (target `25%–35%` added CPU), checking `U = max over same-version Jobs of max(Q3, 1/Q1) <= 1.10` and `L = min over slowdown Jobs of Q1 > 1.20`:

  | Metric / Job | Result |
  | --- | --- |
  | Pre-run `M=1` (Job `164875762769`) | `s2` min `35.336086 ms`, `s3a` min `979.528123 ms` |
  | `s2` (`3+1` `P/P` and `3+1` slowdown) | `U = 1.012987` (`<= 1.10`), `L = 1.281097` (`> 1.20`); 1 drift refill on `slowdown-train-2` |
  | `s3a` (`3+1` `P/P` and `3+1` slowdown) | `U = 1.013113` (`<= 1.10`), `L = 1.291870` (`> 1.20`) |
  | Injected CPU overhead | `28.696%–30.608%` |
  | Counter negative tests (Job `164876578450`) | `slots`, `hash`, `batch` exited `1` with `VERIFICATION_FAILED` / `counter_regression` |
  | Legacy `O -> P` timing (`164875763334`) & memory (`164875763047`) | Passed |
  | Transition Job (`164876578478`) | `O/P` and `P/P` passed (driver `145.53 s`, slowest `O` verify `30.34 s`, benchmark step `223 s`) |
  | Longest gate benchmark step (`noise-held-out`, `164876578622`) | Same-version holdout benchmark step `241 s` (excludes legacy specialty Jobs) |

- **Status codes and evidence**:

  | Status / reason | Meaning |
  | --- | --- |
  | `ENV_UNRECOGNIZED` | Locked environment fingerprint or worker image ID mismatch; exits non-zero before timing |
  | `TIMEOUT` | Worker (`120 s`) or driver (`12 min`) budget exceeded |
  | `WORKER_ERROR` | Worker process/IO error, invalid JSON output, or non-zero worker exit / internal exception (including probe runtime failures) |
  | `VERIFICATION_FAILED` (`counter_regression`) | Counter regression or failed candidate invariant during `verify` |
  | `VERIFICATION_FAILED` (other) | `equivalence_mismatch` or invalid verification evidence (e.g., capacity bounds or missing hook proof) |
  | `INVALID_BASELINE` / `INVALID_CANDIDATE` | Non-positive or invalid CPU sample, or invalid baseline/transition snapshots |
  | `INCONCLUSIVE` | `short_baseline`, `insufficient_balanced_blocks`, `high_relative_iqr`, or `quartiles_cross_threshold` |
  | `REGRESSION` | Paired CPU ratio `Q1 > 1.15` |

  Evidence JSON files are written atomically (`0600`) under a host `0700` report directory; never loosen permissions with `sudo`/`chmod`. CI artifacts (`item-polling-${{ github.run_id }}-${{ github.run_attempt }}`) are retained for **7 days**.
- **Re-calibration**: Any change to the 6 `RECIPE_FILES` (`.github/actions/integration-check/Dockerfile`, `.github/actions/integration-check/build-locked.sh`, `.github/actions/integration-check/environment.py`, `requirements.txt`, `.github/actions/integration-check/requirements-ha.txt`, `.github/actions/integration-check/requirements.lock`), the runtime environment (base digest, Python, glibc, architecture, or installed packages), the benchmark driver (`scripts/benchmark_item_polling.py`), `M`, or policy thresholds/strategy (`scripts/item_polling_policy.json`) requires regenerating the lock as needed, re-running the pre-run, `3+1` same-version and `3+1` slowdown calibration, and independent holdout verification in an authorized environment, then updating `scripts/item_polling_policy.json` after review—never edit policy values by hand to pass.
- **Review boundary and blind spots**: `s1` and `s3b` do not time CPU regressions; later `s2` rounds carry heavier reports so early local regressions can be diluted; fixed CPU-injection results apply only to that total workload. Driver, policy, and tests live in the repository and rely on human PR review (no `CODEOWNERS` or branch-protection change is configured or implied).
- **Rollback**: Under PR review, revert `.github/workflows/validate.yml` as a single unit: restore the `validate` Job `timeout-minutes: 15`, restore the Node step to `node --test .github/scripts/pr.test.cjs` (drop `.github/scripts/item-polling-workflow.test.cjs`), remove `require-item-polling: 'true'`, and delete the `polling`, `collect`, and `upload` steps. Do not just toggle the switch off. The composite action (`action.yml`) and `check_junit.py` remain default-off (`require-item-polling: 'false'`), original checks (HACS, hassfest, `pr.test.cjs`, unlocked `docker build`, full `pytest`, 3 required HA tests) and prior evidence stay intact, and `release.yml` is unaffected.

See the [Changesets and release workflow](.changeset/README.md) for versioned changes.

## Home Assistant setup

On Home Assistant 2026.11 or later, open **Settings → Marketplace → Add from link** and enter `https://github.com/tellok/ha-apple-find`. Install **Apple Find** and restart Home Assistant when prompted.

The installation includes the integration code, brand assets, CoreADI emulator and library, Apple trust roots, and enrollment resources. On first sign-in, HA provisions a new ADI identity and stores it in `apple_find/state` under its configuration directory. This directory also holds the Apple session, registration keys, contact share keys, and location snapshots. Preserve it across updates and restores.

When updating an existing installation, Apple Find moves the old `.findmy-people-headless` directory to `apple_find` if the new directory does not exist or is empty. The old path disappears after a successful move. If `apple_find` already contains data, Apple Find uses it and skips the move.

To match Find My sharing emails and phone numbers to names, open **Apple Find → Configure → Fill in names from iCloud Contacts** once shared contacts are available. Each submission uses an [Apple app-specific password](docs/icloud-app-specific-password.md) from the same account for a single match. Apple Find saves the matched names and discards the password. To update the names, open the form again and re-enter the password. Display names are editable in HA, and existing entity IDs are retained.

Use **Settings → Devices & services → Add integration → Apple Find** to sign in with an Apple Account and the six-digit code shown on a trusted device. Sign-in completes when the account session is saved. After setup, background discovery creates trackers as Apple lists devices, including Family Sharing devices. After a new account signs in, Home Assistant collects automatic discovery results for five minutes and posts one summary with the devices found and any setup failures. A device without any valid fix shows as unavailable. After sign-in, Apple Find checks for an existing APNs receiver in the background. If the receiver is missing or Apple rejects the connection, Apple Find attempts to activate a new receiver once. The summary includes the outcome of background friend registration. Device tracking continues while friend registration runs. To retry, open **Apple Find → Configure → Register to see friends’ locations** and select **Retry registration**. The dialog shows the result when the retry completes. If the sign-in session has expired, use **Reconfigure** to sign in again. Successful friend registration enables discovery of contacts who share their location with this Apple account. Each discovered contact gets a tracker. The Me tracker follows the device selected in Find My to share your location. Apple may supply only a sharing email address or phone number, which becomes the initial entity name. A contact can appear as unavailable until Apple provides the first valid location. Existing manually configured contacts keep their entities. For an expired session, open the reauthentication flow from **Repairs** when HA posts a notification. **Reconfigure** opens the same login form. Login passwords are excluded from saved state.

To locate your own AirTags and compatible Apple Find My accessories, open **Apple Find → Configure → Add AirTag and Find My accessories** after signing in. Select an iPhone on the same Apple Account with iCloud Keychain enabled, then enter that iPhone’s screen-lock passcode in the Home Assistant form. Apple may ask you to confirm your Apple Account again first. Apple Find uses the screen-lock passcode during authorization and keeps only the accessory data needed to locate the tags. Home Assistant adds the trackers under **Items**, displays available accessory attributes, and checks for Find My network reports in batches. You can reopen the configuration to read the item list again.

Open a tracked device in **Apple Find → Devices** to use its **Play Sound** button. The button appears when Apple advertises the sound capability. Home Assistant checks the device's current Apple identifier and sends the native command when the button is pressed.

The device page also shows a **Battery** sensor when Apple reports its charge level. When a location report includes a valid altitude, the `device_tracker` entity exposes `altitude` and `vertical_accuracy` in meters.

### Bluetooth at home for Find My items

Apple Find automatically listens for your authorized items through Home Assistant's existing Bluetooth adapters and proxies. You don't need to enter a MAC address, pair the tag again, or install another integration. Apple Find uses passive observations and keeps checking Apple's network for reports. Without a working receiver, items continue to use cloud locations.

Apple Find assumes that all Bluetooth adapters and proxies registered with Home Assistant are at home. The first matching advertisement from any receiver can place an item in `zone.home` before Apple reports the move. If a proxy is installed at another property, items detected there may appear at home.

For items, `last_seen` is the observation time of the displayed state. Check `location_source` to see whether it came from `bluetooth` or `cloud`. The individual timestamps remain available as `bluetooth_last_seen` and `cloud_last_seen`. A Bluetooth sighting also supplies `bluetooth_rssi` and a zone, without adding a GPS point to your history.

When a tag goes quiet, the tracker keeps its last confirmed home state and timestamp until a newer location arrives. An older cloud report cannot override that sighting. Use the age of `last_seen` to decide how fresh a location needs to be for each automation. For departure automations, check for a fresh cloud report outside Home. Reception depends on the tag, nearby Apple devices, and radio coverage. A receiver at home cannot confirm arrival at another location.

## Troubleshooting and logs

In **Settings → Devices & services → Apple Find**, open the integration's menu and select **Enable debug logging**. Reproduce the problem, then select **Disable debug logging** to download the log. For missing or stale locations, leave it enabled for at least five minutes so the log can include a contact discovery cycle.

For a recording of the menu actions and instructions for sharing a redacted log, see the [illustrated debug logging guide](docx/debug-logging.md).

The following DEBUG messages trace a contact update from the push receiver to the HA tracker.

| Event | What to check |
| --- | --- |
| `apns_filter` | `topics` lists the topics sent to the courier. `ids_service_topics` lists the subservices configured for IDS registration. `sent` reports that the client wrote the filter to the connection. |
| `apns_notification` | Compare `topic_hash` with the topic filter. `topic` also identifies known native Find My topics when their hashes arrive outside the configured filter. The entry includes UTC receipt time, filter membership, payload size and format, and the IDS command when available. `ids_reply` matched a pending request. `searchparty` has a corresponding `searchparty_hint` at the same receive time. `key_delivery_queued` awaits verification, which logs the verified delivery topic. |
| `searchparty_hint` | A SearchParty push arrived at `received_at` (UTC). `payload_bytes` gives the notification size. `newly_requested` counts contact checks added and `already_pending` counts those already queued. |
| `people_poll` | A batched check finished. The entry records the target count, elapsed time and whether the collector is waiting for a share key. |
| `fetch_location`, `distribute_keys`, and `snapshot` | Check the request mode, intent, duration, and HTTP and gateway status codes. In the snapshot result, `updated` means a newer report was written, `already_current` means the stored timestamp was at least as recent, and `no_fresh_supported_report` means no returned report passed validation. `report_age_seconds` gives the age of the selected report. |
| `Apple Find contact trackers refreshed` | HA read the snapshots. The counts show how many positions changed and how many snapshots were missing or rejected. |

For device updates, `device_poll` records the number of targets, Apple response rows, newer timestamps, whether active location was requested, and how many push hints triggered the read. `readback` identifies follow-up checks and `other_reports_changed` counts new samples for devices outside the requested group. `family_locate` marks a separate Family Sharing request. `family_reports_changed` counts new family device samples, including those received on later reads. The subsequent HA device snapshot log shows how many positions passed validation.

To keep a particular level across restarts, use Home Assistant's [Logger integration](https://www.home-assistant.io/integrations/logger/) in `configuration.yaml`. Merge this into your existing `logger:` section if you have one:

```yaml
logger:
  logs:
    custom_components.apple_find: debug
```

You can also change the same logger at runtime with the `logger.set_level` action. INFO covers startup, successful authorization, and connection recovery. WARNING identifies failures such as a disconnected push receiver or a rate-limited query, with the retry delay where available. An unexpected runtime exit after startup is logged at ERROR with the failing integration function and line when available.

When reporting an issue, include your Home Assistant and Apple Find versions, the approximate time of the problem, and the lines from `custom_components.apple_find` and its submodules. Apple Find logs counts, status codes, and retry times. Review the download before sharing because it may contain messages from other Home Assistant integrations. Never attach your Apple Find state directory or Home Assistant backups.

## Migrating older installations

Starting with 0.6.0, the Home Assistant domain is `apple_find`. Existing installations must migrate their registries before starting Home Assistant with the new release. The script also migrates the Marketplace record so it can recognize the new domain, and handles older deployments that still use the separate native Devices integration.

1. Stop Home Assistant Core and any standalone Apple Find collectors.
2. From this repository, run `python3 scripts/migrate_ha_registry.py /config /config/private-migration-backup` against the HA configuration directory to preview the migration. Run it again with `--apply` to write the changes and save the original registries to a new backup directory.
3. Extract `apple_find.zip` from the release into `/config/custom_components/apple_find`. Move the old `apple_findmy_people` and, if present, `apple_findmy_native_devices` code directories outside `custom_components`, then start Core. If you use Marketplace, refresh the repository and install the same release there to record the installed version.

The migration preserves config entry IDs, entity IDs, device IDs, and Apple session state. Keep the backup until you verify the installation. To roll back, stop Core, run the script with `--restore`, and reinstall the previous integration code before starting Core.

## FAQ

### Why can I only see the last few days of location history?

Home Assistant's Recorder stores Apple Find tracker history, including the coordinates used by Location History Card. By default, Recorder keeps 10 days of detailed history and automatically purges older records. If your Home Assistant installation sets a shorter retention period, you'll see fewer days.

To keep location history for longer, set `purge_keep_days` in Home Assistant's `configuration.yaml`. This example keeps 30 days. If you already have a `recorder:` section, add or update the setting there.

```yaml
recorder:
  purge_keep_days: 30
```

Restart Home Assistant to apply the change. Choose a retention period that fits your available storage. The setting applies to all entities recorded by Recorder, and increasing it cannot recover history that has already been purged. See the [official Home Assistant Recorder configuration documentation](https://www.home-assistant.io/integrations/recorder/#customizing-the-recorder-configuration).

Apple Find publishes tracker updates for Home Assistant Recorder by default. To also keep an independent SQLite archive, open **Settings → Devices & services → Apple Find → Configure → Independent location archive**, turn on **Enable local SQLite archive**, and save a valid retention in days. The form suggests 30 days and accepts any positive whole number of days. Longer retention can accumulate enough location data to exhaust available storage. Apple Find saves validated GPS fixes in `apple_find/state/location-history.sqlite3`, keyed by tracker and Apple's report time. Shortening the retention removes older archived fixes. Turning off the archive stops reads and writes and preserves the file. Recorder has its own retention settings. The archive contains precise locations, so keep it private.

Home Assistant configuration backups include this archive. Apple Find flushes queued fixes before the backup and pauses writes while Home Assistant copies the files. Select Home Assistant settings when restoring the archive.

If the archive database fails, Apple Find logs a warning and disables archive reads and writes until Home Assistant restarts. Live trackers continue to update normally, including updates recorded by Recorder.

[Location History Card](https://github.com/tellok/ha-location-history-card) can fill older portions of a selected range from this archive through Apple Find's authenticated Home Assistant API. The archive starts collecting new fixes after you enable it. Older Recorder data and CSV exports require a separate migration.
