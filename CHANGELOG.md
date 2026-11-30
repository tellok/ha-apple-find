# ha-apple-find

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
