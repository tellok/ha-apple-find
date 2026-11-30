# Enable, download, and share Apple Find debug logs

To troubleshoot device or shared location updates, you can enable debug logging (DEBUG) for Apple Find.

![Opening the Apple Find menu, enabling debug logging, and then disabling it to download the log](apple-find-debug-log.gif)

1. In Home Assistant, go to **Settings → Devices & services → Integrations → Apple Find**. Open the **⋮** menu in the upper-right corner, next to the help icon.
2. Select **Enable debug logging**.
3. Reproduce the issue and note the time and time zone. If a contact’s location is missing or stale, keep debug logging enabled for at least five minutes to capture a contact discovery cycle.
4. Return to the Apple Find integration page and open the **⋮** menu again.
5. Select **Disable debug logging**. This stops logging and downloads the log file in your browser. If prompted, choose where to save it.
6. In your browser’s downloads, find the `.log` file whose name starts with `home-assistant_apple_find_`. Open a copy in a text editor and keep the timestamps, log levels, module names, and error codes around the failure. Replace account details, contact names, device names, and coordinates with sample values. Remove any passwords, verification codes, tokens, and keys, and review messages from other integrations for sensitive information. Share the redacted excerpt in the relevant GitHub issue along with the time, time zone, and your Home Assistant and Apple Find versions.
