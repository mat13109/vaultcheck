![Vaultcheck with synthetic logins from the offline self-test](share/sample.png)

# Vaultcheck

Vaultcheck is a Linux desktop app that checks Bitwarden exports for weak, reused and similar passwords. Scans run offline by default. You can opt into a Have I Been Pwned check for a single scan.

[Build and install](#build-and-install) · [Privacy](#privacy) · [Read the report](#read-the-report)

Open **Vaultcheck** from the app launcher or run `vaultcheck`. On Omarchy, press **Super + Space** to open the launcher. Try **Run offline self-test** to see a sample report. **Clear** returns to the start screen.

## Run a scan

1. In the Bitwarden web app, use **Settings → Export → My vault**. Choose plain JSON for the most complete input. CSV also works. A Bitwarden ZIP must contain a single top-level JSON file. The scanner reads it in memory and ignores attachments. It rejects encrypted exports and never asks for a master password.
2. Save the file in a private, unsynced location outside the source tree. Check where your browser actually saved it.
3. Drop the file onto Vaultcheck or use **Choose exports**. Selecting multiple files compares them together. Use one current export per vault to avoid counting the same login across backups. A personal export can exclude shared items. [Bitwarden explains export scope and precautions](https://bitwarden.com/help/export-your-data/).
4. **Review** starts with exposed, reused and weak passwords. Check important accounts first, especially email. Change each password on the service itself and save a unique generated replacement in Bitwarden. Verify the new login before continuing. Vaultcheck never edits accounts or exports.
5. Press **Clear** or quit and promptly delete the plaintext export, including any extra copies. Empty the trash if applicable. Clearing the report leaves your original file untouched. Never share exports in chat.

## Read the report

- Counts refer to login items. Categories overlap. An item number is its position in the export, including other item types, starting at 1. CSV numbering excludes the header. With several files, #2.7 means item 7 in the second selected file.
- **Show item names** displays Bitwarden titles, including email addresses and URLs. Long titles wrap and the display stops at 4,096 characters. **Unnamed item** means the title has no visible text. Turn off **Show item names** to display **Private item** everywhere and search by item number only.
- **••••** masks text in a title that matches a current password or an old password from the scan. **Reveal name** shows that one title, which may expose password text on screen. **Hide name**, Esc or switching away from the window masks it again. Search uses the masked version.
- **Recycle Bin** and its subfolders are excluded before all checks, including history, reuse and online lookups. The count shows skipped logins. Any whole folder name matching “Recycle Bin” in a slash-separated Bitwarden path qualifies, ignoring case and surrounding spaces. “Recycle Bin backups” stays in scope. JSON and ZIP use the exported folder list and item folder IDs. CSV uses the folder column. Vaultcheck cannot detect a folder if the export omits that information.
- **Settle** hides that login and password from Review, Reused, Similar, Weak and Exposed. **Settled** shows matching logins in the current scan. Use **Restore** there or in **All** to undo a choice. Settled logins still count toward totals, reuse groups and optional breach checks. Other accounts sharing the password stay visible. A new password gets a fresh review. New findings for an unchanged password remain visible in Settled and All.
- **Clear** closes the report and keeps saved choices. JSON and ZIP identify a login by its Bitwarden ID when available. Without an ID, including in CSV, the folder, name, username and login URLs identify it. Editing these fields can bring it back. Identical copies of the same login and password share a choice. The sample report is always temporary.
- **Reused** groups exact full passwords, including case, whitespace and Unicode differences. Every member of a group needs review.
- **Similar** groups distinct passwords of five or more characters when they share a base or reach 80% RapidFuzz similarity. It normalizes case and Unicode for this step. Groups may include indirect matches. Verify them manually. Variants can be missed.
- **Weak** flags zxcvbn scores below 3, passwords under 8 characters, whitespace, repetitions and some common English and French patterns. **Review** also includes moderate scores, lengths under 15, account-related words and exact matches against any old passwords in the supplied JSON history. The 15-character threshold is a conservative screening rule informed by [NIST's single-factor guidance](https://pages.nist.gov/800-63-4/sp800-63b.html). The app cannot determine whether a service has MFA enabled.
- [zxcvbn](https://pypi.org/project/zxcvbn/) gives a score from 0 to 4. Time ranges assume 10,000 guesses per second and can be very inaccurate. Above 72 characters the report marks the score as partial and hides the time estimate. Full passwords are compared for reuse, history and breach checks.
- **Exposed** appears when you opt into the online check. A match means that password appeared in the dataset. It cannot tell which account leaked. An incomplete check is marked separately. No flags cannot guarantee safety.
- Only current login passwords are evaluated. The scanner skips empty passwords, passkeys without passwords and non-login items. Notes, custom fields, recovery codes, attachments, TOTP seeds and old passwords are outside the strength and breach scans.
- Limits per run are 32 files, 64 MiB per CSV or JSON payload, 20,000 logins, and 4,096 characters per password. Very large scans can be slow. Unreadable or invalid inputs stop the batch.

## Privacy

The scanner runs in a short-lived Python process with core dumps disabled. The desktop portal can identify the window process to open the file chooser and receive drops. Within Vaultcheck, only the scanner reads the selected export. Your file manager may preview plaintext, so avoid sharing your screen while choosing a file. Offline mode applies a Linux seccomp filter that denies new sockets. No report is written. The local window receives item numbers, sanitized titles, findings and scores. Titles may still contain personal information. Turn off **Show item names** to mask them. Desktop file pickers may remember paths. Closing the window does not guarantee erasure from memory, swap, backups or file history.

When a scan contains masked titles, Vaultcheck keeps the export paths in memory until you clear the report. **Reveal name** reopens the relevant export offline and verifies the title at that item number before showing it. The original file must still be available. The revealed text stays out of the report and saved choices.

**Also check Have I Been Pwned online** is off by default and resets after each scan. When enabled the worker makes [padded HTTPS range requests](https://haveibeenpwned.com/API/v3#SearchingPwnedPasswordsByRange) in random order. The service sees the connection IP address and the first five hexadecimal characters of each password’s SHA-1 hash. Identical prefixes are queried only once. Full passwords, full hashes, item names and usernames stay local. The worker compares returned suffixes locally. Three failed requests stop further lookups and the report counts unchecked passwords.

On the first **Settle**, Vaultcheck stores a random key in the desktop keyring and writes a private file named **settled.json** under **~/.local/state/vaultcheck** (or **$XDG_STATE_HOME/vaultcheck**). The file contains a key identifier and HMAC-SHA256 markers for settled login and password pairs. It contains no account names, passwords, export paths or findings. Keep the key and file private. If storage or the keyring is unavailable, the window warns you and changes last only for that scan.

To forget every choice, including entries absent from the current export, close Vaultcheck, delete **settled.json** and remove the **Vaultcheck** entry in your desktop keyring. Uninstalling the app alone keeps this data.

## Shortcuts

| Keys | Action |
| --- | --- |
| Ctrl+O or Space on the start screen | Choose files |
| T | Run the offline sample |
| Ctrl+F | Filter results |
| F1 or ? | Show help |
| Esc | Hide a revealed name, leave search, cancel a scan or clear results |
| Ctrl+Q | Quit |

## Build and install

`vaultcheck --self-test` runs the built-in checks without a display or an export. `bin/test` builds and runs the full synthetic suite locally, including offline network isolation, mocked breach checks, input integrity, malformed files, Unicode, a 1,003-login batch, drag-and-drop, filters and cancellation. A private D-Bus test launches the real window and checks that the file chooser can identify it. The tests never need a vault. The source folder is independent of the installed copy.

The current build targets Linux x86-64 with CPython 3.14. You need Git, CMake, a C++17 compiler, Qt 6 with Quick Controls and SVG support, D-Bus, libseccomp and uv. Saving settled choices across scans requires libsecret’s **secret-tool** and a running Secret Service keyring. The file picker uses the XDG desktop portal. The first dependency install uses the network. The lock file pins both Python wheels by hash. Other Python versions or architectures may require an updated RapidFuzz wheel and hash.

From the directory where you keep source projects, run the following commands.

```sh
git clone https://github.com/mat13109/vaultcheck.git
cd vaultcheck
uv pip install --python /usr/bin/python3 --no-config --only-binary :all: --require-hashes --no-deps --link-mode copy --target build/lib -r requirements.lock
bin/test
cmake --install build --prefix "$HOME/.local"
"$HOME/.local/bin/vaultcheck" --self-test
```

## Uninstall

Close Vaultcheck and run these commands from the repository root. Review the build manifest before removing its listed files. This leaves source code and exports alone.

```sh
cat build/install_manifest.txt
xargs -d '\n' -r rm -- < build/install_manifest.txt
update-desktop-database "$HOME/.local/share/applications"
```
