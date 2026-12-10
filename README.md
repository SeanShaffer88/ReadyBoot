# ReadyBoot

Check Secure Boot and review fixes for a limited set of problems.

**On this page:** [Start here](#start-here) · [Guide](#help-and-reference)

## Start here

Run from source with Python. Start with the check and read its result before allowing changes.

ReadyBoot checks whether a PC's Secure Boot configuration is correct and, where it safely can,
fixes it with one click. It works on **Windows** and **Linux** and needs only the Python standard
library.

## Help and reference

<details>
<summary>Usage and troubleshooting</summary>

## What it checks

| Check | Windows | Linux |
| --- | :-: | :-: |
| Booted in UEFI mode (not legacy BIOS/CSM) | ✅ | ✅ |
| Secure Boot enabled | ✅ | ✅ |
| Firmware not in Setup Mode (Platform Key enrolled) | ✅ | ✅ |
| Platform Key, KEK and db present; dbx populated | ✅ | ✅ |
| 2023 Secure Boot certificate update pending / installed | ✅ | – |
| Running with administrator / root rights | ✅ | ✅ |

## What the one-click fix does (and does not do)

ReadyBoot only performs a short, fixed allowlist of changes:

| Fix | When offered | What it runs |
| --- | --- | --- |
| Install the 2023 Secure Boot certificates (Windows) | certificate update pending | sets `HKLM\...\SecureBoot\AvailableUpdates = 0x5944` and starts `\Microsoft\Windows\PI\Secure-Boot-Update` (Microsoft's documented trigger) |
| Restart into firmware setup | Secure Boot is disabled | `shutdown /r /fw /t 0` (Windows) or `systemctl reboot --firmware-setup` (Linux) |

ReadyBoot **never**:

- writes Platform Key / KEK / db / dbx variables or enrolls keys,
- toggles Secure Boot itself (that is a firmware setting, so you flip it in firmware setup),
- changes the boot mode, repartitions disks, or edits the bootloader.

Problems that need those steps (legacy boot mode, Setup Mode, missing keys) are reported with
manual instructions instead. Restarting the PC requires a separate confirmation.

> **Before applying the Windows certificate update, back up your BitLocker recovery keys.**
> The 2011 Secure Boot certificates expire starting June 2026, so the update is time-sensitive.

## Usage

Requires Python 3.9+ and, for fixes, an elevated shell (Administrator on Windows, `sudo` on Linux).

```bash
python -m readyboot check            # read-only check; exit 0 = secure, 1 = action needed, 2 = unknown
python -m readyboot check --json     # machine-readable output
python -m readyboot fix              # dry run: shows what would change
python -m readyboot fix --apply      # asks for confirmation, then applies
python -m readyboot fix --apply --allow-reboot --yes   # unattended; also restarts into firmware setup if needed
python -m readyboot gui              # Tkinter window with "Check" and "Fix Automatically..." buttons
```

Install as a command with `pip install .`, then run `readyboot check`.

## How it works

- `readyboot/probe.py` gathers facts. Linux reads the EFI variables in `/sys/firmware/efi/efivars`.
  Windows runs `Confirm-SecureBootUEFI`, `Get-SecureBootUEFI`, and reads the Secure Boot registry values in PowerShell.
- `readyboot/diagnose.py` turns those facts into findings. It has no side effects.
- `readyboot/fixer.py` holds the allowlist of fixes. A dry run never executes anything, a fix is refused without elevation, and execution stops at the first failed command.
- `readyboot/runner.py` runs commands as argument lists without a shell.

## Limitations

- Secure Boot status depends on the firmware and OS reporting it correctly. Some firmware hides EFI variables from the OS; ReadyBoot reports those as "unknown" rather than guessing.
- The Windows certificate fix only works on Windows builds that include Microsoft's Secure Boot servicing task, and it needs one or more restarts to finish.
- Enabling Secure Boot always happens in firmware setup, so the final step is manual unless you use the restart button.

## License

MIT. See [LICENSE](LICENSE).

</details>

<details>
<summary>Build, tests and automation</summary>

## Development

```bash
python -m unittest discover -s tests -t .
```

The tests use simulated EFI variable files and fake command output, so they run anywhere.
Windows probe output and the Tkinter window still need manual testing on real hardware.

</details>
