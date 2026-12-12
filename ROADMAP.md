# Roadmap

ReadyBoot checks Secure Boot on Windows and Linux. The check is read-only. The fix preview lists the limited changes the tool can offer. ReadyBoot does not enroll keys or change Secure Boot settings in firmware.

## Before recommending changes

- Compare read-only results with Windows and Linux on real UEFI hardware. When access is denied or firmware hides information, report the result as unknown.
- Check the Windows and Tkinter displays so users can see why a fix was offered or withheld.
- Verify that a preview never writes changes and that a restart still needs separate approval in the interactive workflow. Recheck Microsoft's guidance before offering a certificate update.

[Supported checks, limits, and tests](README.md)
