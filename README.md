# Switch2SD-Exfat-installer

Experimental safety-hardening project based on JmpCallPoo's NX2 Local Updater AIO v1.0.1 (GPL-2.0; retain upstream notices and license when importing source).

**Development only. Not approved for installation on a console.**

## Scope

Enable native exFAT support on an already jailbroken Switch 2 running exactly firmware 23.0.1, using the same-version firmware package from local SD storage. No full firmware upgrades or downgrades, external network access, or raw NAND writes are intended.

## Hardening requirements

- Fail closed when the installed firmware, system update metadata, or selected package cannot be verified; require exactly 23.0.1 and matching system update metadata.
- Require the exFAT component and validate its required content before system changes.
- Remove full-update and LAN installation paths and Wi-Fi fallback; bind the standalone server only to loopback.
- Separate read-only diagnostics and validation from mutation; require explicit confirmation before changing system state.
- Reject unexpected pending updates; do not fall back to applying an unidentified downloaded update.
- Propagate receive/apply errors accurately, enforce cancellation, and review timeouts and cleanup.
- Review content allowlisting, battery checks, and update-service failure/recovery limitations.
- Build independently and verify the changes with host-side tests and a reproducible build before any hardware test.

## Repository policy

Import only the upstream installer source and necessary license/attribution, not proprietary firmware, keys, extracted secrets, or prebuilt binaries. Keep those outside Git. Preserve the upstream baseline so changes can be reviewed independently.

No hardware validation or safety guarantee is implied by this repository.
