# Status: resume here

Last handoff: 2026-12-13

**1.2.0 is released on GitHub (v1.2.0, 2026-12-13), not yet on the
Gallery.** PR #3 squash-merged (`63b100e`), `development` rebuilt from
`main`: https://github.com/onezeroone-dev/OZO-AD-Windows-Enable-BitLocker/releases/tag/v1.2.0
Before it, on 2026-12-13: Contesta's fourth audit (green and sound, 359) and
confirming run **green and sound, 370/370**, PSScriptAnalyzer 0, mutants
killed (`reviews/contesta-confirm-2026-12-13.md`); Pshelly closed J1/J3/J4
and aligned the HelpMessage strings (S12); Commela's M3 docs pass with
Lawra's texts; Lawra's confirmation and PaulBlart's docs look (nothing
critical, high or medium); Linny's lab test of delegation (Read plus
Control Access on `msFVE-RecoveryPassword` via `dsacls`; auditing with event
4662, SACL for Everyone, the human's choice), written into GUIDE.md; the lab
recovery password redacted in the GUIDE screenshot (the password was already
dead). The human approved the release, D10 and D11 (D13), a GitHub
advisory and unlisting 1.0.0/1.1.0.

## Blocker

None. Publishing waits on the human.

## Next steps

1. **The human publishes** with OZO-Publish-PowerShell 2.0.0 (JSON at
   1.2.0; set `"Publish": true`); the consultant verifies both ways
   (`~/Git/Orchestrator/claude/knowledge/powershell-gallery-publishing.md`,
   "Scripts").
2. **The human unlists 1.0.0 and 1.1.0** on the Gallery after 1.2.0 is up;
   the consultant checks (`Published` date 1900-01-01, same file).
3. **The GitHub advisory is a private draft:** GHSA-86m5-xp98-45mc
   (CWE-532, severity medium, the consultant's choice; ecosystem "other",
   versions >= 1.0.0, < 1.2.0, patched 1.2.0). The human reviews and
   publishes it (Security tab), ideally after the Gallery publish. Whether
   to request a CVE is the human's call.
4. Optional lab items (the human decides): gpresult XML for a WMI-filtered
   and an invalid GPO, a real `-Restart` run, TPM+PIN end to end, the
   32-bit relaunch, the `msFVE-KeyPackage` dsacls variant, the GPO editor
   path for Audit Directory Service Access, retaking GUIDE screenshots 02/05
   with a dedicated group. No checkpoints on lab VMs. Lab client leftover:
   `C:\Work\OZO-BL-Linny\` (no secrets).

## Done but unverified

- D11's tests and the H1-H8 tests aren't audited by Contesta yet.
- Contesta's H4 backup branch (~:1589) is unreachable in the lab (no
  protector survives a failed test); kept, harmless.

## Open questions (for the human to review)

- The advisory's severity (medium) and whether to request a CVE.
- Contesta's notes J2, J5 and C1 (no action needed).
