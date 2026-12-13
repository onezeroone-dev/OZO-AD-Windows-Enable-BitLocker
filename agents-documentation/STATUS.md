# Status: resume here

Last handoff: 2026-12-13

**Mid-cycle on 1.2.0, not released. The first lab run is done.** The human
asked the consultant to work independently (D2) and on 2026-12-13 approved
D4-D9 (D12). That day: Pshelly closed Contesta's G2-G6; Contesta's third
audit was green and sound with small gaps
(`reviews/contesta-audit-3-2026-12-13.md`); Pshelly closed H1-H8 and made the
H6 fix (D10). Lawra wrote the exact texts for Commela
(`reviews/lawra-texts-2026-12-13.md`). Then 21 real runs on the AD lab
client (KNOWLEDGE.md "Lab run, 2026-12-13"): D8, D9 and D10 held, PaulBlart's
N1 check was clean (no recovery password in any log), Lawra's rotation steps
work, and L1-L3 were fixed test first (D11). Unit suite **359 passed, 0
failed** on 5.1 (Pshelly's run), PSScriptAnalyzer 0.

## Blocker

None.

## Next steps

1. **Contesta** audits everything since her third audit: the H1-H8 tests and
   the D10 change, and the lab-run changes (D11: 6 state-table rows, N7b,
   N7c, the L3 test, 2 changed import tests, the fake's empty-array
   GetKeyProtectors and "only a second Tpm refused"). Mutate each of L1's two
   conditions (`ozo-ad-windows-enable-bitlocker.ps1` ~:1013) and L3 (~:312).
   Her run is the one reported.
2. **Commela** (M3), with Lawra's texts (texts 1-4; 5 optional), keeping
   what Lawra lists under "Must survive your edits": help block, README
   (title "OZ AD", example without `-SkipSecureBootCheck`,
   `-RetryHardwareTest`, hardware-test exit 1, "no BitLocker module
   commands", `README.md:56` per D11), `SECURITY.md` (new; Lawra's bullets,
   now accepted by the human, D12, so drop the "Proposed" markers), the
   advisory in place of the CHANGELOG placeholder, the CHANGELOG 1.2.0 row
   (L1-L3, D9 message), GUIDE.md delegation section (PaulBlart's second
   review, L2), credits from Contributors (add Lawra). Exact D10 and D11
   texts: LOG.md entries of 2026-12-13. N1 passed, so the "no recovery
   password passes through PowerShell" claim stays unsoftened.
3. **Remaining lab items** (optional before release; the human decides):
   the GUIDE.md delegation right on the DC, gpresult XML for a WMI-filtered
   and an invalid GPO, a real `-Restart` run, TPM+PIN end to end, the
   32-bit relaunch. No checkpoints on lab VMs (the human's rule,
   `claude/labs/ozo-lab-host.md`).
4. Ask the human: `merge-release` (public: tag v1.2.0), and whether to file
   a GitHub security advisory and unlist 1.0.0/1.1.0 on the Gallery. The
   human publishes with OZO-Publish-PowerShell 2.0.0 (JSON already at
   1.2.0); the consultant verifies
   (`~/Git/Orchestrator/claude/knowledge/powershell-gallery-publishing.md`).

## Done but unverified

- D11's tests and the H1-H8 tests aren't audited by Contesta yet.
- Contesta's H4 backup branch (~:1589) is unreachable in the lab (no
  protector survives a failed test); kept, harmless.

## Open questions (for the human to review)

- D10 (a refused retry keeps the hardware-test marker) and D11 (L1: an
  interrupted activation is now finished; L3/L2: no alias prompts or
  What-if lines from module imports). Both came after the D12 approval.
- Optional: GitHub security advisory (CWE-532) and unlisting 1.0.0/1.1.0.
