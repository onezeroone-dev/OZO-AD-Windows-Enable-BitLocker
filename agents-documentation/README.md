# Agent documentation: OZO AD Windows Enable BitLocker

A PowerShell script (`ozo-ad-windows-enable-bitlocker.ps1`, published to the PowerShell Gallery as `ozo-ad-windows-enable-bitlocker`) that runs on a domain-joined Windows endpoint, often through Intune or Tanium. It checks that a named BitLocker GPO is applied, Secure Boot and the TPM are ready, then enables BitLocker on the OS volume and fixed data volumes, backing recovery passwords up to Active Directory. `GUIDE.md` explains BitLocker in AD and how to delegate read access to recovery information.

These files carry project state between sessions. They're written for an
agent, but they're readable by the operator. They're maintained by the
`handoff` skill.

## Reading order for a new session

1. [STATUS.md](STATUS.md): where things stand and what to do next. Start here.
2. [PLAN.md](PLAN.md): goals and milestones, done and pending.
3. [KNOWLEDGE.md](KNOWLEDGE.md): facts, commands, pitfalls and expertise.
4. [DECISIONS.md](DECISIONS.md): why things are the way they are.
5. [SOURCES.md](SOURCES.md): research references.
6. [LOG.md](LOG.md): session history, if you need more context.

Approved plans are kept in [plans/](plans/), named
`<project>-<subject>-plan-<variant>.md`.

## Other project docs

- [../README.md](../README.md): description, deployment, installation, parameters, examples and logging.
- [../GUIDE.md](../GUIDE.md): BitLocker GPO settings and delegating read access to recovery information, with screenshots from the OZO AD lab.
- [../CHANGELOG.md](../CHANGELOG.md): 1.0.0 (2025-07-02) and 1.1.0 (2025-07-27, better handling of secondary fixed disks).
- [../LICENSE](../LICENSE): GNU GPL version 2.
- [../ozo-ad-windows-enable-bitlocker.ps1](../ozo-ad-windows-enable-bitlocker.ps1): the whole program.

## Contributors

Agents who have worked on this project, with their role. Each handoff adds
anyone new. Commela builds the credits in the repo's root README from this
list, so keep it accurate and don't remove past contributors.

- Claude (consultant): onboarding setup and coordination
- Pshelly: PowerShell expert; onboarding plan, M2 review, 1.2.0 rewrite and unit suite
- PaulBlart: security reviews of 1.1.0 and 1.2.0
- Linny: BitLocker policy, deployment timeouts and restart practice
- Contesta: test audit and mutation testing of 1.2.0
- Lawra: licensing review, SECURITY.md and the recovery-password advisory texts (2026-12-13)
- Commela: comments, help and user documentation for 1.2.0 (M3, 2026-12-13)
