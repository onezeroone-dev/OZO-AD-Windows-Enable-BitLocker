# Delegating read access to BitLocker recovery passwords: lab test (Linny, 2026-12-13)

Answers PaulBlart's "For Linny" in `paulblart-docs-2026-12-13.md` (D1, and the optional D3 check). The human approved the test. GUIDE.md and the script were not changed.

Labels: **Verified** (observed in the lab today), **Inferred** (reasoned or read, not seen).

## Where it ran

- AD lab DC `dc.contoso.com`: Windows Server 2025 Standard Evaluation, domain and forest functional level Windows2016. Client `WIN-4AEOJJVTM8K` in `OU=BitLocker Test,OU=Workstations,DC=contoso,DC=com`, with the six `msFVE-RecoveryInformation` objects from Pshelly's lab run earlier today.
- Test objects: group `OZO Test BitLocker Recovery Readers` (`OZOTestBLReaders`, global security, `CN=Users`) and non-admin user `ozotest-blreader`, its only member. **Both deleted at the end**, with every ACE and audit entry made for them (checked: none left).
- Reads were done as the test user with `Get-ADObject -Credential <test user> -Server dc.contoso.com -SearchBase <computer DN> -SearchScope OneLevel -LDAPFilter '(objectClass=msFVE-RecoveryInformation)' -Properties msFVE-RecoveryPassword,msFVE-KeyPackage`, counting objects and non-empty values only. No recovery password was printed or recorded; "readable" below means 6 of 6 values came back, each 55 characters long (48 digits and 7 hyphens).
- The UI was checked with the real ACL editor (`dssec.dll` and `aclui.dll`, the same editor ADUC opens) on the client's console as `CONTOSO\Administrator`, and with the existing wizard screenshot `BitLocker-Delegation-05.png`.
- No checkpoints were taken (the human's rule).

## Schema facts (Verified)

| Name | searchFlags | schemaIDGUID |
|---|---|---|
| msFVE-RecoveryInformation (class) | | `ea715d30-8f53-40d0-bd1e-6109186d782c` |
| msFVE-RecoveryPassword | 664 (includes 128, confidential) | `43061ac1-c8ad-4ccc-b785-2bfac20fc60a` |
| msFVE-KeyPackage | 664 (includes 128, confidential) | `1fd55ea8-88a7-47dc-8129-0daa97186a54` |
| msFVE-RecoveryGuid | 27 (not confidential) | `f76909bc-e678-47a0-b0b3-f86a0044c06d` |

Neither confidential attribute has a property set (`attributeSecurityGUID` empty).

## Results: what the test user could read (Verified)

All ACEs on the OU, for the group, inherited by descendant msFVE-RecoveryInformation objects only.

| Rights granted | Objects visible | Recovery password | Key package |
|---|---|---|---|
| Nothing (baseline) | 0 of 6 | no | no |
| _Read_ (the wizard's step 6) | 6 | **no** | no |
| _Read_ + _Read All Properties_ | 6 | **no** | no |
| _Read_ + control access on msFVE-RecoveryPassword | 6 | **yes** | no |
| _Read_ + all extended rights (control access, no object type) | 6 | yes | yes |
| _Full Control_ alone (the wizard's other choice) | 6 | yes | yes |

- **_Read_ alone is not enough.** The group sees the recovery objects (date, password ID) but not the password. _Read All Properties_ adds nothing: _Read_ already includes it (dsacls merged the two into one ACE).
- **The minimum is _Read_ plus the _Control Access_ right on the msFVE-RecoveryPassword attribute.** It reveals the password and nothing else confidential: the key package stays hidden.
- _All extended rights_ on these objects also works, but reveals msFVE-KeyPackage too (the key package is only needed by `repair-bde` for a damaged disk). _Full Control_ isn't needed, and it also lets the group delete recovery information and change its permissions.

## What the UI can and can't do (Verified)

- **Delegation of Control Wizard**, _Permissions_ page for msFVE-RecoveryInformation objects, _General_: _Full Control_, _Read_, _Write_, _Read All Properties_, _Write All Properties_ (screenshot 05). There is no extended-rights choice. _Property-specific_ offers only Read and Write per attribute (**Inferred** from the editor below; not opened), and Read is already in _Read_. **So the wizard can't grant the minimum; its only working choice is _Full Control_.**
- **ACL editor** (_Advanced Security Settings for <OU>_ > _Permissions_, entry with _Applies to: Descendant msFVE-RecoveryInformation objects_): the _Permissions_ list is _Full control_, _List contents_, _Read all properties_, _Write all properties_, _Delete_, _Read permissions_, _Modify permissions_, _Modify owner_, _All validated writes_. **No _All extended rights_ checkbox**, even while an all-extended-rights ACE was present, and the _Properties_ list has only _Read <attribute>_ and _Write <attribute>_ boxes. The group's ACEs show as one merged entry, Access _Special_. So the ACL editor can't grant the control-access right either.
- Opening that entry and pressing _OK_ with no change left _Apply_ greyed out: the editor didn't rewrite the ACL.
- Microsoft's KB on confidential attributes says the same of the Windows Server 2003 UI, and says dsacls can't write an object-specific control-access ACE. **That last part is out of date:** dsacls on Server 2025 wrote exactly that ACE (below).

## The commands (Verified)

Run as a domain admin (or someone allowed to change the OU's permissions), in an elevated prompt on a DC or a computer with the AD DS tools. Replace the OU and the group.

**dsacls, both rights in one command** (what the wizard's step 6 should have done):

```cmd
dsacls "OU=Workstations,DC=contoso,DC=com" /I:S /G "CONTOSO\BitLocker Recovery Readers:GR;;msFVE-RecoveryInformation" "CONTOSO\BitLocker Recovery Readers:CA;msFVE-RecoveryPassword;msFVE-RecoveryInformation"
```

**dsacls, only the missing right** (after the wizard's _Read_):

```cmd
dsacls "OU=Workstations,DC=contoso,DC=com" /I:S /G "CONTOSO\BitLocker Recovery Readers:CA;msFVE-RecoveryPassword;msFVE-RecoveryInformation"
```

- `/I:S` = subobjects only; `GR` = generic read; `CA;msFVE-RecoveryPassword;msFVE-RecoveryInformation` = control access, object type the attribute, inherited by that class. dsacls then lists the ACE as `SPECIAL ACCESS for msFVE-RecoveryPassword` / `CONTROL ACCESS`.
- To undo: `dsacls "<OU>" /I:S /R "CONTOSO\BitLocker Recovery Readers"` (removes all of that group's ACEs on the OU).

**PowerShell equivalent** (ActiveDirectory module; writes the same two ACEs, checked with `Get-Acl`; not re-tested with a reader):

```powershell
$ou    = 'OU=Workstations,DC=contoso,DC=com'
$group = [System.Security.Principal.NTAccount]'CONTOSO\BitLocker Recovery Readers'
$class = [guid]'ea715d30-8f53-40d0-bd1e-6109186d782c'   # msFVE-RecoveryInformation
$attr  = [guid]'43061ac1-c8ad-4ccc-b785-2bfac20fc60a'   # msFVE-RecoveryPassword
$acl = Get-Acl -Path "AD:$ou"
$acl.AddAccessRule([System.DirectoryServices.ActiveDirectoryAccessRule]::new($group, 'GenericRead', 'Allow', 'Descendents', $class))
$acl.AddAccessRule([System.DirectoryServices.ActiveDirectoryAccessRule]::new($group, 'ExtendedRight', 'Allow', $attr, 'Descendents', $class))
Set-Acl -Path "AD:$ou" -AclObject $acl
```

- Pitfall seen: when the group also had _All extended rights_ on the same objects, a `Get-Acl | Set-Acl` round trip silently dropped the attribute-specific ACE, because it was redundant. With only the two ACEs above, it survives the round trip.

## Auditing (Verified unless marked)

- **Subcategory:** _Audit Directory Service Access_ (auditpol shows it as `Directory Service Access` under `DS Access`). Group Policy path (**Inferred**, standard path, not opened in the lab): _Computer Configuration_ > _Policies_ > _Windows Settings_ > _Security Settings_ > _Advanced Audit Policy Configuration_ > _Audit Policies_ > _DS Access_ > _Audit Directory Service Access_.
- On the lab DC it was already _Success_, from Windows' own default: no GPO sets it (the Default Domain Controllers Policy has no `audit.csv`).
- By default nothing audits reads under the OU (only two inherited write-audit entries for Everyone on OUs). **A SACL is needed.**
- **The SACL that works best:** on the OU, _Success_, _Applies to: Descendant msFVE-RecoveryInformation objects_, Read Property on msFVE-RecoveryPassword only. Result: **0 events** for a read that doesn't ask for the password, **one 4662 per recovery password read** (6 objects, 6 events), also with `-Properties *`.
- A broader SACL (_Read all properties_ on the same objects) also logs the password reads, but every read of the recovery objects too (12 events for the same 6-object read).
- **The event:** 4662, "An operation was performed on an object", in the Security log of the DC that answered the read. Subject = the reader. Object Type `%{ea715d30-8f53-40d0-bd1e-6109186d782c}` (msFVE-RecoveryInformation). Object Name = the recovery object's **objectGUID** (not its name; resolve it with `Get-ADObject -Identity <GUID>`). Accesses `Read Property`, Access Mask `0x10`, Properties containing `{43061ac1-c8ad-4ccc-b785-2bfac20fc60a}` (msFVE-RecoveryPassword). It doesn't log _Control Access_.
- The audit entry was set with PowerShell (`ActiveDirectoryAuditRule(<principal>, ReadProperty, Success, <attr GUID>, Descendents, <class GUID>)`). The ACL editor's _Auditing_ tab showed it as an entry with _Applies to: Descendant msFVE-RecoveryInformation objects_. The checkbox is under _Properties_, labelled _Read msFVE-RecoveryPassword_ (**Inferred** from the visible "Read <attribute>" labels; the long list couldn't be scrolled to it from a scheduled task).
- dsacls can't write audit entries; use the ACL editor or PowerShell.
- Event 4662 is logged only on the DC that served the read, so collect it from every DC.

## The published screenshot's protector (D3) (Verified)

The client no longer has protector `CD174172-BF39-41CE-8B2F-4EFE7BA694CA`: the lab was rebuilt on 2026-12-13. Its only recovery-password protectors are `B617FBE7-...` (C:) and `63E95679-...` (E:), and no recovery object with that ID exists in the domain. **The published password is dead; no rotation was needed or done.** Redacting the image is still worth doing, for consistency (PaulBlart's D3).

## Replacement text for GUIDE.md (for Commela)

Steps 1 to 5 stay as they are. Replace step 6, the paragraph after _Finish_, and the audit paragraph with the following. (UI names are as Windows shows them; the dsacls lines are the tested ones.)

> 1. Check _Read_ and click _Next_. This lets the group see each computer's recovery entries (date and password ID), but not the recovery passwords themselves.
>
>     (screenshot 05 as now)
>
> 1. Click _Finish_.
> 1. Let the group read the recovery passwords. The password is kept in a confidential attribute, which also needs the _Control Access_ right on that attribute. Neither the wizard nor the _Security_ tab can grant it (only as part of _Full Control_), so use `dsacls`. In an elevated Command Prompt on a domain controller, or a computer with the Active Directory tools, run (with your OU and group):
>
>     ```cmd
>     dsacls "OU=Workstations,DC=contoso,DC=com" /I:S /G "CONTOSO\BitLocker Recovery Readers:CA;msFVE-RecoveryPassword;msFVE-RecoveryInformation"
>     ```
>
> To delegate both rights at once without the wizard, run instead:
>
> ```cmd
> dsacls "OU=Workstations,DC=contoso,DC=com" /I:S /G "CONTOSO\BitLocker Recovery Readers:GR;;msFVE-RecoveryInformation" "CONTOSO\BitLocker Recovery Readers:CA;msFVE-RecoveryPassword;msFVE-RecoveryInformation"
> ```
>
> These two rights let the group read recovery passwords and nothing more. Don't grant _Full Control_ or add the group to _Domain Admins_ to make the passwords appear: both allow far more, including deleting recovery information. If the group also needs BitLocker key packages (used by `repair-bde` to recover data from a damaged disk), repeat the command with `msFVE-KeyPackage` in place of `msFVE-RecoveryPassword`. To remove the delegation, run `dsacls "<OU>" /I:S /R "CONTOSO\BitLocker Recovery Readers"`.
>
> To see who reads recovery passwords:
>
> 1. Make sure the domain controllers audit _Directory Service Access_ successes. Windows Server does by default; to keep it on, set it in a GPO linked to the _Domain Controllers_ OU: _Computer Configuration_ > _Policies_ > _Windows Settings_ > _Security Settings_ > _Advanced Audit Policy Configuration_ > _Audit Policies_ > _DS Access_ > _Audit Directory Service Access_, _Success_. Check with `auditpol /get /subcategory:"Directory Service Access"`.
> 1. Add an auditing entry to the OU. In _Active Directory Users and Computers_, turn on _View_ > _Advanced Features_, open the OU's _Properties_ > _Security_ > _Advanced_ > _Auditing_ and click _Add_. Select _Everyone_ as the principal (so reads by administrators are logged too), set _Type_ to _Success_ and _Applies to_ to _Descendant msFVE-RecoveryInformation objects_, check _Read msFVE-RecoveryPassword_ under _Properties_, and click _OK_.
>
> Each read of a recovery password is then logged as event 4662 in the Security log of the domain controller that answered it, so collect the log from every domain controller. The event names the reader, and its _Properties_ field contains `{43061ac1-c8ad-4ccc-b785-2bfac20fc60a}` (msFVE-RecoveryPassword). Its _Object Name_ is the recovery entry's GUID: `Get-ADObject -Identity <GUID>` shows which computer it belongs to.

Notes for Commela:

- The _Everyone_ principal is my suggestion (the current text audits only the group's reads). With the property-specific entry the volume is low: one event per password read. If the human prefers the group, keep "the group" instead.
- Only "_Read msFVE-RecoveryPassword_" is **Inferred** (label pattern). If the human or a later lab session sees the label on screen, drop this note.
- PaulBlart's D2 (screenshot 02 shows _All Workstations Delegates_) still applies. Lab fact: in the lab, that group has _Full control_ inherited from `OU=Workstations`, so it can already read every recovery password there. A new screenshot set should use a dedicated _BitLocker Recovery Readers_ group.

## Couldn't check

- The ADUC _BitLocker Recovery_ tab as the delegated user (the client has no ADUC; the DC has nobody logged on). **Inferred:** it reads the same attribute, so it behaves like `Get-ADObject`.
- The wizard's _Property-specific_ list and the GPO editor path weren't opened on screen.
- Read-only domain controllers, and older functional levels.

## Sources

- Microsoft Learn, "How to mark an attribute as confidential": https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/mark-attribute-as-confidential (CONTROL_ACCESS needed; its dsacls limitation is out of date on Server 2025).
- Microsoft Learn, "Audit Directory Service Access": https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-directory-service-access
- Microsoft Learn, "4662(S, F) An operation was performed on an object": https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4662
