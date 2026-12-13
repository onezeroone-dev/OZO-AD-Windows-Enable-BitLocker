# OZO AD Windows Enable BitLocker Guide
All screenshots and examples in this guide were produced in an instance of the [OZO Active Directory Lab](https://onezeroone.dev/active-directory-lab-part-i-introduction/).

## Contents
* [Overview of BitLocker in an Active Directory Environment](#overview-of-bitlocker-in-an-active-directory-environment)
* [Defining BitLocker Settings with Group Policy](#defining-bitlocker-settings-with-group-policy)
* [Delegating Access to BitLocker Recovery Information in Active Directory](#delegating-access-to-bitlocker-recovery-information-in-active-directory)
    * [Auditing Who Reads Recovery Passwords](#auditing-who-reads-recovery-passwords)

## Overview of BitLocker in an Active Directory Environment
To use BitLocker in a Microsoft Windows Active Directory environment:

* BitLocker settings are configured using Group Policy.
* BitLocker recovery information can be backed up to the corresponding computer object to aid with recovery operations and meet compliance requirements.

## Defining BitLocker Settings with Group Policy
BitLocker settings are found in Group Policy Management Editor by navigating to _Computer Configuration > Policies > Administrative Templates > Windows Components > BitLocker Drive Encryption_:

<img src="BitLocker-GPME.png" width="800" alt="Group Policy Management Editor with Computer Configuration, Policies, Administrative Templates, Windows Components, BitLocker Drive Encryption selected. The right pane lists the Fixed Data Drives, Operating System Drives and Removable Data Drives folders, then the BitLocker settings; Store BitLocker recovery information in Active Directory Domain Services and the three Choose drive encryption method and cipher strength settings are Enabled, and the rest are Not configured.">

See Microsoft's [Configure BitLocker](https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/configure?tabs=common) article for guidance on configuring BitLocker. Among other settings, you can define the encryption type and ensure that recovery information is stored on the corresponding Active Directory computer object before encrypting. For example, the Group Policy results below show a GPO named _All Workstations Settings_ that uses XTS-AES 256-bit encryption for every drive type, and, for operating system and fixed data drives, saves recovery passwords and key packages to Active Directory Domain Services (AD DS) and doesn't enable BitLocker until that recovery information is stored there:

<img src="BitLocker-Settings-GPResults.jpeg" width="800" alt="Group Policy results report for the computer CONTOSO\client, showing the BitLocker Drive Encryption settings applied by the winning GPO All Workstations Settings. The encryption method is XTS-AES 256-bit for operating system, fixed data and removable data drives. Store BitLocker recovery information in AD DS is enabled with Require BitLocker backup to AD DS. For operating system and fixed data drives, recovery is enabled with a 48-digit recovery password and a 256-bit recovery key allowed, recovery information is saved to AD DS, and BitLocker isn't enabled until that information is stored in AD DS.">

## Delegating Access to BitLocker Recovery Information in Active Directory
BitLocker recovery information is stored in the corresponding AD computer object on the _BitLocker Recovery_ tab:

<img src="BitLocker-Computer-Object-Recovery-Information.png" width="400" alt="The BitLocker Recovery tab of a computer object's Properties in Active Directory Users and Computers. It lists one recovery password by date added and password ID, and the Details box shows the recovery password, redacted here, then the computer name, the date and the password ID.">

The _tab_ will appear for all _Active Directory Users and Computers_ users, however the _information on this tab_ will appear, by default, only for the members of the _Domain Admins_ group. You can delegate read access to this information to other users and groups to enable them to perform recovery operations.

Whoever can read this information can unlock every encrypted disk in the organisational unit (OU), so delegate it to a dedicated group (for example _BitLocker Recovery Readers_), never to individual users, and keep the group small.

To perform the delegation:

1. Open _Active Directory Users and Computers_.
1. Locate and right-click the OU containing computer objects and select _Delegate Control..._

    <img src="BitLocker-Delegation-01.png" width="400" alt="Active Directory Users and Computers with the shortcut menu of the Workstations OU open and Delegate Control selected.">

1. Add the dedicated group and click _Next_. The screenshot shows the lab's general-purpose _All Workstations Delegates_ group, which already has wider rights there; use a dedicated group such as _BitLocker Recovery Readers_ instead.

    <img src="BitLocker-Delegation-02.png" width="400" alt="The Users or Groups page of the Delegation of Control Wizard, with the group All Workstations Delegates selected.">

1. Select _Create a custom task to delegate_ and click _Next_.

    <img src="BitLocker-Delegation-03.png" width="400" alt="The Tasks to Delegate page of the Delegation of Control Wizard, with Create a custom task to delegate selected.">

1. Select _Only the following objects in the folder_, check _msFVE-RecoveryInformation objects_, and click _Next_.

    <img src="BitLocker-Delegation-04.png" width="400" alt="The Active Directory Object Type page of the Delegation of Control Wizard, with Only the following objects in the folder selected and msFVE-RecoveryInformation objects checked.">

1. Check _Read_ and click _Next_. This lets the group see each computer's recovery entries (the date and password ID), but not the recovery passwords themselves.

    <img src="BitLocker-Delegation-05.png" width="400" alt="The Permissions page of the Delegation of Control Wizard, with General permissions shown and Read checked.">

1. Click _Finish_.
1. Let the group read the recovery passwords. The recovery password is kept in a confidential attribute, and reading it also needs the _Control Access_ right on that attribute. Neither the wizard nor the OU's _Security_ settings can grant that right except as part of _Full Control_, so use `dsacls` instead. As a member of _Domain Admins_, or another account allowed to change the OU's permissions, open an elevated Command Prompt on a domain controller or on a computer with the Active Directory Domain Services (AD DS) tools, and run the following with your own OU and group:

    ```cmd
    dsacls "OU=Workstations,DC=contoso,DC=com" /I:S /G "CONTOSO\BitLocker Recovery Readers:CA;msFVE-RecoveryPassword;msFVE-RecoveryInformation"
    ```

    `/I:S` applies the entry only to objects below the OU, and `CA;msFVE-RecoveryPassword;msFVE-RecoveryInformation` grants _Control Access_ on the msFVE-RecoveryPassword attribute of msFVE-RecoveryInformation objects. `dsacls` then lists the new entry as `SPECIAL ACCESS for msFVE-RecoveryPassword` with `CONTROL ACCESS`.

To delegate both rights at once without the wizard, run this single command instead of steps 1 to 8; `GR` grants _Read_:

```cmd
dsacls "OU=Workstations,DC=contoso,DC=com" /I:S /G "CONTOSO\BitLocker Recovery Readers:GR;;msFVE-RecoveryInformation" "CONTOSO\BitLocker Recovery Readers:CA;msFVE-RecoveryPassword;msFVE-RecoveryInformation"
```

_Read_ and this _Control Access_ right are all the group needs to read recovery passwords, and they don't reveal the BitLocker key packages. Don't grant _Full Control_ or add the group to _Domain Admins_ to make the passwords appear: both allow far more, including deleting recovery information and changing who can read it.

If the group also needs the key packages (used by `repair-bde` to recover data from a damaged disk), run the command from step 8 again with `msFVE-KeyPackage` in place of `msFVE-RecoveryPassword`.

To remove the delegation, run the following; it removes every permission the group has on the OU, including any granted for other tasks:

```cmd
dsacls "OU=Workstations,DC=contoso,DC=com" /I:S /R "CONTOSO\BitLocker Recovery Readers"
```

### Auditing Who Reads Recovery Passwords
To log every read of a recovery password, by anyone:

1. Make sure the domain controllers audit _Directory Service Access_ successes. Windows Server does this by default; to keep it on, set it to _Success_ in a GPO linked to the _Domain Controllers_ OU, at _Computer Configuration > Policies > Windows Settings > Security Settings > Advanced Audit Policy Configuration > Audit Policies > DS Access > Audit Directory Service Access_. Check it on each domain controller with:

    ```cmd
    auditpol /get /subcategory:"Directory Service Access"
    ```

1. Add an auditing entry to the OU. In _Active Directory Users and Computers_, turn on _View > Advanced Features_, open the OU's _Properties_, select _Security > Advanced > Auditing_ and click _Add_. Select _Everyone_ as the principal, so that reads by administrators are logged too. Set _Type_ to _Success_ and _Applies to_ to _Descendant msFVE-RecoveryInformation objects_, check the _Read_ box for msFVE-RecoveryPassword under _Properties_, leave every other box clear, and click _OK_.

Each read of a recovery password is then logged once as event 4662 in the Security log of the domain controller that answered it; reads that don't include the password aren't logged. Collect the Security log from every domain controller. The event names the reader in its _Subject_, and its _Properties_ field contains `{43061ac1-c8ad-4ccc-b785-2bfac20fc60a}`, the ID of the msFVE-RecoveryPassword attribute. Its _Object Name_ is the recovery entry's GUID; `Get-ADObject -Identity <GUID>` shows which computer the entry belongs to.
