# OZO AD Windows Enable BitLocker Guide
All screenshots and examples in this guide were produced in an instance of the [OZO Active Directory Lab](https://onezeroone.dev/active-directory-lab-part-i-introduction/).

## Contents
* [Overview of BitLocker in an Active Directory Environment](#overview-of-bitlocker-in-an-active-directory-environment)
* [Defining BitLocker Settings with Group Policy](#defining-bitlocker-settings-with-group-policy)
* [Delegating Access to BitLocker Recovery Information in Active Directory](#delegating-access-to-bitlocker-recovery-information-in-active-directory)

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

1. Add the dedicated group and click _Next_.

    <img src="BitLocker-Delegation-02.png" width="400" alt="The Users or Groups page of the Delegation of Control Wizard, with the group All Workstations Delegates selected.">

1. Select _Create a custom task to delegate_ and click _Next_.

    <img src="BitLocker-Delegation-03.png" width="400" alt="The Tasks to Delegate page of the Delegation of Control Wizard, with Create a custom task to delegate selected.">

1. Select _Only the following objects in the folder_, check _msFVE-RecoveryInformation objects_, and click _Next_.

    <img src="BitLocker-Delegation-04.png" width="400" alt="The Active Directory Object Type page of the Delegation of Control Wizard, with Only the following objects in the folder selected and msFVE-RecoveryInformation objects checked.">

1. Check _Read_ and click _Next_.

    <img src="BitLocker-Delegation-05.png" width="400" alt="The Permissions page of the Delegation of Control Wizard, with General permissions shown and Read checked.">

1. Click _Finish_.

The recovery password is kept in a confidential attribute, which may need more than _Read_ before members of the group can see it. If they still can't see recovery passwords, don't grant _Full Control_ or add the group to _Domain Admins_ to make the passwords appear: both allow far more, including deleting recovery information.

To see who reads recovery passwords, turn on _Audit Directory Service Access_ and add an auditing entry for the group's reads of msFVE-RecoveryInformation objects on the OU; reads are logged as event 4662 on the domain controllers.
