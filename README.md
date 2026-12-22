# AD-Delegation-Auditor

Review Active Directory Domain Services permissions in a native WinUI 3 window. PowerShell reads the selected domain controller using the signed-in Windows account. No RSAT module or elevation is required to launch. Access to each object depends on the operator's AD permissions.

**Lab preview.** The portable tests cover review logic and markup. Windows UI behavior and real directory reads and writes need validation in an isolated test domain before production use.

## Start on Windows

Use Windows 11 x64 and PowerShell 7.4 or later. Review the [WinUIShell project](https://github.com/mdgrs-mei/WinUIShell) and its [PowerShell Gallery package](https://www.powershellgallery.com/packages/WinUIShell/0.16.0) first. WinUIShell runs a separate local executable. Use an approved package source. Run these commands from the extracted project directory in PowerShell 7.

```powershell
Install-PSResource -Name WinUIShell -Version 0.16.0 -Scope CurrentUser -Repository PSGallery
Import-Module WinUIShell -RequiredVersion 0.16.0
Install-WUIServer -Scope CurrentUser -Repository PSGallery
pwsh -NoProfile -STA -File .\Start.ps1
```

The launcher does not install dependencies. Choose **Try sample** to explore three synthetic entries without contacting AD. Select an entry to view its raw rights, SID, GUIDs and scope. Use Filter to search any field across the full result set. Pages show 40 rows.

## Review and recheck

1. Enter a writable DC's own DNS hostname and choose **Scan domain**. Review the account and domain shown at the top. Check **Scan notes** for failures, protected or empty lists and unresolved trustees. Cancellation takes effect between reads. Objects hidden from this account might never appear.
2. Choose **Export CSV** to save the original baseline. Use a new local filename for every export. The default folder under `%LOCALAPPDATA%\AD-Delegation-Auditor` is restricted to the current account. An alternate path inherits its own folder permissions.
3. Keep this window and scan open. Edit only **Decision** and **Notes** in the UTF-8 CSV. Import all columns as text in spreadsheet software to preserve IDs and masks. Use exactly `Review`, `Keep` or `RequestRemoval`. Omitted entries revert to Review. Do not sort individual columns or change the header order.
4. Set the CSV path to the edited file and choose **Import and recheck**. This reads the same DC again. **Recheck** repeats the last accepted decisions. A new scan or sample replaces the in-memory baseline. After closing the app, start a fresh review.
5. **Save comparison** exports all displayed review states to a new file in the session folder. This report cannot be imported for changes. Changed means a matching ACE exists but the OU name or DACL changed. A replaced ACE appears as Missing and New. A partial read may show Unreadable. Review the baseline and fresh scan separately if the trustee's display name changed.
6. For a requested removal, select the unchanged entry and choose **Preview removal**. Check the entire before and after DACL in SDDL, especially inheritance and descendant scope. Type the full OU distinguished name exactly and select **Remove one ACE**. Import, preview and recheck never commit changes.

## Interpreting permissions

The scanner reads the domain root separately because [Reanimate Tombstones](https://learn.microsoft.com/windows/win32/adschema/r-reanimate-tombstones), [Unexpire Password](https://learn.microsoft.com/windows/win32/adschema/r-unexpire-password) and [Migrate SID History](https://learn.microsoft.com/windows/win32/adschema/r-migrate-sid-history) apply there. Unexpire Password differs from resetting a password or changing the Password never expires account flag.

Search for ExtendedRight, All Extended Rights, GenericAll, WriteDacl and WriteOwner. The tool resolves schema and control access GUIDs from the forest. Check the access mask and object flags alongside the label. An unspecified object GUID on an extended-right grant covers all applicable extended rights. InheritOnly applies to descendants. InheritedType can restrict the descendant class. An ACE is evidence of a permission rule. Effective access also depends on group membership, denies, inheritance and object-specific checks.

## Change safeguards and recovery

Only a unique, explicit Allow entry on an unprotected OU is eligible. Domain root, inherited, deny, callback, final, ambiguous and stale entries are blocked. The tool neither grants permissions nor changes inheritance settings. Removing a delegating ACE can still affect many descendants.

Before committing, the app saves the operator, target, original and proposed DACL in a JSON backup and records Pending in audit.log in the session folder. It checks the object GUID and DACL again, commits only the DACL and verifies the result on the same DC. Concurrent modification remains possible between the last read and commit. A failed verification or a Pending record without a verified outcome means the change may have occurred. Stop and inspect the live DACL before retrying.

For recovery, have an authorized administrator compare the current DACL to both saved versions on that DC. If the intended entry is missing, use Active Directory Users and Computers with Advanced Features enabled, then Security → Advanced on the original OU to restore only that entry with the saved SID, rights and scope. If the UI cannot represent it, use your approved AD recovery process. Preserve intervening changes. Rescan and compare with the backup. Protect and retain local artifacts according to your organization's requirements. Never upload actual directory results, snapshots or audit logs to a public repository.

## Verification

Run `pwsh -NoProfile -File ./tests/Test.ps1` for synthetic tests. Before live use, complete these checks in an isolated Windows lab.

- Launch, filter the sample, export, edit, import, save a comparison and verify the removal button stays disabled.
- Use a read-only account. Compare a known test OU and domain root with their advanced security settings. Exercise cancellation and denied reads.
- In a disposable OU, use an approved test delegation. Verify stale changes, inherited entries, incorrect confirmation and a nonwritable backup directory all prevent writes.
- With an authorized lab operator, remove one test Allow, compare the entire resulting DACL, inspect the log and restore that entry. Verify the original scope and subsequent replication.
