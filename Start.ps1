#requires -Version 7.4
using namespace WinUIShell
using namespace WinUIShell.Microsoft.UI.Xaml.Markup
$ErrorActionPreference='Stop'
if(!$IsWindows){throw 'WinUI 3 requires Windows. Run tests/Test.ps1 for offline checks.'}
Import-Module WinUIShell -RequiredVersion 0.16.0
. "$PSScriptRoot/Review.ps1"
. "$PSScriptRoot/Directory.ps1"
. "$PSScriptRoot/View.ps1"
$win=[XamlReader]::Load((Get-Content "$PSScriptRoot/Window.xaml" -Raw))
$win.Title='AD Delegation Auditor'
$win.AppWindow.ResizeClient(1160,800)
$u=[hashtable]::Synchronized(@{Root=$PSScriptRoot;Offset=0;Valid=$false;View=@();Filtered=@()})
foreach($name in 'Server Scan Demo Recheck Cancel Issues Search Filter Previous Next Context Count Entries Detail Path Export Report Import Preview Confirm Apply Status'.Split(' ')){
    $u[$name]=$win.Content.FindName($name)
}
# Count is also a Hashtable property. Use an unambiguous key.
$u.Counter=$u['Count']
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$u.User=$identity.Name
$u.Context.Text=$u.User
$u.Folder=Join-Path $env:LOCALAPPDATA "AD-Delegation-Auditor/$([guid]::NewGuid())"
$dir=New-Item -ItemType Directory -Path $u.Folder -Force
$acl=Get-Acl -LiteralPath $dir.FullName
$acl.SetAccessRuleProtection($true,$false)
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($identity.User,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
Set-Acl -LiteralPath $dir.FullName -AclObject $acl
$u.Path.Text=Join-Path $u.Folder 'review.csv'

$u.Cancel.AddClick({$u.Cancelled=$true})
foreach($action in 'Scan','Import','Recheck'){
    $cb=[EventCallback]::new()
    $cb.RunspaceMode='RunspacePoolAsyncUI'
    $cb.ArgumentList=@{Ui=$u;Action=$action}
    $cb.DisabledControlsWhileProcessing=@($u.Scan,$u.Import,$u.Recheck,$u.Demo,$u.Preview,$u.Export,$u.Report,$u.Filter,$u.Next,$u.Previous,$u.Issues)
    $cb.ScriptBlock={
        param($context)
        $u=$context.Ui
        $action=$context.Action
        $ErrorActionPreference='Stop'
        try {
            . "$($u.Root)/Review.ps1"
            . "$($u.Root)/Directory.ps1"
            . "$($u.Root)/View.ps1"
            $u.Valid=$false
            $u.Cancelled=$false
            Clear-Preview $u
            $decisions=@{}
            if($action -eq 'Scan'){
                $new=Get-Inventory $u.Server.Text.Trim() $u
                $u.Base=$new
                $u.Search.Text=''
            } else {
                if(!$u.Base){throw 'Scan or load sample first'}
                $decisions=$u.Decisions
                if($action -eq 'Import'){$decisions=Read-Review $u.Base $u.Path.Text}
                $new=if($u.Base.Live){Get-Inventory $u.Base.Server $u}else{Get-Demo}
            }
            if($u.Cancelled){throw 'Cancelled'}
            Show-Inventory $u $new $decisions
        } catch {$u.Status.Text="Review disabled. $_"}
    }
    $u[$action].AddClick($cb)
}
$u.Demo.AddClick({
    $u.Valid=$false
    $u.Base=Get-Demo
    $u.Search.Text=''
    Show-Inventory $u $u.Base @{}
})
$u.Filter.AddClick({Show-Matches $u})
$u.Previous.AddClick({$u.Offset=[Math]::Max(0,$u.Offset-40);Show-Page $u})
$u.Next.AddClick({if($u.Offset+40 -lt $u.Filtered.Count){$u.Offset+=40;Show-Page $u}})
$u.Entries.AddSelectionChanged({
    Clear-Preview $u
    if($u.Entries.SelectedIndex -ge 0){$u.Detail.Text=(Get-Selection $u | Format-List * | Out-String -Width 160)}
})
$u.Issues.AddClick({
    Clear-Preview $u
    $u.Detail.Text="Scan notes`n"+($u.Current.Issues -join "`n")
})
$u.Export.AddClick({
    try {
        if(!$u.Base.Rows.Count){throw 'No entries to export'}
        Export-Review $u.Base $u.Path.Text
        $u.Status.Text='Original snapshot exported. Edit Decision and Notes, save and import here.'
    } catch {$u.Status.Text="$_"}
})
$u.Report.AddClick({
    try {
        if(!$u.View.Count){throw 'No results to export'}
        $destination=Join-Path $u.Folder "comparison-$([guid]::NewGuid()).csv"
        Export-Comparison $u.Base $u.View $destination
        $u.Status.Text="Saved $destination"
    } catch {$u.Status.Text="$_"}
})
$u.Preview.AddClick({
    try {
        Clear-Preview $u
        if(!$u.Valid){throw 'A successful live review is required'}
        $r=Get-Selection $u
        $p=Get-Preview $u.Base $r
        $u.Detail.Text="REMOVE THIS ALLOW ENTRY`n$($r | Format-List DN,Trustee,SID,Type,Rights,Label,ObjectType,InheritedType,Flags | Out-String -Width 150)`nBefore`n$($p.Before)`n`nAfter`n$($p.After)"
        $u.Plan=$p
        $u.Apply.IsEnabled=$true
        $u.Status.Text='Check descendant scope. Type the complete OU DN to confirm.'
    } catch {$u.Status.Text="$_"}
})
$u.Apply.AddClick({
    try {
        if(!$u.Valid -or !$u.Plan -or (Get-Selection $u).RowId -cne $u.Plan.Row.RowId){throw 'Preview first'}
        $u.Valid=$false
        Remove-ReviewedAce $u.Base $u.Plan $u.Confirm.Text $u.Folder
        $u.Status.Text="Verified removal. Scan again. Backup in $($u.Folder)"
    } catch {$u.Status.Text="Stopped. $_ Check the audit log and recheck before retrying."}
    finally {Clear-Preview $u}
})
$win.Activate()
$win.WaitForClosed()
