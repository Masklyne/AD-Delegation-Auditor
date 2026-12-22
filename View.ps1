function Clear-Preview($u){
    $u.Plan=$null
    $u.Confirm.Text=''
    $u.Apply.IsEnabled=$false
}
function Show-Page($u){
    Clear-Preview $u
    $u.Entries.SelectedIndex=-1
    $u.Entries.Items.Clear()
    $u.Detail.Text='Select an entry to inspect its permissions and inheritance.'
    $end=[Math]::Min([int]$u.Offset+40,[int]$u.Filtered.Count)
    $u.Counter.Text="$end of $($u.Filtered.Count) matches"
    for($i=$u.Offset;$i -lt $end;$i++){
        $r=$u.Filtered[$i]
        $line=[WinUIShell.Microsoft.UI.Xaml.Controls.TextBlock]::new()
        $line.Text="$($r.Trustee)   /   $($r.Type)   /   $($r.Label)`n$($r.DN)   ·   $($r.Status)   ·   $($r.Decision)"
        $u.Entries.Items.Add($line)
    }
}
function Show-Matches($u){
    $q=$u.Search.Text.Trim()
    $u.Offset=0
    $u.Filtered=if(!$q){,$u.View}else{
        ,@($u.View | Where-Object {($_.psobject.Properties.Value -join ' ').Contains($q,[StringComparison]::OrdinalIgnoreCase)})
    }
    Show-Page $u
}
function Get-Selection($u){
    $i=$u.Entries.SelectedIndex
    if($i -lt 0){throw 'Select one entry'}
    $u.Filtered[$u.Offset+$i]
}
function Show-Inventory($u,$new,$decisions){
    $u.Current=$new
    $u.View=@(Compare-Review $u.Base $new $decisions)
    $u.Decisions=$decisions
    $u.Context.Text="$($u.User)   /   $($new.Server)   /   $($new.Domain)   /   $($new.Dacls.Count) DACLs   /   $($new.Rows.Count) entries"
    Show-Matches $u
    $u.Status.Text=if($new.Partial){'Incomplete scan. Changes disabled. See scan notes.'}
        elseif(!$new.Live){'Synthetic data. All changes disabled.'}
        else{"Read complete. $($new.Issues.Count) scan notes. Review entries before requesting removal."}
    $u.Valid=(!$new.Partial -and !$u.Base.Partial -and $new.Live)
}
