$ErrorActionPreference='Stop'
function Check($ok,$msg){ if(!$ok){ throw $msg }; "PASS $msg" }
function Reject([scriptblock]$code,$msg){ try { & $code } catch { "PASS $msg"; return }; throw $msg }
Get-ChildItem "$PSScriptRoot/.." -Recurse -Filter *.ps1 | ForEach-Object {
    $errors=$null
    $null=[Management.Automation.Language.Parser]::ParseFile($_.FullName,[ref]$null,[ref]$errors)
    if($errors){throw "$_ $errors"}
}
. "$PSScriptRoot/../Review.ps1"
$s=Get-Demo
$path=Join-Path ([IO.Path]::GetTempPath()) "$([guid]::NewGuid()).csv"
try {
    Export-Review $s $path
    $r=@(Import-Csv $path)
    $r[1].Decision='RequestRemoval'
    $r[1].Notes='=1+1'
    $r[1] | Export-Csv $path
    $d=Read-Review $s $path
    Check ($d.Count -eq 1) 'subset review'
    $view=@(Compare-Review $s $s $d)
    Check ($view[1].Decision -eq 'RequestRemoval' -and $view[0].Decision -eq 'Review') 'omissions do nothing'
    Reject { Assert-Removal $s $view[1] } 'offline refusal'
    $r[1],$r[1] | Export-Csv $path
    Reject { Read-Review $s $path } 'duplicate'
    $r[1].SID='tampered'
    $r | Export-Csv $path
    Reject { Read-Review $s $path } 'altered SID'
    Check ((Protect-Cell ' =SUM(A1)') -like "'*") 'formula escaping'
    Check ((Get-Label 256 ([guid]::Empty) @{}) -eq 'All Extended Rights') 'wildcard'
    $s.Live=$true
    Assert-Removal $s $view[1]
    foreach($key in 'Inherited','Protected','Unsupported'){
        $view[1].$key=$true
        Reject { Assert-Removal $s $view[1] } $key
        $view[1].$key=$false
    }
    $view[1].Type='Deny'
    Reject { Assert-Removal $s $view[1] } 'deny'
    $s.Partial=$true
    Reject { Assert-Removal $s $view[1] } 'partial'
} finally { [IO.File]::Delete($path) }
. "$PSScriptRoot/../Directory.ps1"
$a=Get-Demo
$b=Get-Demo
$b.Dacls[$a.Rows[1].ObjectGuid]='different'
$b.Rows=@($b.Rows[0],$b.Rows[1])
$c=@(Compare-Review $a $b @{})
Check ($c[1].Status -eq 'Changed' -and $c[2].Status -eq 'Missing') 'drift'
Reject { Assert-Fresh $a.Rows[1] 'initial' @{DN=$a.Rows[1].DN;Dacl='different'} } 'changed DACL'
Reject { Assert-Fresh $a.Rows[1] 'initial' @{DN='different';Dacl='initial'} } 'renamed OU'
[xml]$markup=Get-Content "$PSScriptRoot/../Window.xaml" -Raw
Check ($markup.Window.Grid.Name -ne 'invalid' -and $markup.SelectNodes('//*[@*[local-name()="Name"]]').Count -ge 15) 'window controls'
. "$PSScriptRoot/../View.ps1"
$names=$markup.SelectNodes('//*[@*[local-name()="Name"]]') | ForEach-Object {$_.GetAttribute('Name','http://schemas.microsoft.com/winfx/2006/xaml')}
$start=Get-Content "$PSScriptRoot/../Start.ps1" -Raw
$controls=([regex]::Match($start,"foreach\(\`$name in '([^']+)'")).Groups[1].Value.Split(' ')
Check ($controls.Count -gt 15 -and !(Compare-Object $controls $names)) 'control names match the window'
$test=Get-Demo
$test.Live=$true
$v=@(Compare-Review $test $test @{})
$v[0].Decision='RequestRemoval'
Reject {Assert-Removal $test $v[0]} 'domain root'
$v[1].Decision='RequestRemoval'
$v[1].Status='Changed'
Reject {Assert-Removal $test $v[1]} 'stale entry'
Reject {Remove-ReviewedAce $test @{Row=$v[1]} 'wrong' 'unused'} 'OU confirmation'
Check ((Get-Label 256 $test.Rows[1].ObjectType @{"right:$($test.Rows[1].ObjectType)"='Reset Password'}) -eq 'Reset Password') 'resolved GUID'
Check ((Get-Label 983551 ([guid]::Empty) @{}) -eq 'GenericAll') 'generic all'
& {
    function Show-Page {}
    $u=@{Search=@{Text='reset'};View=$v}
    Show-Matches $u
    Check ($u.Filtered.Count -eq 1 -and $u.Filtered[0].Label -eq 'Reset Password') 'filter'
}
try {
    $v[1].Notes='=1+1'
    Export-Comparison $test $v $path
    $report=@(Import-Csv $path)
    Check ($report[1].Status -eq 'Changed' -and $report[1].Notes -eq "'=1+1") 'safe comparison report'
    Reject {Read-Review $test $path} 'comparison cannot be applied'
} finally {[IO.File]::Delete($path)}
