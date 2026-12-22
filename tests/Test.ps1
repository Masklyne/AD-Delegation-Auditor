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
