function Protect-Cell([string]$value){
    if($value -match '^[\s\p{Cf}]*[=+@\-]' -or $value -match '^[\r\n\t]'){return "'$value"}
    $value
}
function Get-Label($mask,[guid]$id,$names){
    if(($mask -band 983551) -eq 983551){return 'GenericAll'}
    if($mask -band 256){
        if($id -eq [guid]::Empty){return 'All Extended Rights'}
        if($names["right:$id"]){return $names["right:$id"]}
        return "Unknown extended right $id"
    }
    if($id -eq [guid]::Empty){return 'All applicable types'}
    if($names["schema:$id"]){return $names["schema:$id"]}
    if($names["right:$id"]){return $names["right:$id"]}
    "Unresolved $id"
}
function Get-Demo {
    $rows=foreach($i in 0..2){
        [pscustomobject]@{
            RowId="sample-$i"; Kind=if($i){'OU'}else{'Domain'}
            DN=if($i){"OU=Team$i,DC=example,DC=test"}else{'DC=example,DC=test'}
            ObjectGuid="00000000-0000-0000-0000-00000000000$i"
            Trustee="EXAMPLE\Review$i"; SID="S-1-5-21-1-2-3-100$i"
            Type='Allow'; Mask=256; Rights='ExtendedRight'
            Label=@('Reanimate Tombstones','Reset Password','All Extended Rights')[$i]
            ObjectType=@('45ec5156-db7e-47bb-b53f-dbeb2d03c40f','00299570-246d-11d0-a768-00aa006e0529',[guid]::Empty)[$i]
            InheritedType=[guid]::Empty; Class='All'; Flags='None'; ObjectFlags=if($i -eq 2){0}else{1}
            Inherited=($i -eq 2); Protected=$false; Unsupported=$false
        }
    }
    [pscustomobject]@{Id='demo';Live=$false;Server='offline';Domain='DC=example,DC=test';Rows=$rows;Partial=$false;Dacls=@{};Issues=@()}
}
function Get-Evidence($s){
    foreach($r in $s.Rows){
        $v=[ordered]@{ScanId=$s.Id;Server=$s.Server;Domain=(Protect-Cell $s.Domain)}
        foreach($p in $r.psobject.Properties){$v[$p.Name]=Protect-Cell $p.Value}
        $v.Decision='Review';$v.Notes=''
        [pscustomobject]$v
    }
}
function Export-Review($s,$path){
    Get-Evidence $s | Export-Csv -LiteralPath $path -Encoding utf8BOM -NoClobber
}
function Read-Review($s,$path){
    $map=@{}; $out=@{}
    Get-Evidence $s | ForEach-Object { $map[$_.RowId]=$_ }
    foreach($row in (Import-Csv -LiteralPath $path)){
        $expected=$map[$row.RowId]
        if(!$expected -or $out.ContainsKey($row.RowId)){throw 'Unknown or repeated row'}
        $fields=@($expected.psobject.Properties.Name)
        if(($fields -join '|') -cne ($row.psobject.Properties.Name -join '|')){throw 'Column mismatch'}
        foreach($k in $fields){
            if($k -notin 'Decision','Notes' -and ![string]::Equals($expected.$k,$row.$k)){throw "Changed evidence in $k"}
        }
        if($row.Decision -cnotin 'Review','Keep','RequestRemoval'){throw 'Invalid decision'}
        $out[$row.RowId]=$row
    }
    if(!$out.Count){throw 'Empty review'}
    $out
}
function Compare-Review($old,$new,$decisions){
    if($old.Server -ne $new.Server -or $old.Domain -ne $new.Domain){throw 'Different directory'}
    $index=@{}
    foreach($r in $new.Rows){$index[$r.RowId]=$r}
    foreach($r in $old.Rows){
        $v=$r.psobject.Copy()
        $d=$decisions[$r.RowId]
        $state=if(!$index[$r.RowId]){
            if($new.Partial){'Unreadable'}else{'Missing'}
        }elseif($old.Dacls[$r.ObjectGuid] -cne $new.Dacls[$r.ObjectGuid] -or $r.DN -cne $index[$r.RowId].DN){'Changed'}else{'Unchanged'}
        $index.Remove($r.RowId)
        $v | Add-Member -NotePropertyMembers @{Status=$state;Decision=($d.Decision ?? 'Review');Notes=$d.Notes} -PassThru
    }
    foreach($r in $index.Values){$r.psobject.Copy() | Add-Member -NotePropertyMembers @{Status='New';Decision='Review';Notes=''} -PassThru}
}
function Assert-Removal($s,$r){
    if(!$s.Live -or $s.Partial -or $r.Kind -ne 'OU' -or $r.Type -ne 'Allow' -or
        $r.Inherited -or $r.Protected -or $r.Unsupported -or $r.Status -ne 'Unchanged' -or
        $r.Decision -cne 'RequestRemoval'){throw 'Read-only entry or incomplete review'}
}
function Export-Comparison($s,$view,$path){
    $view | ForEach-Object {
        $record=[ordered]@{BaselineId=$s.Id;Server=$s.Server}
        foreach($p in $_.psobject.Properties){$record[$p.Name]=Protect-Cell $p.Value}
        [pscustomobject]$record
    } | Export-Csv -LiteralPath $path -Encoding utf8BOM -NoClobber
}
