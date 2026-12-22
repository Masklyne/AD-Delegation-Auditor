using namespace System.DirectoryServices
using namespace System.Security.AccessControl
using namespace System.Security.Principal

function Open-Entry($server,$dn){
    $flags=[AuthenticationTypes]'Secure,Signing,Sealing,ServerBind'
    [DirectoryEntry]::new("LDAP://$server/$dn",$null,$null,$flags)
}
function Find-Entries($server,$base,$filter,$fields){
    $root=Open-Entry $server $base
    $q=[DirectorySearcher]::new($root,$filter,[string[]]$fields)
    $q.PageSize=500
    $q.ReferralChasing='None'
    try {
        $results=$q.FindAll()
        try {foreach($item in $results){$item.Properties}} finally {$results.Dispose()}
    } finally {$q.Dispose();$root.Dispose()}
}
function Get-Bytes64($obj){
    $bytes=[byte[]]::new($obj.BinaryLength)
    $obj.GetBinaryForm($bytes,0)
    [Convert]::ToBase64String($bytes)
}
function Get-Descriptor($entry){
    $entry.Options.SecurityMasks=[SecurityMasks]::Dacl
    $fields=[string[]]@('distinguishedName','objectGUID','objectClass','nTSecurityDescriptor')
    $q=[DirectorySearcher]::new($entry,'(objectClass=*)',$fields,[SearchScope]::Base)
    $q.SecurityMasks=[SecurityMasks]::Dacl
    $q.ReferralChasing='None'
    try {
        $hit=$q.FindOne()
        if(!$hit -or !$hit.Properties['ntsecuritydescriptor'].Count){throw 'Missing DACL or insufficient read access'}
        $props=$hit.Properties
        $raw=[RawSecurityDescriptor]::new([byte[]]$props['ntsecuritydescriptor'][0],0)
    } finally {$q.Dispose()}
    if($null -eq $raw.DiscretionaryAcl){throw 'Missing or null DACL'}
    @{
        DN=[string]$props['distinguishedname'][0]
        Guid=[guid]::new([byte[]]$props['objectguid'][0]).ToString()
        OU=($props['objectclass'] -contains 'organizationalUnit')
        Raw=$raw
        Dacl=$raw.GetSddlForm([AccessControlSections]::Access)
    }
}
function Get-Inventory($server,$ui){
    if($server -notmatch '^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+$'){throw 'Enter the DC DNS hostname'}
    $root=Open-Entry $server 'RootDSE'
    try {
        $domain=[string]$root.Properties['defaultNamingContext'].Value
        $config=$root.Properties['configurationNamingContext'].Value
        $schema=$root.Properties['schemaNamingContext'].Value
        if(!$domain -or $server -ne $root.Properties['dnsHostName'].Value -or
            $root.Properties['supportedCapabilities'] -contains '1.2.840.113556.1.4.1920'){throw 'Use a writable AD DS DC by its own DNS name'}
    } finally {$root.Dispose()}
    $names=@{};$accounts=@{};$dacls=@{}
    $issues=[Collections.Generic.List[string]]::new()
    $rows=[Collections.Generic.List[object]]::new()
    $ui.Status.Text="Reading schema and control access rights from $server"
    Find-Entries $server "CN=Extended-Rights,$config" '(objectClass=controlAccessRight)' @('rightsGuid','displayName') | ForEach-Object {
        $names["right:$($_['rightsguid'][0])"]=$_.displayname[0]
    }
    Find-Entries $server $schema '(schemaIDGUID=*)' @('schemaIDGUID','ldapDisplayName') | ForEach-Object {
        $key=[guid]::new([byte[]]$_['schemaidguid'][0])
        $names["schema:$key"]=$_.ldapdisplayname[0]
    }
    $targets=@($domain)+@(Find-Entries $server $domain '(objectClass=organizationalUnit)' @('distinguishedName','objectGUID') | ForEach-Object {
        [pscustomobject]@{DN=$_.distinguishedname[0];ID=[guid]::new([byte[]]$_['objectguid'][0])}
    })
    $partial=$false;$num=0
    foreach($t in $targets){
        if($ui.Cancelled){throw 'Cancelled'}
        $num++
        $ui.Status.Text="Reading $num / $($targets.Count)   $domain"
        $dn=if($num -eq 1){$domain}else{$t.DN}
        $path=if($num -eq 1){$domain}else{"<GUID=$($t.ID)>"}
        $entry=Open-Entry $server $path
        try {
            $obj=Get-Descriptor $entry
            if($obj.DN -ne $dn -or ($num -gt 1 -and !$obj.OU)){throw 'Object moved or changed'}
            $dacls[$obj.Guid]=$obj.Dacl
            $acl=$obj.Raw.DiscretionaryAcl
            $protected=[bool]($obj.Raw.ControlFlags -band [ControlFlags]::DiscretionaryAclProtected)
            if($protected){$issues.Add("Protected DACL | $dn")}
            if(!$acl.Count){$issues.Add("Empty DACL | $dn")}
            $seen=@{}
            foreach($ace in $acl){
                if($ace -isnot [QualifiedAce]){throw 'Unsupported ACE format'}
                $key=[Convert]::ToHexString([Convert]::FromBase64String((Get-Bytes64 $ace)))
                $seen[$key]++
                $sid=$ace.SecurityIdentifier.Value
                if(!$accounts[$sid]){
                    try {$accounts[$sid]=$ace.SecurityIdentifier.Translate([NTAccount]).Value}
                    catch {$accounts[$sid]=$sid;$issues.Add("Unresolved SID | $sid")}
                }
                $id=$child=[guid]::Empty;$flags=0
                if($ace -is [ObjectAce]){
                    $id=$ace.ObjectAceType;$child=$ace.InheritedObjectAceType;$flags=[int]$ace.ObjectAceFlags
                }
                $rows.Add([pscustomobject]@{
                    RowId="$($obj.Guid).$key.$($seen[$key])"
                    Kind=if($obj.OU){'OU'}else{'Domain'}
                    DN=$dn;ObjectGuid=$obj.Guid;Trustee=$accounts[$sid];SID=$sid
                    Type=if($ace.AceQualifier -eq 'AccessAllowed'){'Allow'}else{'Deny'}
                    Mask=$ace.AccessMask;Rights=[Enum]::ToObject([ActiveDirectoryRights],$ace.AccessMask).ToString()
                    Label=Get-Label $ace.AccessMask $id $names
                    ObjectType=$id;InheritedType=$child
                    Class=if($child -eq [guid]::Empty){'All'}else{$names["schema:$child"] ?? "$child"}
                    Flags="$($ace.AceFlags)";ObjectFlags=$flags;Inherited=$ace.IsInherited
                    Protected=$protected;Unsupported=($ace.IsCallback -or $ace.AceType.ToString() -notin 'AccessAllowed','AccessAllowedObject')
                })
            }
        } catch {$partial=$true;$issues.Add("Failed | $dn | $_")} finally {$entry.Dispose()}
    }
    [pscustomobject]@{Id=[guid]::NewGuid().ToString();Live=$true;Server=$server;Domain=$domain
        Rows=$rows.ToArray();Dacls=$dacls;Partial=$partial;Issues=$issues.ToArray()}
}
function Assert-Fresh($r,$expected,$obj){
    if(!$expected -or $obj.DN -cne $r.DN -or $obj.Dacl -cne $expected -or !$obj.OU -or $obj.Guid -ne $r.ObjectGuid){
        throw 'OU identity or DACL changed. Scan again.'
    }
}
function Get-Preview($s,$r){
    Assert-Removal $s $r
    $entry=Open-Entry $s.Server "<GUID=$($r.ObjectGuid)>"
    try {$obj=Get-Descriptor $entry} finally {$entry.Dispose()}
    Assert-Fresh $r $s.Dacls[$r.ObjectGuid] $obj
    $acl=$obj.Raw.DiscretionaryAcl
    $match=@(for($i=0;$i -lt $acl.Count;$i++){
        if([Convert]::ToHexString([Convert]::FromBase64String((Get-Bytes64 $acl[$i]))) -ceq $r.RowId.Split('.')[1]){$i}
    })
    if($match.Count -ne 1 -or $acl.Count -le 1){throw 'Ambiguous or final ACE'}
    $ace=$acl[$match[0]]
    if($ace.IsInherited -or $ace.AceType.ToString() -notin 'AccessAllowed','AccessAllowedObject' -or
        $ace.SecurityIdentifier.Value -ne $r.SID -or $ace.AccessMask -ne $r.Mask){throw 'Ineligible ACE'}
    $acl.RemoveAce($match[0])
    @{Before=$obj.Dacl;After=$obj.Raw.GetSddlForm([AccessControlSections]::Access);Raw=$obj.Raw;Row=$r}
}
function Remove-ReviewedAce($s,$preview,$typed,$folder){
    $r=$preview.Row
    if(![string]::Equals($typed,$r.DN)){throw 'Type the exact distinguished name'}
    $p=Get-Preview $s $r
    if($p.After -cne $preview.After -or $p.Before -cne $preview.Before){throw 'Preview expired'}
    $file=Join-Path $folder "$([guid]::NewGuid()).json"
    $log=Join-Path $folder 'audit.log'
    @{Server=$s.Server;Time=[datetime]::UtcNow;Operator=[WindowsIdentity]::GetCurrent().Name
        Entry=$r;Before=$p.Before;After=$p.After} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $file -NoNewline -ErrorAction Stop
    Add-Content -LiteralPath $log -Value "$([datetime]::UtcNow.ToString('o')) Pending $file" -ErrorAction Stop
    $entry=Open-Entry $s.Server "<GUID=$($r.ObjectGuid)>"
    try {
        $obj=Get-Descriptor $entry
        Assert-Fresh $r $p.Before $obj
        $security=$entry.ObjectSecurity
        if($security.GetSecurityDescriptorSddlForm([AccessControlSections]::Access) -cne $p.Before){throw 'DACL changed or normalized'}
        $security.SetSecurityDescriptorBinaryForm([Convert]::FromBase64String((Get-Bytes64 $p.Raw)),[AccessControlSections]::Access)
        if($security.GetSecurityDescriptorSddlForm([AccessControlSections]::Access) -cne $p.After){throw 'Descriptor normalization changed preview'}
        $entry.ObjectSecurity=$security
        $entry.CommitChanges()
        Assert-Fresh $r $p.After (Get-Descriptor $entry)
        Add-Content -LiteralPath $log -Value "$([datetime]::UtcNow.ToString('o')) Verified $file"
    } catch {
        Add-Content -LiteralPath $log -Value "$([datetime]::UtcNow.ToString('o')) Failed or unverified $file"
        throw
    } finally {$entry.Dispose()}
}
