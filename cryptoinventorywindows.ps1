#Requires -Version 5.1
# Public-key, key-exchange configuration and crypto-component metadata only. Run as a RemoteOps Data Collection script.
# Optional input: -Output auto|xdr|dir|cwd|stdout|<absolute path> (default auto); see the results file section below.
param([string]$Output = 'auto', [Parameter(ValueFromRemainingArguments = $true)][string[]]$Rest = @())
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$schemaVersion = '1.1'
$collectorVersion = '2026.12.03.11'  # reported in the summary, so the dashboard can tell rollouts apart
$scan = [guid]::NewGuid().ToString(); $hostName = [Environment]::MachineName
$timer = [Diagnostics.Stopwatch]::StartNew(); $findings=0; $candidates=0; $components=0; $errors=0; $skipped=0; $files=0; $limits=@(); $roots=@(); $maxFiles=10000; $maxRecords=20000; $maxComponents=500; $bindings=0; $maxBindings=10000; $errorSources=@()
# Key-exchange evidence seen per OpenSSH side (explicit list or effective 'ssh -G' list), so built-in defaults are reported
# only where nothing else covers that side. $sshDefaults: the compiled-in client list, when ssh -G could read it.
$kexSeen=@{server=$false;client=$false}; $sshVersion=$null; $sshDefaults=@()
# Count an error and name the step, so a PARTIAL summary says what failed (names only, never paths or values).
function Fail-Step([string]$Step) { $script:errors++; if ($script:errorSources -notcontains $Step) { $script:errorSources += $Step } }
# Results file, as output_target() in src/unix_collector.py (User Guide, "Sending RemoteOps results to Singularity Data
# Lake"). -Output auto (default): the JSON array at S1_XDR_OUTPUT_FILE_PATH when the agent sets it, otherwise
# crypto_inventory.jsonl in S1_OUTPUT_DIR_PATH, otherwise every record on stdout. xdr or dir pick one of those (dir is
# the location the guide recommends), cwd writes crypto_inventory.jsonl in the directory the agent started the script
# in, stdout writes no file, and an absolute path suits "Specify paths to collect results from" and agents 22.3 or
# lower, which collect only C:\ProgramData\Sentinel\RSO\dataset.json (a .json name gets a JSON array, any other JSON
# Lines). Only one file is written, so records are never ingested twice. A bad or unavailable value falls back to auto
# and counts as an input_parameter error. Files are UTF-8 without a BOM, which Set-Content/Out-File in PowerShell 5.1
# cannot guarantee.
$utf8NoBom = New-Object Text.UTF8Encoding $false; $summaryEmitted = $false
$outputOption = $Output; $badInput = $false
for ($i = 0; $i -lt $Rest.Count; $i++) {
    if ($Rest[$i] -eq '--output' -and $i + 1 -lt $Rest.Count) { $outputOption = $Rest[$i + 1]; $i++ }
    elseif ($Rest[$i] -like '--output=*') { $outputOption = $Rest[$i].Substring(9) }
    else { $badInput = $true }
}
$xdrEnv = $env:S1_XDR_OUTPUT_FILE_PATH; $dirEnv = $env:S1_OUTPUT_DIR_PATH; $startDir = (Get-Location).ProviderPath
# Fully qualified only (C:\... or \\server\...): the guide does not support relative output destinations. A /path is
# accepted only when PowerShell runs on Linux or macOS, which the tests use.
$absolute = $outputOption -match '^[A-Za-z]:\\' -or $outputOption -match '^\\\\' -or ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows -and $outputOption.StartsWith('/'))
if (-not ($outputOption -in @('auto','xdr','dir','cwd','stdout') -or $absolute) -or ($outputOption -eq 'xdr' -and -not $xdrEnv) -or ($outputOption -eq 'dir' -and -not $dirEnv)) { $outputOption = 'auto'; $badInput = $true; $absolute = $false }
if ($outputOption -eq 'auto') { $outputOption = $(if ($xdrEnv) {'xdr'} elseif ($dirEnv) {'dir'} else {'stdout'}) }
if ($badInput) { Fail-Step 'input_parameter'; [Console]::Error.WriteLine('crypto_inventory: unsupported argument or -Output value, or its variable is not set; using -Output auto') }
$outputPath = $null; $outputArray = $false; $outputLabel = 'stdout'
switch ($outputOption) {
    'xdr' { $outputPath = $xdrEnv; $outputArray = $true; $outputLabel = 'S1_XDR_OUTPUT_FILE_PATH' }
    'dir' { $outputPath = Join-Path $dirEnv 'crypto_inventory.jsonl'; $outputLabel = 'S1_OUTPUT_DIR_PATH' }
    'cwd' { $outputPath = Join-Path $startDir 'crypto_inventory.jsonl'; $outputLabel = 'working directory' }
    'stdout' { }
    default { $outputPath = $outputOption; $outputArray = $outputOption -like '*.json'; $outputLabel = 'path' }
}
if ($outputPath) {
    try {
        $parent = Split-Path -Parent $outputPath
        # An XDR file or an explicit path may need its parent created; the agent's directories must exist.
        if ($outputLabel -in @('S1_XDR_OUTPUT_FILE_PATH','path') -and $parent -and -not (Test-Path -LiteralPath $parent)) { [void](New-Item -ItemType Directory -Path $parent -Force) }
        if (-not $parent -or -not (Test-Path -LiteralPath $parent -PathType Container)) { throw 'the results directory is missing' }
    } catch { $outputPath = $null; $outputLabel = 'stdout'; $limits += 'output_file_unavailable'; Fail-Step 'output_file'; [Console]::Error.WriteLine('crypto_inventory: the results directory is missing; results go to stdout only') }
}
$rows = New-Object 'System.Collections.Generic.List[string]'
# Status goes to stderr (RemoteOps best practices): Write-Host would land on stdout under powershell.exe -File.
[Console]::Error.WriteLine('crypto_inventory: output=' + $outputLabel)
# Writes the results through a fresh file created with FileMode.CreateNew (which fails on any existing name, a link
# included) under an unpredictable name in the same directory, then moved into place. A link or junction at the name is
# removed first, never its target, and Move refuses to overwrite, so a planted link is replaced, never written through.
function Write-Results {
    $directory = Split-Path -Parent $script:outputPath
    $tmp = Join-Path $directory ('.crypto_inventory.' + [guid]::NewGuid().ToString('N'))
    $text = $(if ($script:outputArray) { '[' + ($script:rows -join ',') + ']' } else { ($script:rows | ForEach-Object { $_ + "`n" }) -join '' })
    $bytes = $script:utf8NoBom.GetBytes($text)
    $stream = New-Object IO.FileStream($tmp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
    try {
        $existing = Get-Item -LiteralPath $script:outputPath -Force -ErrorAction SilentlyContinue
        if ($existing) {
            $isLink = [bool]($existing.Attributes -band [IO.FileAttributes]::ReparsePoint)
            if ($existing.PSIsContainer) { if ($isLink) { [IO.Directory]::Delete($script:outputPath, $false) } else { throw 'the results name is a directory' } }
            else { [IO.File]::Delete($script:outputPath) }
        }
        [IO.File]::Move($tmp, $script:outputPath)
    } catch { try { [IO.File]::Delete($tmp) } catch {}; throw }
}
# Writes the results file once, after the summary, so the file and the summary always agree. If the write fails, the
# summary becomes PARTIAL with output_file_unavailable, every record goes to stdout, and the run exits non-zero
# (RemoteOps best practices: an exit code that is non-zero when the run did not succeed). Sets $exitCode; call it as a
# statement, since a function's Write-Output is otherwise captured as its return value instead of reaching stdout.
$exitCode = 0
$finished = $false
function Finish-Output {
    if ($script:finished) { return }
    $script:finished = $true
    if (-not $script:outputPath) { return }
    try { Write-Results; Write-Output $script:rows[$script:rows.Count - 1]; return } catch {}
    $summary = $null; try { $summary = ConvertFrom-Json $script:rows[$script:rows.Count - 1] } catch {}
    if ($null -eq $summary) { foreach ($row in $script:rows) { Write-Output $row }; $script:exitCode = 1; return }
    $limitSet = @(@($summary.crypto_limits -split ',') | Where-Object { $_ -and $_ -ne 'none' }) + 'output_file_unavailable'
    $sourceSet = @(@($summary.crypto_error_sources -split ',') | Where-Object { $_ -and $_ -ne 'none' }) + 'output_file'
    if ($summary.crypto_scan_status -ne 'FAILED') { $summary.crypto_scan_status = 'PARTIAL' }
    $summary.crypto_limits = ($limitSet | Sort-Object -Unique) -join ','
    $summary.crypto_error_sources = ($sourceSet | Sort-Object -Unique) -join ','
    $summary.crypto_errors = [int]$summary.crypto_errors + 1
    for ($i = 0; $i -lt $script:rows.Count - 1; $i++) { Write-Output $script:rows[$i] }
    Write-Output (ConvertTo-Json -InputObject $summary -Compress -Depth 4)
    [Console]::Error.WriteLine('crypto_inventory: the results file could not be written; results are on stdout only')
    $script:exitCode = 1
}
function Emit([string]$Kind,[hashtable]$Fields) {
    $o=[ordered]@{crypto_schema=$schemaVersion;crypto_marker='s1_crypto_inventory';crypto_record_type=$Kind;crypto_scan_id=$scan;crypto_host=$hostName;crypto_platform='windows';crypto_observed_at=[DateTime]::UtcNow.ToString('o')}
    foreach($k in $Fields.Keys){$o['crypto_'+$k]=$Fields[$k]}
    $line = ConvertTo-Json -InputObject $o -Compress -Depth 4
    # With a results file, records are kept for one write at the end (Finish-Output) and stdout then carries only the
    # summary: RemoteOps also ingests every stdout line as a raw-text event, so printing each record would double the
    # Data Lake volume. Without a results file, stdout carries every record.
    if ($Kind -eq 'summary') { $script:summaryEmitted = $true }
    if ($script:outputPath) { $script:rows.Add($line) } else { Write-Output $line }
}
# The file cap bounds only the ProgramData\ssh key enumeration, so a full directory cannot switch off the later probes.
# The scan stops at $maxSeconds and still writes what it found, so the RemoteOps task timeout must leave room after it
# (the workflow generator requires at least 540 s; docs/deployment.md recommends 600).
$maxSeconds = 420
function Available { return ($timer.Elapsed.TotalSeconds -lt $maxSeconds -and ($script:findings+$script:candidates) -lt $maxRecords) }

# ProgramData\ssh may be created by a standard user before OpenSSH is installed. Only scan a real directory and
# real files whose owner is trusted and whose effective ACL does not grant mutation rights to another principal.
$trustedSshOwnerSids=@('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
$trustedSshWriterSids=@($trustedSshOwnerSids)+@('S-1-3-4')  # OWNER RIGHTS is safe because the owner was checked above.
$sshMutationRights=[Security.AccessControl.FileSystemRights]::WriteData -bor [Security.AccessControl.FileSystemRights]::AppendData -bor [Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor [Security.AccessControl.FileSystemRights]::WriteAttributes -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership
function Test-TrustedSshPath([string]$Path,[bool]$Container){
    # Keep the documented cross-platform PowerShell fixture path usable; this collector enforces Windows ACLs on Windows.
    if([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT){return $true}
    try{
        $item=Get-Item -LiteralPath $Path -Force
        if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.PSIsContainer -ne $Container){return $false}
        $acl=Get-Acl -LiteralPath $Path
        $ownerSid=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        if($trustedSshOwnerSids -notcontains $ownerSid){return $false}
        $rawAcl=[Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(),0)
        if($null -eq $rawAcl.DiscretionaryAcl){return $false}  # A null DACL grants everyone full access.
        foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
            if($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow){continue}
            if(($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0){continue}
            if($trustedSshWriterSids -contains $rule.IdentityReference.Value){continue}
            if(($rule.FileSystemRights -band $sshMutationRights) -ne 0){return $false}
        }
        return $true
    }catch{Fail-Step 'ssh_acl';return $false}
}

# Algorithm policy, kept identical to src/unix_collector.py. Each family names the hardness assumption it
# rests on. PQC families match first and their token is removed before the classical pass ('ml-dsa' contains 'dsa').
$pqcFamilies = @(
    @{p='ml-?kem|kyber';a='ML-KEM';s='module_lattice';r='key_establishment'},
    @{p='ml-?dsa|dilithium';a='ML-DSA';s='module_lattice';r='signature'},
    @{p='slh-?dsa|sphincs';a='SLH-DSA';s='hash_based';r='signature'},
    @{p='fn-?dsa|falcon';a='FN-DSA';s='ntru_lattice';r='signature'},
    @{p='sntrup\d*';a='SNTRUP';s='ntru_lattice';r='key_establishment'},
    @{p='\b(?:hss|lms|xmssmt|xmss)\b';a='HASH-SIG';s='hash_based';r='signature'},
    @{p='\bhqc';a='HQC';s='code_based';r='key_establishment'},
    @{p='frodo';a='FRODOKEM';s='unstructured_lattice';r='key_establishment'},
    @{p='mceliece';a='CLASSIC-MCELIECE';s='code_based';r='key_establishment'}
)
# NIST security category per parameter set, identical to PQ_LEVELS in src/unix_collector.py.
$pqLevels = @(
    @{p='ml-?kem-?512|frodo(?:kem)?-?640|mceliece348864|hqc-?128|fn-?dsa-?512|falcon-?512|slh-?dsa-[a-z0-9]+-128';l=1},
    @{p='ml-?dsa-?44';l=2},
    @{p='ml-?kem-?768|ml-?dsa-?65|frodo(?:kem)?-?976|mceliece460896|hqc-?192|slh-?dsa-[a-z0-9]+-192';l=3},
    @{p='ml-?kem-?1024|ml-?dsa-?87|frodo(?:kem)?-?1344|mceliece(?:6688128|6960119|8192128)|hqc-?256|fn-?dsa-?1024|falcon-?1024|slh-?dsa-[a-z0-9]+-256';l=5}
)
function PQ-Level([string[]]$Names){
    # Lowest category among the names: the weakest option that may be negotiated.
    $levels=@(foreach($n in $Names){foreach($x in $pqLevels){if(([string]$n).ToLowerInvariant() -match $x.p){$x.l}}})
    if($levels.Count){return [int]($levels | Measure-Object -Minimum).Minimum}; return $null
}
$classicalFamilies = @(
    @{p='rsa';a='RSA';s='factoring';r=$null},
    @{p='ed25519';a='ED25519';s='elliptic_curve';r='signature'},
    @{p='ed448';a='ED448';s='elliptic_curve';r='signature'},
    @{p='x25519|x448|curve25519|curve448';a='ECDH';s='elliptic_curve';r='key_establishment'},
    @{p='\becc?\b|ecdsa|ecpublickey|ecdh|nistp\d+|secp\d+|prime\d+v1|\bp-?(?:256|384|521)\b|brainpool';a='EC';s='elliptic_curve';r=$null},
    @{p='dsa|ssh-dss';a='DSA';s='discrete_log';r='signature'},
    @{p='\bdh\b|\bdhe\b|dhpublicnumber|x9\.42|ffdhe|diffie|modp';a='DH';s='discrete_log';r='key_establishment'}
)
function Join-Assumptions([string[]]$Values){
    $unique=[string[]]@($Values | Where-Object { $_ -and $_ -ne 'unknown' } | ForEach-Object { $_ -split '\+' } | Select-Object -Unique)
    if($unique.Count -eq 0){return 'unknown'}
    [Array]::Sort($unique,[StringComparer]::Ordinal); return ($unique -join '+')
}
function Classify([string]$Name){
    $n=([string]$Name).ToLowerInvariant(); $pq=$null; $classical=$null
    foreach($f in $pqcFamilies){if($n -match $f.p){$pq=$f;$n=[regex]::Replace($n,$f.p,' ');break}}
    foreach($f in $classicalFamilies){if($n -match $f.p){$classical=$f;break}}
    if($pq -and $classical){
        # Hybrid KEM or composite signature: secure while either part holds, so it depends on both assumptions.
        # Kept distinct from 'pq' on purpose: both count as PQC for compliance (NIST IR 8547 does not disallow
        # hybrids), but only a hybrid survives a break of its PQ half, such as a module-lattice result.
        $alg='COMPOSITE-SIG'; if($pq.r -eq 'key_establishment'){$alg='HYBRID-KEM'}
        return @{algorithm=$alg;assumption=(Join-Assumptions @($classical.s,$pq.s));quantum_status='hybrid';role=$pq.r}
    }
    if($pq){return @{algorithm=$pq.a;assumption=$pq.s;quantum_status='pq';role=$pq.r}}
    if($classical){return @{algorithm=$classical.a;assumption=$classical.s;quantum_status='vulnerable';role=$classical.r}}
    return @{algorithm='OTHER';assumption='unknown';quantum_status='unknown';role=$null}
}
function Classification-Fields($Class,[string]$Role){
    $r=$Class.role; if(!$r){$r=$Role}; if(!$r){$r='unknown'}
    return @{algorithm=$Class.algorithm;assumption=$Class.assumption;quantum_status=$Class.quantum_status;role=$r}
}
function Oid-Name([string]$Oid,[string]$Friendly){
    # NIST CSOR OIDs: id-ml-dsa-* 3.4.3.17-19, id-slh-dsa-* 3.4.3.20-31, HashML-DSA 3.4.3.32-34, HashSLH-DSA 3.4.3.35-46, id-alg-ml-kem-* 3.4.4.1-3.
    switch -Wildcard ($Oid){
        '1.2.840.113549.1.1.*' {return 'RSA'}
        '1.2.840.10045.*' {return 'EC'}
        '1.3.101.110' {return 'X25519'}
        '1.3.101.111' {return 'X448'}
        '1.3.101.112' {return 'ED25519'}
        '1.3.101.113' {return 'ED448'}
        '1.2.840.10040.*' {return 'DSA'}
        '1.2.840.10046.2.1' {return 'DH'}
        '2.16.840.1.101.3.4.3.17' {return 'ML-DSA-44'}
        '2.16.840.1.101.3.4.3.18' {return 'ML-DSA-65'}
        '2.16.840.1.101.3.4.3.19' {return 'ML-DSA-87'}
        '2.16.840.1.101.3.4.3.2?' {return 'SLH-DSA'}
        '2.16.840.1.101.3.4.3.3[01]' {return 'SLH-DSA'}
        '2.16.840.1.101.3.4.3.3[2-4]' {return 'HashML-DSA'}
        '2.16.840.1.101.3.4.3.3[5-9]' {return 'HashSLH-DSA'}
        '2.16.840.1.101.3.4.3.4[0-6]' {return 'HashSLH-DSA'}
        '2.16.840.1.101.3.4.4.1' {return 'ML-KEM-512'}
        '2.16.840.1.101.3.4.4.2' {return 'ML-KEM-768'}
        '2.16.840.1.101.3.4.4.3' {return 'ML-KEM-1024'}
    }
    return $Friendly
}
function Usage-Role($Cert){
    foreach($ext in $Cert.Extensions){
        if($ext.Oid.Value -ne '2.5.29.15'){continue}
        $flags=([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new($ext,$ext.Critical)).KeyUsages
        $f=[Security.Cryptography.X509Certificates.X509KeyUsageFlags]
        $sign=[bool]($flags -band ($f::DigitalSignature -bor $f::NonRepudiation -bor $f::KeyCertSign -bor $f::CrlSign))
        $exchange=[bool]($flags -band ($f::KeyEncipherment -bor $f::KeyAgreement))
        if($sign -and $exchange){return 'signature_and_key_establishment'}; if($sign){return 'signature'}; if($exchange){return 'key_establishment'}
    }
    return $null
}

function Der-Length([int]$n) {
    if($n -lt 128){return ,([byte[]]@($n))}
    $a=[Collections.Generic.List[byte]]::new(); while($n -gt 0){$a.Insert(0,[byte]($n -band 255));$n=$n -shr 8}
    return ,([byte[]](@([byte](128+$a.Count))+$a.ToArray()))
}
function Der([byte]$tag,[byte[]]$value){return ,([byte[]](@($tag)+(Der-Length $value.Length)+$value))}
function Der-Integer([byte[]]$value){
    $i=0;while($i -lt $value.Length-1 -and $value[$i] -eq 0){$i++};$v=[byte[]]$value[$i..($value.Length-1)];if($v[0] -band 128){$v=[byte[]](@(0)+$v)}
    return ,(Der 2 $v)
}
function SHA256-Hex([byte[]]$bytes){$s=[Security.Cryptography.SHA256]::Create();try{return ([BitConverter]::ToString($s.ComputeHash($bytes))).Replace('-','').ToLowerInvariant()}finally{$s.Dispose()}}
function RSA-Fingerprint([byte[]]$Modulus,[byte[]]$Exponent){$seq=[byte[]]((Der-Integer $Modulus)+(Der-Integer $Exponent));return (SHA256-Hex (Der 48 $seq))}
function Bit-Length([byte[]]$value){
    $j=0;while($j -lt $value.Length-1 -and $value[$j] -eq 0){$j++};$first=[int]$value[$j];$high=0;while($first -gt 0){$high++;$first=$first -shr 1};return (($value.Length-$j-1)*8+$high)
}

function Describe-Cert($cert){
    $keyName=Oid-Name $cert.PublicKey.Oid.Value $cert.PublicKey.Oid.FriendlyName
    $class=Classify $keyName; $sigClass=Classify (Oid-Name $cert.SignatureAlgorithm.Value $cert.SignatureAlgorithm.FriendlyName)
    $bits=0;$fp='';$ca=$false;$parameterSet=''
    if($class.algorithm -eq 'RSA'){
        try{$rsa=[Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($cert);if($null -eq $rsa){throw 'No public provider'};try{$bits=$rsa.KeySize;$p=$rsa.ExportParameters($false);$fp=RSA-Fingerprint $p.Modulus $p.Exponent}finally{$rsa.Dispose()}}catch{Fail-Step 'rsa_key_parse'}
    } elseif($class.algorithm -eq 'EC'){
        try{
            $ec=[Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($cert)
            if($ec){try{$bits=$ec.KeySize;try{$parameterSet=[string]$ec.ExportParameters($false).Curve.Oid.FriendlyName}catch{}}finally{$ec.Dispose()}}
        }catch{}
    } else {
        $parameterSet=$keyName
        if($class.algorithm -eq 'ED25519'){$bits=256}elseif($class.algorithm -eq 'ED448'){$bits=456}
        else{
            # PowerShell 7 returns $null (5.1 throws) for keys it cannot load; the schema requires an integer, 0 = unknown.
            try{$keySize=$cert.PublicKey.Key.KeySize;if($keySize -is [int]){$bits=$keySize}}catch{}
        }
    }
    foreach($ext in $cert.Extensions){if($ext.Oid.Value -eq '2.5.29.19'){try{$bc=[Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($ext,$ext.Critical);$ca=$bc.CertificateAuthority}catch{Fail-Step 'basic_constraints'}}}
    $role=$null; try{$role=Usage-Role $cert}catch{Fail-Step 'key_usage'}
    $fields=Classification-Fields $class $role
    $fields+=@{key_bits=$bits;key_fingerprint=$fp;parameter_set=$parameterSet;certificate_fingerprint=(SHA256-Hex $cert.RawData);signature_algorithm=$cert.SignatureAlgorithm.FriendlyName;signature_family=$sigClass.algorithm;is_ca=$ca;certificate_expiry=$cert.NotAfter.ToUniversalTime().ToString('o');subject=$cert.Subject.Substring(0,[Math]::Min(300,$cert.Subject.Length));issuer=$cert.Issuer.Substring(0,[Math]::Min(300,$cert.Issuer.Length));evidence='X509_CERTIFICATE';confidence='CONFIRMED_ARTIFACT'}
    if($cert.NotAfter -ge $cert.NotBefore){$fields['validity_days']=[int][Math]::Floor(($cert.NotAfter-$cert.NotBefore).TotalDays)}
    $level=PQ-Level @($parameterSet,$keyName); if($level){$fields['pq_level']=$level}
    return $fields
}
function Inspect-Cert($cert,[string]$location,[string]$Purpose=''){
    if(!(Available)){return}
    $fields=Describe-Cert $cert
    if(!$Purpose){$Purpose='WINDOWS_CERT_STORE';if($fields.is_ca){$Purpose='CA_CERTIFICATE'}}
    $fields['purpose']=$Purpose;$fields['location']=$location
    $script:findings++; Emit 'finding' $fields
}

# Bind SSH validation and decoding to one non-reparse handle. Holding the parent without delete sharing also
# prevents ProgramData\ssh from being exchanged while CreateFile resolves the direct child.
function Initialize-SshReader {
if(-not ('BoundedSshFileReader' -as [type])){
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

public static class BoundedSshFileReader
{
    private const uint GenericRead = 0x80000000;
    private const uint FileReadAttributes = 0x00000080;
    private const uint ShareRead = 0x00000001;
    private const uint ShareWrite = 0x00000002;
    private const uint OpenExisting = 3;
    private const uint AttributeDirectory = 0x00000010;
    private const uint AttributeReparsePoint = 0x00000400;
    private const uint FlagOpenReparsePoint = 0x00200000;
    private const uint FlagBackupSemantics = 0x02000000;
    private const uint FlagSequentialScan = 0x08000000;

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeFileTime
    {
        public uint Low;
        public uint High;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleFileInformation
    {
        public uint FileAttributes;
        public NativeFileTime CreationTime;
        public NativeFileTime LastAccessTime;
        public NativeFileTime LastWriteTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string fileName, uint desiredAccess, uint shareMode, IntPtr securityAttributes,
        uint creationDisposition, uint flagsAndAttributes, IntPtr templateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(
        SafeFileHandle file, out ByHandleFileInformation information);

    private static SafeFileHandle OpenHandle(string path, uint access, uint sharing, uint flags)
    {
        SafeFileHandle handle = CreateFileW(path, access, sharing, IntPtr.Zero, OpenExisting, flags, IntPtr.Zero);
        if (!handle.IsInvalid) return handle;
        int error = Marshal.GetLastWin32Error();
        handle.Dispose();
        throw new Win32Exception(error);
    }

    private static ByHandleFileInformation GetInformation(SafeFileHandle handle)
    {
        ByHandleFileInformation information;
        if (!GetFileInformationByHandle(handle, out information))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        return information;
    }

    // Null means the path resolved to a reparse point, non-file object, changed object, or oversized file.
    public static string ReadAllText(string path, int maximumBytes)
    {
        if (path == null) throw new ArgumentNullException("path");
        if (maximumBytes < 1) throw new ArgumentOutOfRangeException("maximumBytes");

        string fullPath = Path.GetFullPath(path);
        string parentPath = Path.GetDirectoryName(fullPath);
        if (String.IsNullOrEmpty(parentPath)) throw new IOException("SSH file has no parent directory");

        using (SafeFileHandle parent = OpenHandle(
            parentPath, FileReadAttributes, ShareRead | ShareWrite,
            FlagOpenReparsePoint | FlagBackupSemantics))
        {
            ByHandleFileInformation parentInformation = GetInformation(parent);
            if ((parentInformation.FileAttributes & AttributeReparsePoint) != 0 ||
                (parentInformation.FileAttributes & AttributeDirectory) == 0) return null;

            // ShareRead omits write and delete sharing, so the checked object cannot be replaced or enlarged.
            using (SafeFileHandle file = OpenHandle(
                fullPath, GenericRead | FileReadAttributes, ShareRead,
                FlagOpenReparsePoint | FlagSequentialScan))
            {
                ByHandleFileInformation information = GetInformation(file);
                if ((information.FileAttributes & (AttributeReparsePoint | AttributeDirectory)) != 0) return null;
                ulong length = ((ulong)information.FileSizeHigh << 32) | information.FileSizeLow;
                if (length > (ulong)maximumBytes) return null;

                using (FileStream stream = new FileStream(file, FileAccess.Read, 4096, false))
                {
                    byte[] bytes = new byte[(int)length];
                    int offset = 0;
                    while (offset < bytes.Length)
                    {
                        int count = stream.Read(bytes, offset, bytes.Length - offset);
                        if (count == 0) return null;
                        offset += count;
                    }
                    if ((ulong)stream.Length != length) return null;
                    using (StreamReader reader = new StreamReader(new MemoryStream(bytes), Encoding.UTF8, true))
                        return reader.ReadToEnd();
                }
            }
        }
    }
}
'@
}
}

function Read-SshStrings([byte[]]$blob,[int]$count){
    $pos=0;$values=@()
    for($i=0;$i -lt $count;$i++){
        if($pos+4 -gt $blob.Length){throw 'bad SSH blob'}
        $n=([int64]$blob[$pos]*16777216)+([int64]$blob[$pos+1]*65536)+([int64]$blob[$pos+2]*256)+$blob[$pos+3];$pos+=4
        if($n -lt 1 -or $n -gt 16384 -or $pos+$n -gt $blob.Length){throw 'bad SSH length'}
        $values+= ,([byte[]]$blob[$pos..($pos+$n-1)]);$pos+=[int]$n
    }
    return @{values=$values;end=$pos}
}
$sshKeyBits=@{'ed25519'=256;'ed448'=456;'nistp256'=256;'nistp384'=384;'nistp521'=521}
function Inspect-SSH([string]$path){
    if(!(Test-TrustedSshPath $path $false)){$script:skipped++;return}
    try{
        Initialize-SshReader
        $text=[BoundedSshFileReader]::ReadAllText($path,16777216)
        if($null -eq $text){$script:skipped++;return}
        $all=@($text -split "`r?`n"); if($all.Count -gt 10000){$script:limits+='ssh_key_limit'}
        $lines=@($all | Select-Object -First 10000)
    }catch{Fail-Step 'ssh_key_read';return}
    foreach($line in $lines){
        # Only standard public-key and certificate records; comments and options are never emitted.
        $parts=$line.Trim() -split '\s+'
        if($parts.Count -lt 2 -or $parts[0] -notmatch '^(?:ssh|ecdsa|sk)-[a-z0-9@._-]+$'){continue}
        try{
            $keyType=$parts[0]; $blob=[Convert]::FromBase64String($parts[1])
            if([Text.Encoding]::ASCII.GetString((Read-SshStrings $blob 1).values[0]) -ne $keyType){throw 'bad SSH key type'}
            $isCert=$keyType.EndsWith('-cert-v01@openssh.com'); $class=Classify $keyType; $bits=0; $keyFp=''
            if($class.algorithm -eq 'RSA'){
                # Plain keys: type, e, n. Certificates: type, nonce, e, n, ...
                $count=3; if($isCert){$count=4}
                $parsed=Read-SshStrings $blob $count; $e=[byte[]]$parsed.values[$count-2]; $mod=[byte[]]$parsed.values[$count-1]
                if(!$isCert -and $parsed.end -ne $blob.Length){throw 'bad SSH key'}
                $bits=Bit-Length $mod; $keyFp=RSA-Fingerprint $mod $e
            } elseif($class.algorithm -eq 'DSA' -and !$isCert){
                $bits=Bit-Length ([byte[]](Read-SshStrings $blob 2).values[1])
            } else {
                foreach($k in $sshKeyBits.Keys){if($keyType.Contains($k)){$bits=$sshKeyBits[$k];break}}
            }
            if(!$isCert -and !$keyFp){$keyFp=SHA256-Hex $blob}  # equals OpenSSH's SHA256 fingerprint, hex-encoded
            $purpose='SSH_PUBLIC_KEY'; if($path -like '*ssh_host_*'){$purpose='SSH_HOST_KEY'}
            $evidence='SSH_PUBLIC_KEY'; if($isCert){$evidence='SSH_CERTIFICATE'}
            $fields=Classification-Fields $class 'signature'
            $fields+=@{key_bits=$bits;key_fingerprint=$keyFp;parameter_set=$keyType;purpose=$purpose;location=$path;evidence=$evidence;confidence='CONFIRMED_ARTIFACT'}
            if($isCert){$fields['certificate_fingerprint']=SHA256-Hex $blob}
            if(Available){$script:findings++;Emit 'finding' $fields}
        }catch{Fail-Step 'ssh_key_parse'}
    }
}

function Candidate([string]$location,[string]$evidence,[hashtable]$Fields){
    if(!(Available)){return}
    $Fields['location']=$location;$Fields['evidence']=$evidence;$Fields['confidence']='CANDIDATE';if(!$Fields.ContainsKey('purpose')){$Fields['purpose']='WINDOWS_CONFIG'}
    $script:candidates++; Emit 'candidate' $Fields
}
function Signal-Fields([string[]]$Names,[string]$Status){
    $f=@{assumption=(Join-Assumptions @($Names | ForEach-Object { (Classify $_).assumption }));quantum_status=$Status;role='key_establishment';parameter_set=(($Names -join ',')).Substring(0,[Math]::Min(200,($Names -join ',').Length))}
    $level=PQ-Level $Names; if($level -and $Status -in @('pq','hybrid')){$f['pq_level']=$level}
    return $f
}
function PostQuantum-Status([string[]]$Names){foreach($n in $Names){if((Classify $n).quantum_status -eq 'hybrid'){return 'hybrid'}};return 'pq'}
function Group-Signal([string]$location,[string[]]$Names){
    $known=@($Names | Where-Object { (Classify $_).quantum_status -ne 'unknown' }); if($known.Count -eq 0){return}
    $pq=@($known | Where-Object { (Classify $_).quantum_status -in @('pq','hybrid') })
    if($pq.Count){$f=Signal-Fields $pq (PostQuantum-Status $pq);$f['algorithm']=(Classify $pq[0]).algorithm;Candidate $location 'PQ_GROUP_CONFIG' $f}
    else{$f=Signal-Fields $known 'vulnerable';$f['algorithm']='CLASSICAL-KEX';Candidate $location 'CLASSICAL_GROUP_CONFIG' $f}
}
function Inspect-SshdConfig([string]$path,[string]$Side='server'){
    # Same guards as key files: ProgramData\ssh can be created by standard users on hosts without OpenSSH Server.
    if(!(Test-TrustedSshPath $path $false)){$script:skipped++;return}
    try{
        Initialize-SshReader
        $text=[BoundedSshFileReader]::ReadAllText($path,262144)
        if($null -eq $text){$script:skipped++;return}
    }catch{Fail-Step 'sshd_config_read';return}
    foreach($m in [regex]::Matches($text,'(?im)^[ \t]*KexAlgorithms[ \t=]+([^\s#]+)')){
        $raw=$m.Groups[1].Value; $mode=''; if('+-^'.Contains($raw.Substring(0,1))){$mode=$raw.Substring(0,1)}
        $names=@($raw.TrimStart('+','-','^').Split(',') | Where-Object { $_ -match '^[A-Za-z0-9@._+-]{1,80}$' })
        $pq=@($names | Where-Object { (Classify $_).quantum_status -in @('pq','hybrid') })
        # SSH negotiates the client's first algorithm the server also supports (RFC 4253, section 7.1), so a client list
        # counts as PQ only when a PQ or hybrid algorithm comes first among the known ones, as effective_kex_signal() in
        # the Python collector; a server offers PQ to every client that prefers it. Algorithms appended with + follow the
        # defaults, so they decide nothing for a client, and the built-in default is reported instead.
        $known=@($names | Where-Object { (Classify $_).quantum_status -ne 'unknown' })
        $clientFirstPq=$known.Count -and ((Classify $known[0]).quantum_status -in @('pq','hybrid'))
        if($Side -eq 'client' -and $mode -eq '+'){continue}
        if($mode -ne '-' -and $pq.Count -and ($Side -eq 'server' -or $clientFirstPq)){$f=Signal-Fields $pq (PostQuantum-Status $pq);$f['algorithm']=(Classify $pq[0]).algorithm;$f['purpose']='SSH_KEY';$script:kexSeen[$Side]=$true;Candidate $path 'PQ_KEX_CONFIG' $f}
        elseif($Side -eq 'client' -and $mode -in @('','^') -and $pq.Count){
            # The client prefers the classical algorithms before the first PQ one; the record lists only those, as
            # Effective-KexSignal does, so its fields agree with its vulnerable status.
            $first=[array]::IndexOf($names,$pq[0]); $preferred=@($names | Select-Object -First ([Math]::Max($first,1)))
            $f=Signal-Fields $preferred 'vulnerable';$f['algorithm']='CLASSICAL-KEX';$f['purpose']='SSH_KEY';$script:kexSeen[$Side]=$true;Candidate $path 'CLASSICAL_KEX_CONFIG' $f
        }
        elseif(($mode -eq '' -and $names.Count) -or ($mode -eq '-' -and $pq.Count)){
            # An explicit list replaces OpenSSH's defaults, so omitting hybrid PQ here disables it.
            $shown=$names; if($mode -eq '-'){$shown=$pq}
            $f=Signal-Fields $shown 'vulnerable';$f['algorithm']='CLASSICAL-KEX';$f['purpose']='SSH_KEY';$script:kexSeen[$Side]=$true;Candidate $path 'CLASSICAL_KEX_CONFIG' $f
        }
    }
}
function Get-InboxCmdlet([string]$Module,[string]$Name){
    $moduleRoot=Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\Modules'
    $manifest=Join-Path $moduleRoot "$Module\$Module.psd1"
    if(Test-Path -LiteralPath $manifest -PathType Leaf){
        try{
            $inbox=Microsoft.PowerShell.Core\Import-Module -Name $manifest -PassThru -ErrorAction Stop
            return $inbox.ExportedCmdlets[$Name]
        }catch{return $null}
    }
}
function Inspect-Schannel {
    # Static RSA key exchange has no forward secrecy: recorded sessions fall to any future break of the server key.
    $tlsCipherSuiteCmd=Get-InboxCmdlet 'TLS' 'Get-TlsCipherSuite'
    if($tlsCipherSuiteCmd){
        try{
            $static=@(& $tlsCipherSuiteCmd | Where-Object { $_.Name -like 'TLS_RSA_WITH_*' } | ForEach-Object { $_.Name })
            if($static.Count){Candidate 'Schannel:CipherSuites' 'STATIC_RSA_KEX_CONFIG' @{algorithm='RSA';assumption='factoring';quantum_status='vulnerable';role='key_establishment';parameter_set=(($static | Select-Object -First 6) -join ',')}}
        }catch{Fail-Step 'schannel_cipher_suites'}
    }
    $tlsEccCurveCmd=Get-InboxCmdlet 'TLS' 'Get-TlsEccCurve'
    if($tlsEccCurveCmd){
        try{Group-Signal 'Schannel:EccCurves' ([string[]]@(& $tlsEccCurveCmd | ForEach-Object { [string]$_ }))}catch{Fail-Step 'schannel_curves'}
    }
}

$efiCertX509=[guid]'a5c059a1-94e4-4aa7-87b5-ab155c2bf072'
function Efi-SignatureCerts([byte[]]$Blob){
    # DER certificates from a UEFI EFI_SIGNATURE_LIST sequence (UEFI spec, section 32.4.1).
    $certs=@();$pos=0
    while($pos+28 -le $Blob.Length){
        $type=[guid]::new([byte[]]$Blob[$pos..($pos+15)])
        $listSize=[BitConverter]::ToUInt32($Blob,$pos+16);$headerSize=[BitConverter]::ToUInt32($Blob,$pos+20);$sigSize=[BitConverter]::ToUInt32($Blob,$pos+24)
        if($listSize -lt 28 -or $pos+$listSize -gt $Blob.Length -or $sigSize -le 16){break}
        if($type -eq $efiCertX509){
            $entry=$pos+28+$headerSize
            while($entry+$sigSize -le $pos+$listSize){$certs+= ,([byte[]]$Blob[($entry+16)..($entry+$sigSize-1)]);$entry+=$sigSize}
        }
        $pos+=$listSize
    }
    return ,$certs
}
function Inspect-SecureBoot {
    # Firmware trust anchors (PK, KEK, db) are migration-critical. Reading them needs SYSTEM on a UEFI host.
    $secureBootCmd=Get-InboxCmdlet 'SecureBoot' 'Get-SecureBootUEFI'
    if(!$secureBootCmd){return}
    foreach($name in @('PK','KEK','db')){
        if(!(Available)){return}
        $variable=$null; try{$variable = & $secureBootCmd -Name $name}catch{continue}  # legacy BIOS or Secure Boot unsupported
        if(!$variable -or !$variable.Bytes){continue}
        $script:roots+=('UEFI:'+$name)
        foreach($der in (Efi-SignatureCerts ([byte[]]$variable.Bytes))){
            if(!(Available)){return}
            try{$cert=[Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$der);try{Inspect-Cert $cert ('UEFI:'+$name) 'SECURE_BOOT'}finally{$cert.Dispose()}}catch{Fail-Step 'secure_boot_cert'}
        }
    }
}
function Inspect-HttpSysBindings {
    # HTTP.sys TLS bindings (IIS, WinRM HTTPS, AD FS and others) from the registry, which is locale independent unlike netsh output.
    $base='HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
    foreach($kind in @('SslBindingInfo','SslSniBindingInfo')){
        $key=$base+'\'+$kind  # string join: Join-Path throws when the registry drive is absent
        if(!(Test-Path -LiteralPath $key)){continue}
        foreach($binding in @(Get-ChildItem -LiteralPath $key -ErrorAction SilentlyContinue)){
            if(!(Available) -or $script:bindings -ge $maxBindings){return}
            try{
                $values=Get-ItemProperty -LiteralPath $binding.PSPath
                if(!$values.SslCertHash){continue}
                $thumb=([BitConverter]::ToString([byte[]]$values.SslCertHash)).Replace('-','')
                $storeName='MY'; if($values.SslCertStoreName){$storeName=[string]$values.SslCertStoreName}
                $store=[Security.Cryptography.X509Certificates.X509Store]::new($storeName,[Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
                try{
                    $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly -bor [Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly)
                    $match=$store.Certificates.Find([Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint,$thumb,$false)
                    if($match.Count -eq 0){continue}
                    $described=Describe-Cert $match[0]; $f=@{}
                    foreach($k in @('algorithm','assumption','quantum_status','role','key_bits','key_fingerprint','certificate_fingerprint','parameter_set','pq_level')){if($described.ContainsKey($k)){$f[$k]=$described[$k]}}
                    $f['binding']='HTTP.sys:'+$binding.PSChildName; $f['purpose']='TLS_SERVICE'
                    $script:bindings++; Candidate ('Cert:\LocalMachine\'+$storeName+'\'+$thumb) 'TLS_SERVICE_BINDING' $f
                }finally{$store.Close()}
            }catch{Fail-Step 'http_sys_bindings'}
        }
    }
}
function Run-Version([string]$exe,[string]$arguments,[int]$MaxChars=4096){
    # Process API instead of '2>&1': PowerShell 5.1 turns native stderr into terminating errors under 'Stop'.
    try{
        $psi=New-Object Diagnostics.ProcessStartInfo $exe,$arguments
        $psi.UseShellExecute=$false;$psi.RedirectStandardInput=$true;$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true;$psi.CreateNoWindow=$true
        # Asynchronous reads: a process that never exits cannot block the script before the timeout, and output is capped.
        # Stdin is closed at once: under RemoteOps an inherited stdin can keep OpenSSH waiting.
        $p=[Diagnostics.Process]::Start($psi);$p.StandardInput.Close();$stdout=$p.StandardOutput.ReadToEndAsync();$stderr=$p.StandardError.ReadToEndAsync()
        if(!$p.WaitForExit(5000)){try{$p.Kill()}catch{};return ''}
        $out=$stdout.Result+$stderr.Result; return $out.Substring(0,[Math]::Min($MaxChars,$out.Length))
    }catch{Fail-Step 'subprocess';return ''}
}
function Kex-List([string]$Text){
    # 'ssh -G' prints the effective KexAlgorithms in preference order; only that line is read.
    if($Text -match '(?im)^kexalgorithms[ \t]+(\S+)'){return @($Matches[1].Split(',') | Where-Object { $_ -match '^[A-Za-z0-9@._+-]{1,80}$' })}
    return @()
}
function Effective-KexSignal([string]$Location,[string[]]$Names,[string]$Side,[string]$Purpose,[switch]$Default){
    # SSH negotiates the client's first algorithm the server also supports (RFC 4253, section 7.1), so a client counts as PQ
    # only when a PQ or hybrid algorithm comes first; a server offers PQ to every client that prefers it. Same rule as Unix.
    # -Default: the list is the build's compiled-in default, reported as *_DEFAULT rather than *_CONFIG evidence.
    $known=@($Names | Where-Object { (Classify $_).quantum_status -ne 'unknown' }); if($known.Count -eq 0){return}
    $suffix='_CONFIG'; if($Default){$suffix='_DEFAULT'}; $script:kexSeen[$Side]=$true
    $pq=@($known | Where-Object { (Classify $_).quantum_status -in @('pq','hybrid') })
    if($pq.Count -and ($Side -eq 'server' -or $pq -contains $known[0])){$f=Signal-Fields $pq (PostQuantum-Status $pq);$f['algorithm']=(Classify $pq[0]).algorithm;$f['purpose']=$Purpose;Candidate $Location ('PQ_KEX'+$suffix) $f;return}
    $preferred=$known; if($pq.Count){$preferred=@($known[0..([Array]::IndexOf($known,$pq[0])-1)])}
    $f=Signal-Fields $preferred 'vulnerable';$all=$known -join ',';$f['parameter_set']=$all.Substring(0,[Math]::Min(200,$all.Length));$f['algorithm']='CLASSICAL-KEX';$f['purpose']=$Purpose
    Candidate $Location ('CLASSICAL_KEX'+$suffix) $f
}
function Component([string]$name,[string]$version,[string]$location,[string]$evidence='CRYPTO_LIBRARY',$PqCapable=$null,[switch]$NoFloor){
    if($script:components -ge $maxComponents){if($script:limits -notcontains 'component_limit'){$script:limits+='component_limit'};return}
    $f=@{component=$name;component_version=$version;location=$location;evidence=$evidence;confidence='CONFIRMED_ARTIFACT'}
    # First upstream releases that ship a NIST PQC or hybrid PQ algorithm by default ("quantum ready").
    # NoFloor: the build's compiled-in list is unknown, so pq_capable is left out rather than guessed from the version.
    $floor=$null; if($NoFloor){}elseif($name -like 'openssh*'){$floor=[version]'9.0.0'}elseif($name -like 'openssl*'){$floor=[version]'3.5.0'}
    # An observed default list beats the version floor: Win32-OpenSSH 9.5 ships no sntrup761 or ML-KEM at all.
    if($null -ne $PqCapable){$f['pq_capable']=[bool]$PqCapable}
    elseif($floor -and $version -match '(\d+)\.(\d+)(?:\.(\d+))?'){
        $patch='0'; if($Matches[3]){$patch=$Matches[3]}
        $f['pq_capable']=([version]('{0}.{1}.{2}' -f $Matches[1],$Matches[2],$patch) -ge $floor)
    }
    if($name -eq 'openssh' -and !$script:sshVersion){$script:sshVersion=@($version,$location)}
    $script:components++; Emit 'component' $f
}
# Built-in defaults, so a host with no explicit KexAlgorithms is not shown as classical: OpenSSH prefers hybrid
# sntrup761x25519 from 9.0 and adds mlkem768x25519 from 9.9 (the Windows 10 inbox 8.1p1 is classical only). The version
# table is a fallback: the compiled-in list read with 'ssh -G' wins, since Win32-OpenSSH 9.5 ships no sntrup761 or ML-KEM.
# A server default needs sshd.exe (Sshd-Path); ProgramData\ssh\sshd_config alone can be left over or created by any user.
function Sshd-Path {
    # OpenSSH Server is System32\OpenSSH\sshd.exe as a Windows capability and %ProgramFiles%\OpenSSH\sshd.exe from the MSI
    # or winget package; the sshd service's ImagePath names the registered one (registry read only, no WMI). Presence only:
    # sshd.exe is never run (sshd -T can block for seconds on Windows Server), so no path here is executed.
    # The registered service names the sshd that actually runs, so it is checked first; the fixed locations are a fallback
    # (no service entry, or a stale ImagePath). Otherwise an inbox System32 sshd.exe next to an MSI service would be judged.
    $candidates=@()
    $service='HKLM:\SYSTEM\CurrentControlSet\Services\sshd'
    try{
        if([Environment]::OSVersion.Platform -eq 'Win32NT' -and (Test-Path -LiteralPath $service)){
            $image=[Environment]::ExpandEnvironmentVariables([string](Get-ItemProperty -LiteralPath $service -Name ImagePath -ErrorAction Stop).ImagePath).Trim() -replace '^\\\?\?\\',''
            # Quoted path, or an unquoted one up to '.exe'; service arguments are dropped.
            if($image -match '^"([^"]+)"' -or $image -match '^(.+?\.exe)(?:\s|$)'){$candidates+=$Matches[1]}
        }
    }catch{}  # no readable service entry: the fixed locations still apply
    if($env:windir){$candidates+=Join-Path $env:windir 'System32\OpenSSH\sshd.exe'}
    if($env:ProgramFiles){$candidates+=Join-Path $env:ProgramFiles 'OpenSSH\sshd.exe'}
    foreach($candidate in $candidates){
        if([IO.Path]::GetFileName($candidate) -eq 'sshd.exe' -and (Test-Path -LiteralPath $candidate -PathType Leaf)){return $candidate}
    }
    return $null
}
function Binary-Version([string]$path){
    # The PE version resource of a binary, read without running it: @(FileVersion, OpenSSH version from ProductVersion).
    try{$info=(Get-Item -LiteralPath $path -ErrorAction Stop).VersionInfo}catch{return @('','')}
    $openssh=''; if([string]$info.ProductVersion -match 'OpenSSH_(?:for_Windows_)?([^\s,]+)'){$openssh=$Matches[1]}
    return @([string]$info.FileVersion,$openssh)
}
function Default-Kex {
    # The server default comes from the compiled-in list read with the System32 ssh.exe, so it is reported only when
    # sshd.exe is the same build (equal PE FileVersion, or equal OpenSSH version when a FileVersion is missing). A separate
    # install such as %ProgramFiles%\OpenSSH-Win64 next to the inbox client is a different build with its own list, which
    # is never read (sshd.exe is not run): it is reported as an openssh-server component with its own version and no
    # key-exchange verdict, instead of the client build's list under the wrong version.
    $sshdExe=Sshd-Path; $sshdSameBuild=$false
    if($sshdExe){
        $sshdInfo=Binary-Version $sshdExe; $sshInfo=@('','')
        if($script:sshVersion){$sshInfo=Binary-Version $script:sshVersion[1]}
        if($sshdInfo[0] -and $sshInfo[0]){$sshdSameBuild=($sshdInfo[0] -eq $sshInfo[0])}
        elseif($sshdInfo[1] -and $script:sshVersion){$sshdSameBuild=($sshdInfo[1] -eq $script:sshVersion[0])}
        if(!$sshdSameBuild -and !$script:kexSeen['server']){
            $sshdVersion=$sshdInfo[1]; if(!$sshdVersion){$sshdVersion=$sshdInfo[0]}
            if($sshdVersion){Component 'openssh-server' $sshdVersion $sshdExe -NoFloor}
        }
    }
    if(!$script:sshVersion -or $script:sshVersion[0] -notmatch '(\d+)\.(\d+)(?:\.(\d+))?'){return}
    # Defaults come only from the compiled-in list ssh -G -F NUL printed. Vendor builds differ from upstream (Win32-OpenSSH
    # 9.5 ships no PQ key exchange), so the OpenSSH version alone gives no verdict here; the ssh component still reports it.
    foreach($side in @('server','client')){
        if($script:kexSeen[$side] -or ($side -eq 'server' -and !$sshdSameBuild)){continue}
        $path=$script:sshVersion[1]; if($side -eq 'server'){$path=$sshdExe}
        $location='{0} (OpenSSH {1} built-in default, {2})' -f $path,$script:sshVersion[0],$side
        if($script:sshDefaults.Count){Effective-KexSignal $location $script:sshDefaults $side 'SSH_KEY' -Default}
    }
}
function Inspect-Components {
    try{
        $cv=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        if($cv.CurrentBuild){Component 'windows' ('{0}.{1}' -f $cv.CurrentBuild,$cv.UBR) ([string]$cv.DisplayVersion) 'OS_BUILD'}
    }catch{Fail-Step 'os_build'}
    $sshExe=$null; if($env:windir){$sshExe=Join-Path $env:windir 'System32\OpenSSH\ssh.exe'}
    if($sshExe -and (Test-Path -LiteralPath $sshExe -PathType Leaf)){
        if((Run-Version $sshExe '-V') -match 'OpenSSH_(?:for_Windows_)?([^\s,]+)'){
            $sshVer=$Matches[1]; $pqDefault=$null
            # Compiled-in defaults only (-F NUL): ProgramData\ssh can be created by standard users, so its ssh_config is never
            # evaluated as SYSTEM (an explicit list there is reported from the file and replaces this record). sshd -T is not
            # run: it can block for seconds on Windows Server. CanonicalizeHostname=no, as on Unix: no DNS lookups.
            $script:sshDefaults=@(Kex-List (Run-Version $sshExe '-G -o CanonicalizeHostname=no -F NUL localhost' 65536))
            if($script:sshDefaults.Count){
                $pqDefault=[bool]@($script:sshDefaults | Where-Object { (Classify $_).quantum_status -in @('pq','hybrid') }).Count
                if(!$script:kexSeen['client']){Effective-KexSignal 'OpenSSH:client-defaults' $script:sshDefaults 'client' 'SSH_CLIENT' -Default}
            }
            Component 'openssh' $sshVer $sshExe -PqCapable $pqDefault
        }
    }
    # openssl.exe found on PATH may sit in a user-writable directory, so it is never executed as SYSTEM: read the PE version resource instead.
    $openssl=Get-Command openssl.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if($openssl){try{$version=[string](Get-Item -LiteralPath $openssl.Source).VersionInfo.ProductVersion;if($version -match '\d+\.\d+'){Component 'openssl' $version $openssl.Source}}catch{Fail-Step 'openssl_version'}}
}

try {
    foreach($storeName in @('My','Root','CA','TrustedPublisher','TrustedPeople','WebHosting','Remote Desktop')){
        if(!(Available)){break}
        # Optional stores such as WebHosting and Remote Desktop exist only when a role creates them; absence is not an error.
        if([Environment]::OSVersion.Platform -eq 'Win32NT' -and !(Test-Path -LiteralPath ('HKLM:\SOFTWARE\Microsoft\SystemCertificates\'+$storeName))){continue}
        $store=[Security.Cryptography.X509Certificates.X509Store]::new($storeName,[Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
        try{
            $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly -bor [Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly);$roots+=('Cert:\LocalMachine\'+$storeName)
            foreach($cert in $store.Certificates){if(!(Available)){break};try{Inspect-Cert $cert ('Cert:\LocalMachine\'+$storeName+'\'+$cert.Thumbprint)}catch{Fail-Step 'cert_store_cert'}finally{$cert.Dispose()}}
        }catch{Fail-Step 'cert_store_open'}finally{$store.Close()}
    }
    $ssh=$null; if($env:ProgramData){$ssh=Join-Path $env:ProgramData 'ssh'}
    if($ssh -and (Test-Path -LiteralPath $ssh -PathType Container) -and (Available)){
        if(!(Test-TrustedSshPath $ssh $true)){$skipped++}
        else{
            $roots+=$ssh; $enumerator=$null
            try{
                # EnumerateFiles is lazy: Available is checked before MoveNext, so no entry beyond the cap is discovered.
                $enumerator=[IO.Directory]::EnumerateFiles($ssh,'*.pub',[IO.SearchOption]::TopDirectoryOnly).GetEnumerator()
                while((Available) -and $files -lt $maxFiles -and $enumerator.MoveNext()){Inspect-SSH ([string]$enumerator.Current);$files++}
            }catch{Fail-Step 'ssh_enumeration'}finally{if($enumerator -is [IDisposable]){$enumerator.Dispose()}}
            $sshd=Join-Path $ssh 'sshd_config'
            if((Available) -and (Test-Path -LiteralPath $sshd -PathType Leaf)){Inspect-SshdConfig $sshd 'server';$files++}
            $sshClient=Join-Path $ssh 'ssh_config'
            if((Available) -and (Test-Path -LiteralPath $sshClient -PathType Leaf)){Inspect-SshdConfig $sshClient 'client';$files++}
        }
    }
    if(Available){Inspect-Schannel}
    if(Available){Inspect-HttpSysBindings}
    if(Available){Inspect-SecureBoot}
    if(Available){Inspect-Components}
    if(Available){Default-Kex}
    # Optional native event 5061 is handled in the separate dashboard; do not enable auditing here.
    if($timer.Elapsed.TotalSeconds -ge $maxSeconds){$limits+='time_limit'};if($files -ge $maxFiles){$limits+='file_limit'};if(($findings+$candidates) -ge $maxRecords){$limits+='record_limit'}
    Emit 'summary' @{scan_status=$(if($errors -or $skipped -or $limits.Count){'PARTIAL'}else{'COMPLETE_BOUNDED'});files_scanned=$files;findings=$findings;candidates=$candidates;components=$components;errors=$errors;skipped=$skipped;limits=$(if($limits.Count){($limits | Sort-Object -Unique) -join ','}else{'none'});scope='bounded_public_metadata';roots=($roots -join ';');duration_seconds=[Math]::Round($timer.Elapsed.TotalSeconds,2);collector_version=$collectorVersion;error_sources=$(if($errorSources.Count){($errorSources | Sort-Object) -join ','}else{'none'})}
    Finish-Output; exit $exitCode
}catch{if(-not $script:summaryEmitted){Emit 'summary' @{scan_status='FAILED';errors=($errors+1);scope='bounded_public_metadata';limits='unexpected_error';collector_version=$collectorVersion;error_sources=((@($errorSources)+'unexpected_error' | Sort-Object -Unique) -join ',')}};Finish-Output;exit 1}
