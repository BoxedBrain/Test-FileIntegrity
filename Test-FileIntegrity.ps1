<#
.SYNOPSIS
Validates a file against a companion hash file and verifies available signatures.

.DESCRIPTION
This script:
- Uses an explicitly provided hash file path, or locates a companion hash file automatically.
- Extracts the expected hash and file name from the hash file.
- Compares the expected hash to the actual file hash.
- Evaluates the file's Authenticode signature when applicable.
- Verifies the hash file PGP signature with gpg when available.

Companion file discovery order when -HashFilePath is not supplied:
1. Exact expected file name:
   <file path>.<algorithm>.txt

2. Other likely hash files in the same directory that:
   - start with the file name
   - contain the selected algorithm name
   - end with .txt, .asc, or .sig

.PARAMETER FilePath
Path to the file to validate.

.PARAMETER Algorithm
Hash algorithm used in the companion hash file.
Defaults to SHA512.

.PARAMETER HashFilePath
Optional path to the hash file.
When provided, automatic hash file discovery is skipped.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$FilePath,

    [ValidateSet('SHA256', 'SHA384', 'SHA512', 'MD5', 'SHA1')]
    [string]$Algorithm = 'SHA512',

    [ValidateNotNullOrEmpty()]
    [string]$HashFilePath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-ExpectedHashLength {
    param([Parameter(Mandatory)][string]$Algorithm)

    switch ($Algorithm.ToUpperInvariant()) {
        'MD5'    { return 32 }
        'SHA1'   { return 40 }
        'SHA256' { return 64 }
        'SHA384' { return 96 }
        'SHA512' { return 128 }
        default  { throw "Unsupported hash algorithm: $Algorithm" }
    }
}

function Find-HashFile {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)][string]$Algorithm
    )

    $directory = Split-Path -Path $FilePath -Parent
    $fileName  = Split-Path -Path $FilePath -Leaf
    $algoLower = $Algorithm.ToLowerInvariant()

    $preferredPath = "$FilePath.$algoLower.txt"
    if (Test-Path -Path $preferredPath -PathType Leaf) {
        return $preferredPath
    }

    $candidates = Get-ChildItem -Path $directory -File | Where-Object {
        $_.Name -like "$fileName*" -and
        $_.Name.ToLowerInvariant().Contains($algoLower) -and
        $_.Extension -in '.txt', '.asc', '.sig'
    } | Sort-Object Name

    switch ($candidates.Count) {
        0 { throw "No companion hash file found for '$FilePath' using '$Algorithm'." }
        1 { return $candidates[0].FullName }
        default {
            $names = $candidates.Name -join ', '
            throw "Multiple possible companion hash files found: $names"
        }
    }
}

function Get-HashFileInfo {
    param(
        [Parameter(Mandatory)][string]$HashFilePath,
        [Parameter(Mandatory)][string]$Algorithm
    )

    $expectedLength = Get-ExpectedHashLength -Algorithm $Algorithm
    $pattern = "^([0-9a-fA-F]{$expectedLength})\s+(.+)$"

    foreach ($line in Get-Content -Path $HashFilePath) {
        $match = [regex]::Match($line, $pattern)
        if ($match.Success) {
            return [pscustomobject]@{
                ExpectedHash       = $match.Groups[1].Value.ToLowerInvariant()
                ReferencedFileName = $match.Groups[2].Value.Trim()
                RawLine            = $line
            }
        }
    }

    throw "No valid $Algorithm hash line found in '$HashFilePath'."
}

function Test-PgpSignature {
    param([Parameter(Mandatory)][string]$Path)

    $gpg = Get-Command -Name gpg -ErrorAction SilentlyContinue
    if (-not $gpg) {
        return [pscustomobject]@{
            GpgInstalled = $false
            IsValid      = $false
            State        = 'Skipped'
            Message      = 'gpg executable not found in PATH.'
            Output       = 'gpg executable not found in PATH.'
        }
    }

    $outputLines = & $gpg.Source --verify $Path 2>&1
    $outputText  = $outputLines -join [Environment]::NewLine
    $exitCode    = $LASTEXITCODE

    $missingKeyPatterns = @(
        'No public key',
        'Can''t check signature: No public key',
        'signatur kann nicht gepr',
        'kein .*ffentlicher schl'
    )

    $badSigPatterns = @(
        'BAD signature',
        'Ungültige Signatur',
        'Falsche Signatur'
    )

    $hasMissingKey = $false
    foreach ($pattern in $missingKeyPatterns) {
        if ($outputText -match $pattern) {
            $hasMissingKey = $true
            break
        }
    }

    $hasBadSignature = $false
    foreach ($pattern in $badSigPatterns) {
        if ($outputText -match $pattern) {
            $hasBadSignature = $true
            break
        }
    }

    if ($exitCode -eq 0) {
        return [pscustomobject]@{
            GpgInstalled = $true
            IsValid      = $true
            State        = 'Valid'
            Message      = 'PGP signature is valid.'
            Output       = $outputText
        }
    }

    if ($hasMissingKey) {
        return [pscustomobject]@{
            GpgInstalled = $true
            IsValid      = $false
            State        = 'MissingKey'
            Message      = 'PGP signature could not be verified because the signer public key is not available in the local GPG keyring.'
            Output       = $outputText
        }
    }

    if ($hasBadSignature) {
        return [pscustomobject]@{
            GpgInstalled = $true
            IsValid      = $false
            State        = 'Invalid'
            Message      = 'PGP signature is present but invalid.'
            Output       = $outputText
        }
    }

    return [pscustomobject]@{
        GpgInstalled = $true
        IsValid      = $false
        State        = 'Error'
        Message      = "PGP verification did not succeed. gpg exit code: $exitCode"
        Output       = $outputText
    }
}

function Get-AuthenticodeEvaluation {
    param([Parameter(Mandatory)][string]$FilePath)

    $signature = Get-AuthenticodeSignature -FilePath $FilePath

    $signerSubject = $null
    $signerIssuer = $null
    $timeStampSubject = $null

    if ($signature.SignerCertificate) {
        $signerSubject = $signature.SignerCertificate.Subject
        $signerIssuer = $signature.SignerCertificate.Issuer
    }

    if ($signature.TimeStamperCertificate) {
        $timeStampSubject = $signature.TimeStamperCertificate.Subject
    }

    $isApplicable = $false
    $isValid = $false
    $state = 'NotEvaluated'
    $message = 'Authenticode status could not be determined.'

    switch ($signature.Status) {
        'Valid' {
            $isApplicable = $true
            $isValid = $true
            $state = 'Valid'
            $message = 'Authenticode signature is valid.'
        }
        'NotSigned' {
            $isApplicable = $false
            $isValid = $false
            $state = 'NotSigned'
            $message = 'File is not Authenticode-signed. Validation not required.'
        }
        default {
            if ($signature.SignerCertificate -or $signature.Status -ne 'NotSigned') {
                $isApplicable = $true
                $state = 'Invalid'
                $message = "Authenticode signature is present but not valid. Status: $($signature.Status)"
            }
            else {
                $isApplicable = $false
                $state = 'NotApplicable'
                $message = "Authenticode validation is not applicable. Status: $($signature.Status)"
            }
        }
    }

    [pscustomobject]@{
        Status           = $signature.Status
        State            = $state
        IsApplicable     = $isApplicable
        IsValid          = $isValid
        Message          = $message
        SignerSubject    = $signerSubject
        SignerIssuer     = $signerIssuer
        TimeStampSubject = $timeStampSubject
    }
}

function Test-FileIntegrity {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)][string]$Algorithm,
        [string]$HashFilePath
    )

    if (-not (Test-Path -Path $FilePath -PathType Leaf)) {
        throw "File not found: $FilePath"
    }

    $resolvedHashFilePath = $HashFilePath
    $hashFileSource = 'Provided'

    if (-not $resolvedHashFilePath) {
        $resolvedHashFilePath = Find-HashFile -FilePath $FilePath -Algorithm $Algorithm
        $hashFileSource = 'Discovered'
    }
    elseif (-not (Test-Path -Path $resolvedHashFilePath -PathType Leaf)) {
        throw "Hash file not found: $resolvedHashFilePath"
    }

    $hashInfo = Get-HashFileInfo -HashFilePath $resolvedHashFilePath -Algorithm $Algorithm
    $actualHash = (Get-FileHash -Path $FilePath -Algorithm $Algorithm).Hash.ToLowerInvariant()
    $actualFileName = Split-Path -Path $FilePath -Leaf
    $auth = Get-AuthenticodeEvaluation -FilePath $FilePath
    $pgp = Test-PgpSignature -Path $resolvedHashFilePath

    [pscustomobject]@{
        FilePath                 = $FilePath
        HashAlgorithm            = $Algorithm
        HashFilePath             = $resolvedHashFilePath
        HashFileSource           = $hashFileSource

        ReferencedFileName       = $hashInfo.ReferencedFileName
        ActualFileName           = $actualFileName
        FileNameMatches          = ($hashInfo.ReferencedFileName -eq $actualFileName)

        ExpectedHash             = $hashInfo.ExpectedHash
        ActualHash               = $actualHash
        HashMatches              = ($hashInfo.ExpectedHash -eq $actualHash)

        AuthenticodeStatus       = $auth.Status
        AuthenticodeState        = $auth.State
        AuthenticodeApplicable   = $auth.IsApplicable
        AuthenticodeValid        = $auth.IsValid
        AuthenticodeMessage      = $auth.Message
        SignerSubject            = $auth.SignerSubject
        SignerIssuer             = $auth.SignerIssuer
        TimeStampSubject         = $auth.TimeStampSubject

        GpgInstalled             = $pgp.GpgInstalled
        PgpSignatureValid        = $pgp.IsValid
        PgpSignatureState        = $pgp.State
        PgpVerificationMessage   = $pgp.Message
        PgpVerificationOutput    = $pgp.Output
    }
}

function Write-CheckLine {
    param(
        [Parameter(Mandatory)][string]$Tag,
        [Parameter(Mandatory)][string]$Color,
        [Parameter(Mandatory)][string]$Text
    )

    Write-Host '  [' -NoNewline
    Write-Host $Tag -ForegroundColor $Color -NoNewline
    Write-Host "] $Text"
}

try {

$result = Test-FileIntegrity -FilePath $FilePath -Algorithm $Algorithm -HashFilePath $HashFilePath
$result | Format-List

$checks = @()

# Hash validation
if ($result.HashMatches) {
    $checks += [pscustomobject]@{ Name = "Hash validation ($Algorithm)"; Status = 'Pass'; Detail = '' }
}
else {
    $checks += [pscustomobject]@{ Name = "Hash validation ($Algorithm)"; Status = 'Fail'; Detail = 'Hash mismatch' }
}

# File name match
if ($result.FileNameMatches) {
    $checks += [pscustomobject]@{ Name = 'File name match'; Status = 'Pass'; Detail = '' }
}
else {
    $checks += [pscustomobject]@{ Name = 'File name match'; Status = 'Warn'; Detail = 'Referenced name does not match actual file name' }
}

# Authenticode signature
if ($result.AuthenticodeApplicable) {
    if ($result.AuthenticodeValid) {
        $checks += [pscustomobject]@{ Name = 'Authenticode signature'; Status = 'Pass'; Detail = '' }
    }
    else {
        $checks += [pscustomobject]@{ Name = 'Authenticode signature'; Status = 'Fail'; Detail = $result.AuthenticodeMessage }
    }
}
else {
    $checks += [pscustomobject]@{ Name = 'Authenticode signature'; Status = 'Skip'; Detail = $result.AuthenticodeMessage }
}

# PGP signature
switch ($result.PgpSignatureState) {
    'Valid' {
        $checks += [pscustomobject]@{ Name = 'PGP signature'; Status = 'Pass'; Detail = '' }
    }
    'Invalid' {
        $checks += [pscustomobject]@{ Name = 'PGP signature'; Status = 'Fail'; Detail = 'Signature is present but invalid' }
    }
    'MissingKey' {
        $checks += [pscustomobject]@{ Name = 'PGP signature'; Status = 'Warn'; Detail = 'Signer public key not in keyring' }
    }
    'Error' {
        $checks += [pscustomobject]@{ Name = 'PGP signature'; Status = 'Warn'; Detail = $result.PgpVerificationMessage }
    }
    'Skipped' {
        $checks += [pscustomobject]@{ Name = 'PGP signature'; Status = 'Skip'; Detail = $result.PgpVerificationMessage }
    }
}

# Print summary
$tagColors = @{ Pass = 'Green'; Fail = 'Red'; Warn = 'Yellow'; Skip = 'DarkGray' }

Write-Host ''
Write-Host '--- Validation Summary ---'

foreach ($check in $checks) {
    $label = $check.Name
    if ($check.Detail) {
        $label += " - $($check.Detail)"
    }
    Write-CheckLine -Tag $check.Status.ToUpperInvariant() -Color $tagColors[$check.Status] -Text $label
}

$passCount = @($checks | Where-Object { $_.Status -eq 'Pass' }).Count
$failCount = @($checks | Where-Object { $_.Status -eq 'Fail' }).Count
$warnCount = @($checks | Where-Object { $_.Status -eq 'Warn' }).Count
$skipCount = @($checks | Where-Object { $_.Status -eq 'Skip' }).Count
$definitiveTotal = $passCount + $failCount

$summaryParts = @("$passCount/$definitiveTotal checks passed")
if ($warnCount -gt 0) { $summaryParts += "$warnCount warning$(if ($warnCount -gt 1) { 's' })" }
if ($skipCount -gt 0) { $summaryParts += "$skipCount skipped" }

$summaryLine = $summaryParts -join ', '
$summaryColor = if ($failCount -gt 0) { 'Red' } else { 'Green' }

Write-Host ''
Write-Host $summaryLine -ForegroundColor $summaryColor

if ($failCount -gt 0) {
    exit 1
}

}
catch {
    Write-Error $_.Exception.Message
    exit 1
}