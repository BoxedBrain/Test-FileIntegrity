# Test-FileIntegrity

PowerShell script that validates file integrity by comparing a file against a companion hash file. Optionally verifies Authenticode signatures and PGP signatures.

## Features

- Hash validation using SHA256, SHA384, SHA512, MD5, or SHA1 (default: SHA512)
- Automatic companion hash file discovery
- Windows Authenticode signature evaluation
- PGP signature verification via GPG

## Prerequisites

- PowerShell 5.1+
- (Optional) GPG for PGP signature verification:
  ```powershell
  winget install -e --id GnuPG.Gpg4win
  ```

## Usage

```powershell
# Basic usage (auto-discovers hash file, uses SHA512)
.\Test-FileIntegrity.ps1 -FilePath .\installer.exe

# Specify algorithm
.\Test-FileIntegrity.ps1 -FilePath .\installer.exe -Algorithm SHA256

# Provide hash file explicitly
.\Test-FileIntegrity.ps1 -FilePath .\installer.exe -HashFilePath .\installer.exe.sha256.txt
```

## Parameters

| Parameter      | Required | Default | Description                          |
|----------------|----------|---------|--------------------------------------|
| `FilePath`     | Yes      | -       | Path to the file to validate         |
| `Algorithm`    | No       | SHA512  | Hash algorithm (SHA256/SHA384/SHA512/MD5/SHA1) |
| `HashFilePath` | No       | -       | Explicit path to the hash file       |

## Hash File Format

The hash file must contain a line matching:

```
<hex hash>  <filename>
```

Example (`installer.exe.sha512.txt`):
```
a1b2c3d4...  installer.exe
```

## Hash File Discovery

When `-HashFilePath` is not provided, the script searches for a companion file:

1. Exact match: `<filepath>.<algorithm>.txt`
2. Files in the same directory that start with the file name, contain the algorithm name, and end with `.txt`, `.asc`, or `.sig`

If zero or multiple candidates are found, the script fails with an error.

## Output

The script prints detailed results followed by a colored validation summary:

```
--- Validation Summary ---
  [PASS] Hash validation (SHA512)
  [PASS] File name match
  [PASS] Authenticode signature
  [WARN] PGP signature - Signer public key not in keyring

3/3 checks passed, 1 warning
```

Tags: **PASS** (green), **FAIL** (red), **WARN** (yellow), **SKIP** (gray).
Only Pass and Fail count toward the X/Y total. Warnings and skipped checks are shown separately.

Exit code `1` if any check fails, `0` otherwise.

## Validation Steps

1. **Hash check** - Compares the file hash against the expected hash from the hash file. Fails on mismatch.
2. **Authenticode** - Evaluates the Windows Authenticode signature. Fails if a signature is present but invalid. Skipped for unsigned files.
3. **PGP signature** - Verifies the hash file PGP signature via `gpg --verify`. Fails on invalid signature. Warns if GPG is not installed or the signer's public key is missing.
