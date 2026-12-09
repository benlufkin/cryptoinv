# Cryptography Inventory Scripts

Two scripts that build a cryptography inventory of a device. They show what encryption it uses, which certificates and keys it holds, and what is outdated or vulnerable to quantum attacks. An inventory like this is the first step in planning a post-quantum cryptography (PQC) migration, as recommended in the NSA advisory of December 2, 2026.

| Script | Platform |
| --- | --- |
| `cryptoInventory_windows.ps1` | Windows (PowerShell 5.1 or later) |
| `cryptoInventory_linux.sh` | Linux and macOS (bash) |

## Source

SentinelOne provided these scripts to its customers as part of its PQC readiness release (collector version `2026.12.03.11`). They are shared here **as-is**, with no support or warranty. Review and test them before you run them in production, and adjust them for your environment as needed.

**You do not need SentinelOne.** The scripts were built for SentinelOne RemoteOps, but they run standalone on any machine. If you are a SentinelOne customer, the same scripts are in **RemoteOps > Library** under `cryptoInventory`, and their results feed the **Cryptography Exposure and PQC Readiness** dashboard.

## What they check

**Windows**
- Local machine certificate stores: Personal, Root, Intermediate CA, Trusted Publishers, Trusted People, Web Hosting and Remote Desktop
- TLS certificates bound to HTTP.sys services (IIS, WinRM HTTPS, AD FS and others)
- Schannel cipher suites and elliptic curves, including static RSA key exchange
- OpenSSH host keys and the `sshd_config` and `ssh_config` key exchange settings in `C:\ProgramData\ssh`
- UEFI Secure Boot certificates (PK, KEK and db)
- Windows build, OpenSSH and OpenSSL versions

**Linux and macOS**
- Certificates and public keys under `/etc/ssl`, `/etc/pki`, `/etc/ssh`, nginx, Apache, HAProxy, Kubernetes PKI and the CA trust stores
- SSH host keys and SSH and TLS key exchange settings
- OpenSSL, OpenSSH and other crypto library versions from dpkg or rpm, plus the system crypto policy
- The macOS System keychain and system root certificates

Each item is labeled `vulnerable` (classical RSA, ECC, DH or DSA), `pq` (post-quantum, such as ML-KEM or ML-DSA), `hybrid`, or `unknown`.

## Safety

- **Read-only.** The scripts do not change any settings. The only things they write are the results file and a temporary folder, which is deleted when the scan finishes.
- **No network calls.** Nothing is sent anywhere.
- **No private keys.** Only public certificates, public keys, algorithm names and versions are recorded.
- **Time-limited.** Each scan stops after 7 minutes and saves what it found so far.

## Requirements

- **Windows:** PowerShell 5.1 or later. Run it as Administrator so it can read the machine certificate stores and the Secure Boot data.
- **Linux and macOS:** bash and `openssl`. Run it as root (`sudo`).

## How to run

**Windows**, from an elevated PowerShell window:

```powershell
powershell -ExecutionPolicy Bypass -File .\cryptoInventory_windows.ps1 -Output C:\Temp\crypto.jsonl
```

**Linux and macOS:**

```bash
sudo bash cryptoInventory_linux.sh --output /tmp/crypto.jsonl
```

If you leave out the output option, every record prints to the screen instead. Output paths must be full paths. A file name ending in `.json` gets a single JSON array, and any other name gets JSON Lines.

## Reading the results

The output has one JSON record per line. Every field starts with `crypto_`, and `crypto_record_type` tells you what kind of record each line is:

| Record type | Meaning |
| --- | --- |
| `finding` | A confirmed certificate or key, with its algorithm, key size, expiry and quantum status |
| `candidate` | A configuration setting that affects encryption, such as allowed key exchange or cipher suites |
| `component` | A crypto library or OS version, and whether it supports PQC (`crypto_pq_capable`) |
| `summary` | The last line of the output, with counts and the scan status |

Check `crypto_scan_status` in the summary:
- `COMPLETE_BOUNDED`: the scan finished normally.
- `PARTIAL`: something was skipped or hit a limit. `crypto_limits` and `crypto_error_sources` say what.
- `FAILED`: the scan stopped because of an unexpected error. Only the Windows script reports this status.

To review the results, import the file into Excel or Power BI, filter it with `jq`, or load it into your SIEM. For example, to list everything that is quantum vulnerable:

```bash
jq -c 'select(.crypto_quantum_status == "vulnerable") | {crypto_location, crypto_algorithm, crypto_key_bits}' /tmp/crypto.jsonl
```

## Troubleshooting

**Linux fails with `$'\r': command not found` or `set: -: invalid option`**

The file picked up Windows line endings when it was copied or edited. Fix it with:

```bash
sed -i 's/\r$//' cryptoInventory_linux.sh
```

On macOS, use `sed -i '' 's/\r$//' cryptoInventory_linux.sh`.

**Windows says running scripts is disabled**

Run the script with `-ExecutionPolicy Bypass` as shown above. If your organization signs scripts, sign the file first.

**The summary shows `openssl_missing`**

Install OpenSSL, then run the scan again. Without OpenSSL, the Linux and macOS script cannot read certificates.

## File hashes (SHA-256)

Check these values to confirm the files did not change in transit.

```
9ff3cec49e5f8e7dbb2c4ab52f6e370feacf683ade15903d78fde156720d3f2d  cryptoInventory_linux.sh
2f22b9b9511f4f6d334b5150deb1a3760f52e6640f56cbf3f05b0ca51b02fbe5  cryptoInventory_windows.ps1
```

Linux or macOS: `sha256sum cryptoInventory_linux.sh` (or `shasum -a 256` on macOS)

Windows: `Get-FileHash .\cryptoInventory_windows.ps1 -Algorithm SHA256`
