---
title: Audit Privacy Imports
---

[Download {{ site.release }} scripts and samples (ZIP)](https://github.com/{{ site.repository }}/archive/refs/tags/{{ site.release }}.zip){: .walkthrough-download }

[Install the Scripts menu](preview-universal.md#install-the-scripts-menu) · [Explain This Call](hopper_explain_call.md) · [Explain This Branch](hopper_explain_branch.md)

`hopper_audit_privacy_imports.py` performs a read-only defensive audit of an Apple Silicon Mach-O executable, `.dylib`, or `.node` N-API addon. It identifies linked privacy-relevant macOS frameworks, code signing entitlements, categorized credential/fingerprinting/capture/anti-analysis/crypto imports, and direct ARM64 caller addresses (`bl` / `b` stub xrefs).

The script never executes the target binary, never modifies macOS system state, and writes outputs atomically without following symlinks.

## What it inspects

| Area | Signals |
|---|---|
| **Linked privacy frameworks** | `Security`, `LocalAuthentication`, `IOKit`, `CoreGraphics`, `AVFoundation`, `SystemConfiguration`, `CoreLocation` (required vs weak) |
| **Code signing & entitlements** | Signature status (`signed`, `adhoc`, `unsigned`), signing identifier, team ID, and privacy/TCC/Hardened Runtime entitlements via `codesign` |
| **Keychain / Credentials** | `SecItemCopyMatching`, `SecItemAdd`, `SecItemUpdate`, `SecItemDelete`, `SecKeychainFindGenericPassword`, `SecKeychainFindInternetPassword`, `LAContext`, `SecTrustEvaluate*`, `SecTrustCopyCertificateChain` |
| **Hardware / System Fingerprinting** | `sysctl`, `sysctlbyname`, `IORegistryEntryCreateCFProperty`, `IORegistryEntryCreateCFProperties`, `IOServiceMatching`, `IOServiceGetMatchingService`, `IOServiceGetMatchingServices`, `IOPlatformExpertDevice` (symbol or `__cstring` indicator), `host_info`, `uname`, `gethostname` |
| **Input / HID / Screen Capture** | `IOHIDManagerCreate`, `IOHIDManagerOpen`, `IOHIDManagerRegisterInputValueCallback`, `CGEventTapCreate`, `CGWindowListCopyWindowInfo`, `CGDisplayCreateImage`, `CGDisplayCreateImageForRect`, `CGWindowListCreateImage`, `CGPreflightScreenCaptureAccess`, `CGRequestScreenCaptureAccess` |
| **Process & Environment / Proxy-Evasion** | `proc_listpids`, `proc_pidpath`, `proc_pidinfo`, `getenv`, `NSProcessInfo`, `SCDynamicStoreCopyProxies`, `CFNetworkCopySystemProxySettings`, `ptrace`, `task_get_exception_ports` |
| **Crypto / Opaque Payload Packing** | `CCCrypt`, `CCCryptorCreate`, `CCCryptorCreateWithMode`, `CC_SHA256`, `CC_SHA256_Init`, `EVP_EncryptInit_ex`, `EVP_DecryptInit_ex`, `deflateInit2_`, `inflateInit2_`, `ZSTD_compress`, `ZSTD_decompress`, `ZSTD_compressStream2` |

## Run in Terminal (no Hopper required)

```sh
python3 hopper_audit_privacy_imports.py /path/to/binary \
  --arch arm64 \
  --out-json privacy_audit.json \
  --out-md privacy_audit.md
```

Attach bounded call-input and guarding-branch evidence from `hopper_explain_call.py` and `hopper_explain_branch.py`:

```sh
python3 hopper_audit_privacy_imports.py /path/to/addon.node \
  --arch arm64 \
  --explain-callers \
  --max-callers 10 \
  --investigation-dir ./audit_workspace
```

### CLI flags

- `--arch arm64|arm64e`: Select the Mach-O slice in a universal binary. Optional for thin single-slice Apple Silicon binaries.
- `--out-json PATH`: Write the deterministic JSON audit report.
- `--out-md PATH`: Write the Markdown audit report.
- `--investigation-dir DIR`: Save `<binary>.<arch>.privacy_audit.json` and `.md` into `DIR` (or into `DIR/audits/` if `DIR` is an existing `hopper-workspace-1` workspace so `Workspace.records()` stays clean).
- `--explain-callers`: Run `hopper_explain_call` and guarding-branch `hopper_explain_branch` analysis on up to `--max-callers` prioritized direct `bl` call sites.
- `--max-callers N`: Bound `--explain-callers` (default `10`).

## Run inside Hopper 6

Install the standalone script via `python3 tools/install_hopper.py --upgrade`, reload the Scripts folder in Hopper, wait for background analysis to finish, and choose **Scripts → Audit Privacy Imports**.

Hopper mode inspects the open document's `External Symbols`, `__stubs`/`__auth_stubs`, and cross-references directly via Hopper's Python API, logs all matched categories and numbered caller sites, lets you jump directly to any caller (**Go to caller…**), and saves the report as JSON or Markdown (**Save report…**).

## Output and evidence guarantees

- **Slice identity:** Every report pins the exact Mach-O architecture, UUID, slice offset/size, preferred/image base, and slice SHA-256.
- **Fact separation:** Imported symbols (`import`), Objective-C class bindings (`objc_class`), and `__cstring` indicators (`cstring_indicator`) are labeled separately so string literals are never confused with linked imports.
- **Recommended next steps:** Reports emit ready-to-run `hopper_explain_call.py`, `hopper_explain_function.py`, and `hopper_explain_branch.py` commands for prioritized caller addresses.
