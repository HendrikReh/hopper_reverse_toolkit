"""Audit an Apple Silicon Mach-O binary for privacy, credential, and anti-analysis imports."""

from __future__ import annotations

import argparse
import hashlib
import json
import plistlib
import re
import struct
import subprocess
import uuid
from bisect import bisect_right
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any, TextIO

# Shared image identity (edit in _apple.py, then run tools/sync_hopper.py).
VERSION = "2.5.1"
SCHEMA_VERSION = 1
MACH64 = b"\xcf\xfa\xed\xfe"
FAT_FORMATS = {
    b"\xca\xfe\xba\xbe": ">5I",
    b"\xca\xfe\xba\xbf": ">IIQQII",
    b"\xbe\xba\xfe\xca": "<5I",
    b"\xbf\xba\xfe\xca": "<IIQQII",
}


def slice_ranges(file):
    size = file.seek(0, 2)
    file.seek(0)
    magic = file.read(4)
    if magic not in FAT_FORMATS:
        if magic != MACH64:
            raise ValueError("Expected a 64-bit little-endian Mach-O executable")
        yield 0, size, None
        return
    fmt = FAT_FORMATS[magic]
    count = int.from_bytes(file.read(4), "big" if fmt[0] == ">" else "little")
    stride = struct.calcsize(fmt)
    if not 1 <= count <= 128 or 8 + count * stride > size:
        raise ValueError("Invalid universal binary table")
    table = file.read(count * stride)
    previous = 8 + count * stride
    for cpu, subtype, start, length, *_ in sorted(
        struct.iter_unpack(fmt, table), key=lambda r: r[2]
    ):
        if start < previous or length < 32 or start + length > size:
            raise ValueError("Invalid or overlapping Mach-O slice")
        previous = start + length
        if cpu & 0x01000000:
            yield start, length, (cpu, subtype)


def mach_commands(header):
    count, size = struct.unpack_from("<II", header, 16)
    if size != len(header) - 32:
        raise ValueError("Truncated load commands")
    pos = 32
    for _ in range(count):
        if pos + 8 > len(header):
            raise ValueError("Missing load command")
        kind, length = struct.unpack_from("<II", header, pos)
        if length < 8 or length % 8 or pos + length > len(header):
            raise ValueError("Invalid load command size")
        yield kind, header[pos : pos + length]
        pos += length
    if pos != len(header):
        raise ValueError("Invalid load command count")


def select_image(path, arch=None, segment=None):
    """Match the mapped Mach header, never the host CPU or the first fat slice."""
    matches = []
    with Path(path).open("rb") as file:
        for start, length, expected in slice_ranges(file):
            file.seek(start)
            prefix = file.read(32)
            if len(prefix) != 32 or prefix[:4] != MACH64:
                raise ValueError("Invalid Mach-O header")
            cpu, subtype = struct.unpack_from("<II", prefix, 4)
            if expected and (cpu, subtype) != expected:
                raise ValueError("Slice disagrees with universal binary table")
            name = {0x0100000C: "arm64", 0x01000007: "x86_64"}.get(cpu, hex(cpu))
            if name == "arm64" and subtype & 0xFFFFFF == 2:
                name = "arm64e"
            if arch and name != arch:
                continue
            size = struct.unpack_from("<I", prefix, 20)[0]
            if size > min(length - 32, 16 << 20):
                raise ValueError("Invalid Mach-O load command range")
            header = prefix + file.read(size)
            if segment is not None:
                base = segment.getStartingAddress()
                if segment.readBytes(base, len(header)) != header:
                    continue
            preferred = identifier = None
            for kind, cmd in mach_commands(header):
                if kind == 0x1B:
                    if identifier is not None or len(cmd) != 24:
                        raise ValueError("Invalid or repeated LC_UUID")
                    identifier = str(uuid.UUID(bytes=cmd[8:])).upper()
                if kind == 0x19 and cmd[8:24].rstrip(b"\0") == b"__TEXT":
                    if len(cmd) < 72 or preferred is not None:
                        raise ValueError("Invalid or repeated __TEXT mapping")
                    preferred, _, offset, span = struct.unpack_from("<4Q", cmd, 24)
                    if offset or span > length or span < len(header):
                        raise ValueError("Invalid __TEXT mapping")
            if preferred is None or not identifier or not uuid.UUID(identifier).int:
                raise ValueError("A __TEXT mapping and build UUID are required")
            matches.append((start, length, cpu, subtype, name, preferred, identifier, header))
        if len(matches) != 1:
            raise ValueError(
                "Expected one matching Mach-O slice. Check the document or select --arch"
            )
        start, length, cpu, subtype, name, preferred, identifier, header = matches[0]
        file.seek(start)
        digest = hashlib.sha256()
        remaining = length
        while remaining:
            block = file.read(min(remaining, 1 << 20))
            if not block:
                raise ValueError("Truncated Mach-O slice")
            digest.update(block)
            remaining -= len(block)
    manifest = {
        "format": "Mach-O",
        "architecture": name,
        "cpu_type": cpu,
        "cpu_subtype": subtype,
        "uuid": identifier,
        "sha256": digest.hexdigest(),
        "slice_offset": start,
        "slice_size": length,
        "preferred_base": hex(preferred),
        "image_base": hex(preferred if segment is None else segment.getStartingAddress()),
    }
    return manifest, header


def document_image(document):
    text = [s for s in document.getSegmentsList() if s.getName() in ("__TEXT", "TEXT")]
    if len(text) != 1:
        raise ValueError("Cannot identify a unique __TEXT segment")
    return select_image(document.getExecutableFilePath(), segment=text[0])


# End shared image identity.


# Shared Apple tools (edit in _apple.py, then run tools/sync_hopper.py).
def apple_tool(args, stdin=""):
    return subprocess.run(
        ["/usr/bin/xcrun", *args],
        input=stdin,
        encoding="utf-8",
        check=True,
        capture_output=True,
        timeout=15,
    ).stdout


def dyld_info(path, image, *flags):
    arch = image["architecture"]
    subtype = image["cpu_subtype"]
    if arch == "arm64e" and subtype & 0x80000000:
        arch += f".v{(subtype >> 24) & 15}"
    output = apple_tool(["dyld_info", "-arch", arch, *flags, str(Path(path).resolve())])
    if not output.partition("\n")[0].endswith(f"[{arch}]:"):
        raise ValueError("dyld_info did not report the expected architecture")
    return output


def swift_names(names):
    """Demangle in batches, preserving the original when the tool is unavailable."""
    symbols = list(
        dict.fromkeys(
            n
            for n in names
            if n.startswith(("$s", "_$s", "$S", "_$S", "_T"))
            and len(n.splitlines()) == 1
            and not n.endswith(("\n", "\r"))
            and "\0" not in n
        )
    )
    result = {}
    for i in range(0, len(symbols), 1024):
        batch = symbols[i : i + 1024]
        try:
            lines = apple_tool(
                ["swift-demangle", "--compact"], "\n".join(batch) + "\n"
            ).splitlines()
        except (OSError, ValueError, subprocess.SubprocessError):
            break
        if len(lines) == len(batch):
            result.update({k: v for k, v in zip(batch, lines) if v and v != k})
    return result


# End shared Apple tools.


# Shared JSON output (edit in hopper_export_callgraph.py, then run tools/sync_hopper.py).
@contextmanager
def atomic_output(path: str | Path) -> Iterator[TextIO]:
    """Publish a complete file without following a pre-existing output symlink."""
    path = Path(path)
    temp = None
    try:
        with NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as stream:
            temp = Path(stream.name)
            yield stream
        temp.replace(path)
    except BaseException:
        if temp is not None:
            temp.unlink(missing_ok=True)
        raise


def write_json(path: str | Path, payload: Any) -> None:
    with atomic_output(path) as stream:
        stream.write(json.dumps(payload, indent=2, allow_nan=False))
        stream.write("\n")


# End shared JSON output.


try:
    HAS_HOPPER = Document is not None
except NameError:
    Document = None
    HAS_HOPPER = False

HOPPER_ERRORS = (
    AttributeError,
    LookupError,
    TypeError,
    ValueError,
    RuntimeError,
    OverflowError,
    OSError,
)

TOOL_NAME = "hopper_audit_privacy_imports.py"
DEFAULT_MAX_CALLERS = 10
MAX_STORED_CALLERS_PER_SYMBOL = 64
MAX_TEXT_SCAN_BYTES = 64 << 20
MAX_CSTRING_SCAN_BYTES = 16 << 20
STUB_SECTION_NAMES = ("__stubs", "__auth_stubs", "__objc_stubs")
GOT_SECTION_NAMES = ("__got", "__auth_got", "__la_symbol_ptr", "__nl_symbol_ptr")

MACH_FILETYPES = {
    1: "object",
    2: "executable",
    6: "dylib",
    8: "bundle",
}

DYLIB_LOAD_COMMANDS = {
    0xC: False,  # LC_LOAD_DYLIB
    0x80000018: True,  # LC_LOAD_WEAK_DYLIB
    0x8000001F: False,  # LC_REEXPORT_DYLIB
    0x20: False,  # LC_LAZY_LOAD_DYLIB
    0x80000023: False,  # LC_LOAD_UPWARD_DYLIB
}

SEVERITY_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3}

PRIVACY_FRAMEWORKS: dict[str, dict[str, str]] = {
    "Security": {
        "category": "keychain_credentials",
        "severity": "high",
        "description": "Keychain access, certificates, code signing, and TLS trust evaluation.",
    },
    "LocalAuthentication": {
        "category": "keychain_credentials",
        "severity": "high",
        "description": "Biometric (Touch ID / Face ID) and local user authentication policies.",
    },
    "IOKit": {
        "category": "hardware_fingerprinting",
        "severity": "medium",
        "description": "Hardware registry queries, platform identifiers, and HID/device interfaces.",
    },
    "CoreGraphics": {
        "category": "input_hid_screen_capture",
        "severity": "high",
        "description": "Display framebuffer capture, window enumeration, and Quartz event taps.",
    },
    "AVFoundation": {
        "category": "input_hid_screen_capture",
        "severity": "high",
        "description": "Camera, microphone, and audio/video capture pipelines.",
    },
    "SystemConfiguration": {
        "category": "process_env_proxy_evasion",
        "severity": "medium",
        "description": "System proxy settings, network reachability, and interface configuration.",
    },
    "CoreLocation": {
        "category": "hardware_fingerprinting",
        "severity": "high",
        "description": "Device geolocation and Wi-Fi positioning services.",
    },
}

AUDIT_CATALOG: dict[str, dict[str, Any]] = {
    "keychain_credentials": {
        "title": "Keychain / Credentials",
        "severity": "high",
        "description": "Reads, writes, or gates macOS Keychain credentials, certificates, or biometric auth.",
        "symbols": {
            "SecItemCopyMatching": "Queries Keychain items such as passwords, tokens, keys, or certificates.",
            "SecItemAdd": "Writes a new item into the macOS Keychain.",
            "SecItemUpdate": "Updates an existing item in the macOS Keychain.",
            "SecItemDelete": "Deletes an item from the macOS Keychain.",
            "SecKeychainFindGenericPassword": "Legacy Keychain generic password lookup.",
            "SecKeychainFindInternetPassword": "Legacy Keychain internet password lookup.",
            "LAContext": "LocalAuthentication policy evaluation (Touch ID / user authentication).",
            "SecTrustEvaluate": "Legacy TLS certificate trust evaluation (possible custom pinning).",
            "SecTrustEvaluateWithError": "Custom TLS certificate trust evaluation (possible pinning).",
            "SecTrustCopyCertificateChain": "Inspects peer TLS certificate chains.",
        },
    },
    "hardware_fingerprinting": {
        "title": "Hardware / System Fingerprinting",
        "severity": "medium",
        "description": "Queries hardware identifiers, kernel sysctl state, or host identity.",
        "symbols": {
            "sysctl": "Reads kernel/hardware MIBs (CPU, model, or P_TRACED debugger checks).",
            "sysctlbyname": "Reads named sysctl attributes (e.g. hw.model, hw.uuid, kern.proc).",
            "IORegistryEntryCreateCFProperty": "Reads an IOKit registry property (e.g. IOPlatformUUID, serial number).",
            "IORegistryEntryCreateCFProperties": "Reads a full IOKit registry property dictionary.",
            "IOServiceMatching": "Creates an IOKit service matching dictionary (e.g. IOPlatformExpertDevice).",
            "IOServiceGetMatchingService": "Opens the first IOKit service matching a query.",
            "IOServiceGetMatchingServices": "Enumerates IOKit services matching a query.",
            "IOPlatformExpertDevice": "IOKit platform expert device identifier for hardware UUID/serial lookups.",
            "host_info": "Queries Mach host hardware and architecture metadata.",
            "uname": "Reads OS release, kernel version, and machine architecture.",
            "gethostname": "Reads the local machine hostname.",
        },
    },
    "input_hid_screen_capture": {
        "title": "Input / HID / Screen Capture",
        "severity": "high",
        "description": "Monitors keyboard/mouse HID input, enumerates windows, or captures display pixels.",
        "symbols": {
            "IOHIDManagerCreate": "Creates an IOKit HID manager for input device monitoring.",
            "IOHIDManagerOpen": "Opens an IOKit HID manager session.",
            "IOHIDManagerRegisterInputValueCallback": "Registers a callback for global HID input values.",
            "CGEventTapCreate": "Installs a Quartz global event tap for keyboard/mouse interception.",
            "CGWindowListCopyWindowInfo": "Enumerates open windows, titles, and owning processes.",
            "CGDisplayCreateImage": "Captures a full display screenshot via CoreGraphics.",
            "CGDisplayCreateImageForRect": "Captures a rectangular display screenshot via CoreGraphics.",
            "CGWindowListCreateImage": "Captures a window screenshot via CoreGraphics.",
            "CGPreflightScreenCaptureAccess": "Checks macOS Screen Recording TCC permission status.",
            "CGRequestScreenCaptureAccess": "Prompts for macOS Screen Recording TCC permission.",
        },
    },
    "process_env_proxy_evasion": {
        "title": "Process & Environment / Proxy-Evasion Checks",
        "severity": "medium",
        "description": "Inspects running processes, environment variables, proxy settings, or debugger attachment.",
        "symbols": {
            "proc_listpids": "Enumerates running process IDs via libproc.",
            "proc_pidpath": "Resolves executable paths for running PIDs.",
            "proc_pidinfo": "Inspects process metadata, threads, or open sockets via libproc.",
            "getenv": "Reads process environment variables (e.g. HTTP_PROXY, SSL_CERT_FILE, DYLD_*).",
            "NSProcessInfo": "Foundation process environment, arguments, and host metadata.",
            "SCDynamicStoreCopyProxies": "Reads macOS SystemConfiguration proxy configuration.",
            "CFNetworkCopySystemProxySettings": "Reads CFNetwork system proxy settings.",
            "ptrace": "Process trace control (e.g. PT_DENY_ATTACH anti-debugging).",
            "task_get_exception_ports": "Inspects Mach task exception ports (debugger/crash detection).",
        },
    },
    "crypto_opaque_packing": {
        "title": "Crypto / Opaque Payload Packing",
        "severity": "medium",
        "description": "Performs symmetric encryption, hashing, or compression that may wrap telemetry or payloads.",
        "symbols": {
            "CCCrypt": "CommonCrypto one-shot symmetric encryption or decryption.",
            "CCCryptorCreate": "CommonCrypto streaming cipher initialization.",
            "CCCryptorCreateWithMode": "CommonCrypto cipher mode initialization.",
            "CC_SHA256": "CommonCrypto SHA-256 digest computation.",
            "CC_SHA256_Init": "CommonCrypto incremental SHA-256 initialization.",
            "EVP_EncryptInit_ex": "OpenSSL/BoringSSL symmetric encryption initialization.",
            "EVP_DecryptInit_ex": "OpenSSL/BoringSSL symmetric decryption initialization.",
            "deflateInit2_": "zlib/gzip stream compression initialization.",
            "inflateInit2_": "zlib/gzip stream decompression initialization.",
            "ZSTD_compress": "Zstandard one-shot payload compression.",
            "ZSTD_decompress": "Zstandard one-shot payload decompression.",
            "ZSTD_compressStream2": "Zstandard streaming payload compression.",
        },
    },
}

CSTRING_INDICATORS: dict[str, tuple[str, str]] = {
    "IOPlatformExpertDevice": (
        "hardware_fingerprinting",
        "IOKit platform expert device class string (often passed to IOServiceMatching).",
    ),
}

PRIVACY_ENTITLEMENT_DESCRIPTIONS: dict[str, str] = {
    "com.apple.security.app-sandbox": "App Sandbox isolation flag.",
    "com.apple.security.network.client": "Allows outbound network connections.",
    "com.apple.security.network.server": "Allows inbound network listener sockets.",
    "com.apple.security.device.camera": "Permits camera capture access.",
    "com.apple.security.device.audio-input": "Permits microphone audio capture.",
    "com.apple.security.device.usb": "Permits direct USB/HID hardware access.",
    "com.apple.security.personal-information.location": "Permits CoreLocation geolocation access.",
    "com.apple.security.personal-information.addressbook": "Permits Contacts access.",
    "com.apple.security.personal-information.calendars": "Permits Calendars access.",
    "com.apple.security.personal-information.photos-library": "Permits Photos library access.",
    "keychain-access-groups": "Shared macOS Keychain access groups.",
    "com.apple.security.cs.disable-library-validation": "Hardened Runtime relaxation allowing third-party dylib loading.",
    "com.apple.security.cs.allow-dyld-environment-variables": "Hardened Runtime relaxation allowing DYLD_* environment variables.",
    "com.apple.security.cs.allow-unsigned-executable-memory": "Allows unsigned executable memory (JIT/W^X relaxation).",
    "com.apple.security.get-task-allow": "Allows debugger attachment to the signed process.",
}

_SYMBOL_INDEX: dict[str, tuple[str, str, str]] = {}
for _cat_id, _cat in AUDIT_CATALOG.items():
    for _sym_name, _sym_desc in _cat["symbols"].items():
        _SYMBOL_INDEX[_sym_name] = (_cat_id, _cat["severity"], _sym_desc)


def optional(owner: Any, method: str, *args: Any, default: Any = None) -> Any:
    """Read an optional property across Hopper API versions."""
    fn = getattr(owner, method, None)
    if fn is None:
        return default
    try:
        return fn(*args)
    except HOPPER_ERRORS:
        return default


def check_outputs(binary: Path, *paths: Path | None) -> None:
    resolved = [Path(p).resolve() for p in (binary, *paths) if p]
    if len(set(resolved)) != len(resolved):
        raise ValueError("Use separate paths for the input binary and output reports")


def safe_code_span(text: str) -> str:
    """Keep untrusted symbol or path text inside a single Markdown code span."""
    cleaned = "".join(c if c.isprintable() else " " for c in str(text))
    cleaned = " ".join(cleaned.replace("`", "'").split())
    return f"`{cleaned}`"


def normalize_symbol_name(raw: str) -> tuple[str, str]:
    """Normalize Mach-O/Hopper symbol names and classify match kind.

    Returns (normalized_name, match_kind) where match_kind is 'import' or 'objc_class'.
    """
    name = raw.strip()
    if not name:
        return "", "import"
    for prefix in ("imp___stubs__", "imp___auth_stubs__", "imp___got__", "j__"):
        if name.startswith(prefix):
            name = name[len(prefix) :]
            break
    if name.startswith("_OBJC_CLASS_$_"):
        return name[len("_OBJC_CLASS_$_") :], "objc_class"
    if name.startswith("OBJC_CLASS_$_"):
        return name[len("OBJC_CLASS_$_") :], "objc_class"
    if name.startswith("_OBJC_METACLASS_$_"):
        return name[len("_OBJC_METACLASS_$_") :], "objc_class"
    if name.startswith("OBJC_METACLASS_$_"):
        return name[len("OBJC_METACLASS_$_") :], "objc_class"
    if name.startswith("_"):
        name = name[1:]
    if "$" in name and not name.startswith(("$s", "$S")):
        name = name.split("$", 1)[0]
    return name, "import"


def match_catalog_symbol(raw: str) -> tuple[str, str, str, str, str] | None:
    """Match a raw symbol against the defensive audit catalog.

    Returns (canonical_symbol, category_id, severity, description, match_kind) or None.
    """
    normalized, match_kind = normalize_symbol_name(raw)
    if normalized in _SYMBOL_INDEX:
        cat_id, severity, desc = _SYMBOL_INDEX[normalized]
        return normalized, cat_id, severity, desc, match_kind
    return None


def parse_otool_libraries(output: str) -> list[dict[str, Any]]:
    """Parse `otool -L` output into ordered, deduplicated linked library entries."""
    libraries: list[dict[str, Any]] = []
    seen: set[str] = set()
    for line in output.splitlines():
        if not line.startswith(("\t", " ")):
            continue
        stripped = line.strip()
        if not stripped:
            continue
        path_part, _, rest = stripped.partition(" (")
        lib_path = path_part.strip()
        if not lib_path or lib_path in seen:
            continue
        seen.add(lib_path)
        weak = "weak" in rest.lower()
        libraries.append({"path": lib_path, "weak": weak})
    return libraries


def parse_header_libraries(header: bytes) -> list[dict[str, Any]]:
    """Fallback Mach-O LC_LOAD_*_DYLIB parser when otool is unavailable."""
    libraries: list[dict[str, Any]] = []
    seen: set[str] = set()
    for kind, cmd in mach_commands(header):
        if kind not in DYLIB_LOAD_COMMANDS or len(cmd) < 24:
            continue
        name_offset = struct.unpack_from("<I", cmd, 8)[0]
        if not 24 <= name_offset < len(cmd):
            continue
        raw_name = cmd[name_offset:].split(b"\0", 1)[0]
        lib_path = raw_name.decode("utf-8", errors="replace").strip()
        if not lib_path or lib_path in seen:
            continue
        seen.add(lib_path)
        libraries.append({"path": lib_path, "weak": DYLIB_LOAD_COMMANDS[kind]})
    return libraries


def classify_privacy_frameworks(libraries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Identify linked macOS privacy-relevant frameworks from install paths."""
    found: list[dict[str, Any]] = []
    seen: set[str] = set()
    pattern = re.compile(r"(?:^|/)([A-Za-z0-9_]+)\.framework(?:/|$)")
    for entry in libraries:
        lib_path = entry["path"]
        match = pattern.search(lib_path)
        if not match:
            continue
        framework = match.group(1)
        if framework in PRIVACY_FRAMEWORKS and framework not in seen:
            seen.add(framework)
            meta = PRIVACY_FRAMEWORKS[framework]
            found.append(
                {
                    "name": framework,
                    "path": lib_path,
                    "category": meta["category"],
                    "severity": meta["severity"],
                    "weak": bool(entry.get("weak", False)),
                    "description": meta["description"],
                }
            )
    found.sort(key=lambda item: (-SEVERITY_RANK.get(item["severity"], 0), item["name"]))
    return found


def parse_nm_undefined(output: str) -> list[str]:
    """Parse `nm -u` output into unique undefined symbol names."""
    symbols: list[str] = []
    seen: set[str] = set()
    for line in output.splitlines():
        token = line.strip()
        if not token or token.endswith(":"):
            continue
        # Handle both `nm -u` (symbol only) and `nm -u` with flags (e.g. `U _foo`).
        parts = token.split()
        sym = parts[-1]
        if sym and sym not in seen:
            seen.add(sym)
            symbols.append(sym)
    return symbols


def parse_nm_defined(output: str) -> list[tuple[int, str]]:
    """Parse `nm -nU` output into sorted (address, symbol_name) pairs."""
    defined: list[tuple[int, str]] = []
    for line in output.splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) != 3:
            continue
        addr_str, sym_type, sym_name = parts
        if sym_type.lower() not in ("t", "s"):
            continue
        try:
            addr = int(addr_str, 16)
        except ValueError:
            continue
        defined.append((addr, sym_name))
    defined.sort(key=lambda pair: pair[0])
    return defined


def parse_otool_indirect_symbols(output: str) -> tuple[dict[int, str], dict[int, str]]:
    """Parse `otool -Iv` into ({stub_va: symbol}, {got_va: symbol})."""
    stubs: dict[int, str] = {}
    gots: dict[int, str] = {}
    current_kind: str | None = None
    section_re = re.compile(r"Indirect symbols for \(([^,]+),([^)]+)\)")
    row_re = re.compile(r"^(0x[0-9a-fA-F]+)\s+\S+\s+(\S+)$")
    for line in output.splitlines():
        stripped = line.strip()
        sec_match = section_re.search(stripped)
        if sec_match:
            sect = sec_match.group(2).strip()
            if sect in STUB_SECTION_NAMES:
                current_kind = "stub"
            elif sect in GOT_SECTION_NAMES:
                current_kind = "got"
            else:
                current_kind = None
            continue
        if current_kind is None:
            continue
        row_match = row_re.match(stripped)
        if not row_match:
            continue
        addr = int(row_match.group(1), 16)
        sym = row_match.group(2)
        if sym in ("LOCAL", "ABSOLUTE"):
            continue
        if current_kind == "stub":
            stubs[addr] = sym
        else:
            gots[addr] = sym
    return stubs, gots


def parse_dyld_fixup_libraries(output: str) -> tuple[dict[str, str], dict[int, tuple[str, str]]]:
    """Extract ({raw_symbol: library}, {slot_va: (library, raw_symbol)}) from dyld_info -fixups."""
    sym_to_lib: dict[str, str] = {}
    slot_to_binding: dict[int, tuple[str, str]] = {}
    for line in output.splitlines():
        fields = line.split()
        if (
            len(fields) >= 5
            and re.fullmatch(r"0x[0-9a-fA-F]+", fields[2])
            and fields[3] in ("bind", "auth-bind")
            and "/" in fields[4]
        ):
            slot = int(fields[2], 16)
            library, symbol = fields[4].rsplit("/", 1)
            slot_to_binding[slot] = (library, symbol)
            sym_to_lib.setdefault(symbol, library)
    return sym_to_lib, slot_to_binding


def parse_objdump_callers(
    output: str,
    target_symbols: set[str],
    *,
    max_per_symbol: int = MAX_STORED_CALLERS_PER_SYMBOL,
) -> dict[str, list[dict[str, Any]]]:
    """Fallback parser for `objdump --macho -d` direct `bl`/`b` calls to symbol stubs."""
    callers: dict[str, list[dict[str, Any]]] = {}
    call_re = re.compile(
        r"^\s*([0-9a-fA-F]+):\s+([0-9a-fA-F]{2}(?:\s+[0-9a-fA-F]{2}){3})\s+(bl|b)\s+(0x[0-9a-fA-F]+)\s*;\s*symbol stub for:\s*(\S+)"
    )
    func_re = re.compile(r"^([0-9a-fA-F]+)\s+<([^>]+)>:$|^([^:\s][^:]*):$")
    current_func: str | None = None
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        fmatch = func_re.match(stripped)
        if fmatch:
            if fmatch.group(2):
                current_func = fmatch.group(2)
            elif fmatch.group(3) and not stripped.startswith(("(", "/")):
                current_func = fmatch.group(3)
            continue
        cmatch = call_re.match(line)
        if not cmatch:
            continue
        raw_sym = cmatch.group(5)
        if raw_sym not in target_symbols:
            continue
        matched = match_catalog_symbol(raw_sym)
        if not matched:
            continue
        canonical = matched[0]
        bucket = callers.setdefault(canonical, [])
        if len(bucket) >= max_per_symbol:
            continue
        site = int(cmatch.group(1), 16)
        raw_bytes = "".join(cmatch.group(2).split()).lower()
        bucket.append(
            {
                "call_site": hex(site),
                "mnemonic": cmatch.group(3),
                "stub_address": hex(int(cmatch.group(4), 16)),
                "bytes": raw_bytes,
                "enclosing_symbol": current_func,
            }
        )
    return callers


def parse_codesign_metadata(stderr_text: str) -> dict[str, Any]:
    """Parse `codesign -dv` stderr metadata safely."""
    info: dict[str, Any] = {
        "identifier": None,
        "team_id": None,
        "signature_type": None,
    }
    for line in stderr_text.splitlines():
        if line.startswith("Identifier="):
            info["identifier"] = line.partition("=")[2].strip() or None
        elif line.startswith("TeamIdentifier="):
            val = line.partition("=")[2].strip()
            info["team_id"] = None if val in ("", "not set") else val
        elif line.startswith("Signature="):
            info["signature_type"] = line.partition("=")[2].strip() or None
    return info


def parse_entitlements_xml(stdout_bytes: bytes) -> dict[str, Any]:
    """Extract XML plist entitlements from codesign stdout (with or without blob header)."""
    if not stdout_bytes:
        return {}
    xml_start = stdout_bytes.find(b"<?xml")
    if xml_start < 0:
        plist_start = stdout_bytes.find(b"<plist")
        if plist_start < 0:
            return {}
        xml_start = plist_start
    payload = stdout_bytes[xml_start:]
    parsed = plistlib.loads(payload)
    if not isinstance(parsed, dict):
        return {}
    return _json_safe_plist(parsed)


def _json_safe_plist(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _json_safe_plist(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
    if isinstance(value, list):
        return [_json_safe_plist(item) for item in value]
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def summarize_privacy_entitlements(entitlements: dict[str, Any]) -> list[dict[str, Any]]:
    """Select privacy- and security-relevant entitlements with human descriptions."""
    highlights: list[dict[str, Any]] = []
    for key in sorted(entitlements):
        desc = PRIVACY_ENTITLEMENT_DESCRIPTIONS.get(key)
        if desc is None and (
            key.startswith("com.apple.security.personal-information.")
            or key.startswith("com.apple.security.device.")
            or key.startswith("com.apple.security.cs.")
            or key.startswith("com.apple.private.tcc.")
            or "keychain" in key.lower()
        ):
            desc = "Privacy, TCC, or code-signing security entitlement."
        if desc is not None:
            highlights.append({"key": key, "value": entitlements[key], "description": desc})
    return highlights


def inspect_codesign_entitlements(path: Path, warnings: list[str]) -> dict[str, Any]:
    """Read code signing metadata and entitlements via read-only `codesign`."""
    resolved = str(path.resolve())
    try:
        proc = subprocess.run(
            ["/usr/bin/codesign", "-dv", "--entitlements", "-", "--xml", resolved],
            capture_output=True,
            check=False,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        warnings.append(f"codesign unavailable: {exc}")
        return {
            "status": "unavailable",
            "identifier": None,
            "team_id": None,
            "entitlements": {},
            "privacy_entitlements": [],
        }

    stderr_text = proc.stderr.decode("utf-8", errors="replace")
    if proc.returncode != 0 and "--xml" in stderr_text:
        try:
            proc = subprocess.run(
                ["/usr/bin/codesign", "-dv", "--entitlements", ":-", resolved],
                capture_output=True,
                check=False,
                timeout=15,
            )
            stderr_text = proc.stderr.decode("utf-8", errors="replace")
        except (OSError, subprocess.SubprocessError) as exc:
            warnings.append(f"codesign fallback failed: {exc}")
            return {
                "status": "unavailable",
                "identifier": None,
                "team_id": None,
                "entitlements": {},
                "privacy_entitlements": [],
            }

    if proc.returncode != 0:
        if "code object is not signed at all" in stderr_text.lower():
            return {
                "status": "unsigned",
                "identifier": None,
                "team_id": None,
                "entitlements": {},
                "privacy_entitlements": [],
            }
        warnings.append(f"codesign inspection incomplete: {stderr_text.strip()[:200]}")
        return {
            "status": "unavailable",
            "identifier": None,
            "team_id": None,
            "entitlements": {},
            "privacy_entitlements": [],
        }

    meta = parse_codesign_metadata(stderr_text)
    entitlements: dict[str, Any] = {}
    if proc.stdout:
        try:
            entitlements = parse_entitlements_xml(proc.stdout)
        except Exception as exc:  # noqa: BLE001 - malformed plist in untrusted binary
            warnings.append(f"Could not parse entitlements plist: {exc}")
    status = "adhoc" if meta["signature_type"] == "adhoc" else "signed"
    return {
        "status": status,
        "identifier": meta["identifier"],
        "team_id": meta["team_id"],
        "entitlements": entitlements,
        "privacy_entitlements": summarize_privacy_entitlements(entitlements),
    }


def _signed(value: int, bits: int) -> int:
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


def _branch_target(site: int, word: int) -> int:
    return site + 4 * _signed(word & 0x03FFFFFF, 26)


def _extract_text_sections(header: bytes) -> tuple[dict[str, tuple[int, int, int]], str]:
    """Return ({section_name: (va_start, size, file_offset)}, filetype)."""
    filetype_code = struct.unpack_from("<I", header, 12)[0]
    filetype = MACH_FILETYPES.get(filetype_code, f"type_{filetype_code}")
    sections: dict[str, tuple[int, int, int]] = {}
    for kind, cmd in mach_commands(header):
        if kind != 0x19 or cmd[8:24].rstrip(b"\0") != b"__TEXT":
            continue
        count = struct.unpack_from("<I", cmd, 64)[0]
        if 72 + 80 * count != len(cmd):
            break
        for pos in range(72, len(cmd), 80):
            name_raw, addr, size, offset = struct.unpack_from("<16s16xQQI", cmd, pos)
            if not size:
                continue
            sec_name = name_raw.rstrip(b"\0").decode("utf-8", errors="replace")
            sections[sec_name] = (addr, size, offset)
    return sections, filetype


def _extract_function_starts(path: Path, image: dict[str, Any], header: bytes) -> list[int]:
    """Decode LC_FUNCTION_STARTS into sorted unslid function entry VAs."""
    tables = [c for kind, c in mach_commands(header) if kind == 0x26]
    if len(tables) != 1 or len(tables[0]) != 16:
        return []
    offset, size = struct.unpack_from("<II", tables[0], 8)
    if size > 2 << 20 or offset < len(header) or offset + size > image["slice_size"]:
        return []
    with path.open("rb") as f:
        f.seek(image["slice_offset"] + offset)
        data = f.read(size)
    if len(data) != size:
        return []
    start = int(image["preferred_base"], 16)
    starts: list[int] = []
    delta = shift = 0
    for b in data:
        delta |= (b & 127) << shift
        if b & 128:
            shift += 7
            if shift > 63:
                return []
        elif not delta:
            break
        else:
            start += delta
            if start % 4 or start >= 1 << 64 or len(starts) >= 262144:
                return []
            starts.append(start)
            delta = shift = 0
    return starts


def _find_enclosing_function(
    site: int,
    func_starts: list[int],
    defined_addrs: list[int],
    defined_syms: dict[int, str],
) -> tuple[str | None, str | None]:
    """Resolve the enclosing function VA and symbol name for a __text site."""
    entry: int | None = None
    if func_starts:
        idx = bisect_right(func_starts, site)
        if idx > 0:
            entry = func_starts[idx - 1]
    sym_name: str | None = None
    if entry is not None and entry in defined_syms:
        sym_name = defined_syms[entry]
    elif defined_addrs:
        idx = bisect_right(defined_addrs, site)
        if idx > 0:
            cand = defined_addrs[idx - 1]
            if entry is None or cand >= entry:
                entry = cand if entry is None else entry
                sym_name = defined_syms.get(cand)
    return (hex(entry) if entry is not None else None), sym_name


def scan_cstring_indicators(
    path: Path,
    image: dict[str, Any],
    sections: dict[str, tuple[int, int, int]],
) -> dict[str, list[dict[str, Any]]]:
    """Scan __TEXT,__cstring for exact NUL-terminated indicator strings."""
    if "__cstring" not in sections:
        return {}
    va_start, size, file_off = sections["__cstring"]
    if size <= 0 or size > MAX_CSTRING_SCAN_BYTES:
        return {}
    with path.open("rb") as f:
        f.seek(image["slice_offset"] + file_off)
        data = f.read(size)
    if len(data) != size:
        return {}
    hits: dict[str, list[dict[str, Any]]] = {}
    for indicator in CSTRING_INDICATORS:
        needle = indicator.encode("ascii") + b"\0"
        pos = 0
        while True:
            idx = data.find(needle, pos)
            if idx < 0:
                break
            if idx == 0 or data[idx - 1] == 0:
                va = va_start + idx
                hits.setdefault(indicator, []).append(
                    {
                        "address": hex(va),
                        "file_offset": image["slice_offset"] + file_off + idx,
                        "bytes": needle.hex(),
                        "value": indicator,
                    }
                )
            pos = idx + len(needle)
    return hits


def scan_direct_stub_callers(
    path: Path,
    image: dict[str, Any],
    sections: dict[str, tuple[int, int, int]],
    matched_stubs: dict[int, str],
    func_starts: list[int],
    defined_syms: list[tuple[int, str]],
    warnings: list[str],
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, int]]:
    """Scan ARM64 __text instructions for direct `bl`/`b` branches to matched import stubs."""
    callers_by_sym: dict[str, list[dict[str, Any]]] = {}
    counts_by_sym: dict[str, int] = {}
    if not matched_stubs or "__text" not in sections:
        return callers_by_sym, counts_by_sym
    va_start, size, file_off = sections["__text"]
    if size <= 0 or size % 4:
        return callers_by_sym, counts_by_sym
    if size > MAX_TEXT_SCAN_BYTES:
        warnings.append(
            f"__text ({size} bytes) exceeds {MAX_TEXT_SCAN_BYTES} byte scan cap; caller scan truncated."
        )
        size = MAX_TEXT_SCAN_BYTES - (MAX_TEXT_SCAN_BYTES % 4)
    with path.open("rb") as f:
        f.seek(image["slice_offset"] + file_off)
        code = f.read(size)
    if len(code) != size:
        warnings.append("Truncated __text section during caller scan.")
        return callers_by_sym, counts_by_sym

    preferred = int(image["preferred_base"], 16)
    defined_addrs = [a for a, _ in defined_syms]
    defined_map = dict(defined_syms)
    min_stub = min(matched_stubs)
    max_stub = max(matched_stubs)

    for offset, (word,) in enumerate(struct.iter_unpack("<I", code)):
        top = word >> 26
        if top not in (0x25, 0x05):  # bl / b
            continue
        pc = va_start + offset * 4
        target = _branch_target(pc, word)
        if not (min_stub <= target <= max_stub) or target not in matched_stubs:
            continue
        canonical = matched_stubs[target]
        counts_by_sym[canonical] = counts_by_sym.get(canonical, 0) + 1
        bucket = callers_by_sym.setdefault(canonical, [])
        if len(bucket) >= MAX_STORED_CALLERS_PER_SYMBOL:
            continue
        entry_hex, sym_name = _find_enclosing_function(pc, func_starts, defined_addrs, defined_map)
        bucket.append(
            {
                "call_site": hex(pc),
                "offset": hex(pc - preferred),
                "file_offset": image["slice_offset"] + file_off + offset * 4,
                "bytes": code[offset * 4 : offset * 4 + 4].hex(),
                "mnemonic": "bl" if top == 0x25 else "b",
                "stub_address": hex(target),
                "enclosing_function": entry_hex,
                "enclosing_symbol": sym_name,
            }
        )
    return callers_by_sym, counts_by_sym


def _find_guarding_branch(ctx: Any, call_site: int) -> int | None:
    """Locate the closest preceding conditional branch within the enclosing function."""
    try:
        from hopper_explain_call import branch_mnemonic
    except ImportError:
        return None
    try:
        flow = ctx.flow()
        pc = call_site - ctx.text.slide
        entry = flow.entry(pc)
        words = flow.words(entry)
    except (ValueError, OSError):
        return None
    for probe in range(pc - 4, max(entry - 4, pc - 68), -4):
        word = words.get(probe)
        if word is None:
            break
        if branch_mnemonic(word):
            return probe + ctx.text.slide
    return None


def _summarize_call_explanation(report: dict[str, Any]) -> dict[str, Any]:
    flow = report.get("flow", {})
    inputs_summary: dict[str, Any] = {}
    for reg, val in flow.get("inputs", {}).items():
        if isinstance(val, dict):
            entry: dict[str, Any] = {"status": val.get("status", "unknown")}
            if "value" in val:
                entry["value"] = val["value"]
            if "text_candidate" in val:
                entry["text_candidate"] = val["text_candidate"]
            if "reason" in val and "value" not in val:
                entry["reason"] = val["reason"]
            inputs_summary[reg] = entry
    evidence_steps: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for val in flow.get("inputs", {}).values():
        if isinstance(val, dict):
            for step in val.get("evidence", []):
                key = (step["address"], step["instruction"])
                if key not in seen:
                    seen.add(key)
                    evidence_steps.append(step)
    return {
        "scope": flow.get("scope"),
        "callers": flow.get("callers", []),
        "inputs": inputs_summary,
        "import": report.get("import"),
        "warnings": report.get("warnings", []),
        "evidence": evidence_steps[:12],
    }


def _summarize_branch_explanation(report: dict[str, Any]) -> dict[str, Any]:
    return {
        "site": report.get("site"),
        "mnemonic": report.get("mnemonic"),
        "status": report.get("status"),
        "taken": report.get("taken"),
        "summary": report.get("summary"),
        "warnings": report.get("warnings", []),
        "evidence": report.get("evidence", [])[:8],
    }


def attach_caller_explanations(
    binary: Path,
    arch: str,
    categories: dict[str, dict[str, Any]],
    *,
    max_callers: int = DEFAULT_MAX_CALLERS,
    document: Any = None,
    warnings: list[str] | None = None,
    optional_helpers: bool = False,
) -> int:
    """Attach bounded `hopper_explain_call` / `hopper_explain_branch` evidence to callers."""
    if max_callers <= 0:
        return 0
    warn = warnings if warnings is not None else []
    try:
        import hopper_explain_branch as branch_mod
        import hopper_explain_call as call_mod
    except ImportError:
        if not optional_helpers:
            warn.append(
                "Caller path explanation skipped: hopper_explain_call/hopper_explain_branch unavailable."
            )
        return 0

    # Collect prioritized direct `bl` callers across matched categories (high severity first).
    ordered_callers: list[dict[str, Any]] = []
    seen_sites: set[str] = set()
    sorted_cats = sorted(
        categories.items(),
        key=lambda item: (-SEVERITY_RANK.get(item[1]["severity"], 0), item[0]),
    )
    for _, cat_data in sorted_cats:
        for match in cat_data["matches"]:
            for caller in match["callers"]:
                if caller.get("mnemonic") != "bl":
                    continue
                site_str = caller["call_site"]
                if site_str in seen_sites:
                    continue
                seen_sites.add(site_str)
                ordered_callers.append(caller)
                if len(ordered_callers) >= max_callers:
                    break
            if len(ordered_callers) >= max_callers:
                break
        if len(ordered_callers) >= max_callers:
            break

    if not ordered_callers:
        return 0

    explained = 0
    try:
        with call_mod.AnalysisContext(binary, arch, document=document) as ctx:
            for caller in ordered_callers:
                site_int = int(caller["call_site"], 16)
                try:
                    call_rep = ctx.explain(site_int)
                    caller["call_explanation"] = _summarize_call_explanation(call_rep)
                    explained += 1
                except (ValueError, OSError, subprocess.SubprocessError) as exc:
                    caller["call_explanation"] = {"error": str(exc)}
                guard_addr = _find_guarding_branch(ctx, site_int)
                if guard_addr is not None:
                    try:
                        branch_rep = branch_mod.explain_branch(
                            binary, guard_addr, arch=arch, document=document
                        )
                        caller["branch_explanation"] = _summarize_branch_explanation(branch_rep)
                    except (ValueError, OSError, subprocess.SubprocessError) as exc:
                        caller["branch_explanation"] = {
                            "site": hex(guard_addr),
                            "error": str(exc),
                        }
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        warn.append(f"Caller explanation context unavailable: {exc}")
    return explained


def _build_next_commands(
    binary_display: str,
    arch: str,
    categories: dict[str, dict[str, Any]],
    *,
    limit: int = 8,
) -> list[str]:
    commands: list[str] = []
    seen_calls: set[str] = set()
    seen_funcs: set[str] = set()
    sorted_cats = sorted(
        categories.items(),
        key=lambda item: (-SEVERITY_RANK.get(item[1]["severity"], 0), item[0]),
    )
    quoted = f'"{binary_display}"' if " " in binary_display else binary_display
    for _, cat_data in sorted_cats:
        for match in cat_data["matches"]:
            for caller in match["callers"]:
                site = caller["call_site"]
                if caller.get("mnemonic") == "bl" and site not in seen_calls:
                    seen_calls.add(site)
                    commands.append(f"python3 hopper_explain_call.py {quoted} {site} --arch {arch}")
                fn = caller.get("enclosing_function")
                if fn and fn not in seen_funcs and len(commands) < limit:
                    seen_funcs.add(fn)
                    commands.append(
                        f"python3 hopper_explain_function.py {quoted} {fn} --arch {arch}"
                    )
                branch = caller.get("branch_explanation")
                if (
                    isinstance(branch, dict)
                    and branch.get("site")
                    and "error" not in branch
                    and len(commands) < limit
                ):
                    cmd = f"python3 hopper_explain_branch.py {quoted} {branch['site']} --arch {arch}"
                    if cmd not in commands:
                        commands.append(cmd)
                if len(commands) >= limit:
                    return commands
    return commands


def _collect_evidence(categories: dict[str, dict[str, Any]]) -> list[dict[str, str]]:
    steps: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for cat_id, cat_data in categories.items():
        for match in cat_data["matches"]:
            for caller in match["callers"]:
                addr = caller["call_site"]
                raw_bytes = caller.get("bytes")
                if not raw_bytes:
                    continue
                instr = f"{caller.get('mnemonic', 'bl')} {match['symbol']} ({cat_id})"
                key = (addr, instr)
                if key not in seen:
                    seen.add(key)
                    steps.append({"address": addr, "bytes": raw_bytes, "instruction": instr})
                for nested_key in ("call_explanation", "branch_explanation"):
                    nested = caller.get(nested_key)
                    if isinstance(nested, dict):
                        for step in nested.get("evidence", []):
                            if {"address", "bytes", "instruction"} <= step.keys():
                                nkey = (step["address"], step["instruction"])
                                if nkey not in seen:
                                    seen.add(nkey)
                                    steps.append(
                                        {
                                            "address": step["address"],
                                            "bytes": step["bytes"],
                                            "instruction": step["instruction"],
                                        }
                                    )
            for hit in match.get("string_hits", []):
                key = (hit["address"], f'cstring "{hit["value"]}" ({cat_id})')
                if key not in seen:
                    seen.add(key)
                    steps.append(
                        {
                            "address": hit["address"],
                            "bytes": hit["bytes"],
                            "instruction": key[1],
                        }
                    )
    return steps


def _finalize_report(
    *,
    mode: str,
    analysis_state: str,
    binary_name: str,
    binary_display: str,
    file_type: str,
    image: dict[str, Any],
    entitlements: dict[str, Any],
    linked_libraries: list[dict[str, Any]],
    privacy_frameworks: list[dict[str, Any]],
    total_imported_symbols: int,
    categories: dict[str, dict[str, Any]],
    explained_caller_count: int,
    warnings: list[str],
) -> dict[str, Any]:
    matched_symbol_count = sum(c["matched_count"] for c in categories.values())
    matched_category_count = sum(1 for c in categories.values() if c["matched_count"] > 0)
    total_caller_sites = sum(c["caller_count"] for c in categories.values())

    highest = "none"
    for fw in privacy_frameworks:
        if SEVERITY_RANK.get(fw["severity"], 0) > SEVERITY_RANK[highest]:
            highest = fw["severity"]
    for cat in categories.values():
        if cat["matched_count"] > 0 and SEVERITY_RANK.get(cat["severity"], 0) > SEVERITY_RANK[highest]:
            highest = cat["severity"]

    summary_text = (
        f"{len(privacy_frameworks)} privacy framework"
        f"{'' if len(privacy_frameworks) == 1 else 's'} · "
        f"{matched_symbol_count} matched symbol"
        f"{'' if matched_symbol_count == 1 else 's'} across "
        f"{matched_category_count} categor"
        f"{'y' if matched_category_count == 1 else 'ies'} · "
        f"{total_caller_sites} caller site"
        f"{'' if total_caller_sites == 1 else 's'}"
    )

    evidence = _collect_evidence(categories)
    next_commands = _build_next_commands(binary_display, image["architecture"], categories)

    return {
        "tool": TOOL_NAME,
        "kind": "privacy_import_audit",
        "version": VERSION,
        "schema_version": SCHEMA_VERSION,
        "analysis_state": analysis_state,
        "mode": mode,
        "binary": {
            "name": binary_name,
            "file_type": file_type,
        },
        "image": image,
        "entitlements": entitlements,
        "linked_libraries": linked_libraries,
        "privacy_frameworks": privacy_frameworks,
        "categories": categories,
        "summary": {
            "total_linked_libraries": len(linked_libraries),
            "privacy_framework_count": len(privacy_frameworks),
            "total_imported_symbols": total_imported_symbols,
            "matched_symbol_count": matched_symbol_count,
            "matched_category_count": matched_category_count,
            "total_caller_sites": total_caller_sites,
            "explained_caller_count": explained_caller_count,
            "highest_severity": highest,
            "text": summary_text,
        },
        "evidence": evidence,
        "next_commands": next_commands,
        "warnings": list(dict.fromkeys(warnings)),
    }


def _empty_categories() -> dict[str, dict[str, Any]]:
    return {
        cat_id: {
            "title": cat["title"],
            "severity": cat["severity"],
            "description": cat["description"],
            "matched_count": 0,
            "caller_count": 0,
            "matches": [],
        }
        for cat_id, cat in AUDIT_CATALOG.items()
    }


def audit_binary(
    binary: str | Path,
    *,
    arch: str | None = None,
    explain_callers: bool = False,
    max_callers: int = DEFAULT_MAX_CALLERS,
) -> dict[str, Any]:
    """Audit an Apple Silicon Mach-O binary, .dylib, or .node addon from the CLI."""
    path = Path(binary)
    if not path.is_file():
        raise ValueError(f"Mach-O file not found: {path}")
    image, header = select_image(path, arch)
    selected_arch = image["architecture"]
    if selected_arch not in ("arm64", "arm64e"):
        raise ValueError("Select an arm64 or arm64e Apple Silicon Mach-O slice")

    warnings: list[str] = []
    sections, file_type = _extract_text_sections(header)
    resolved = str(path.resolve())

    # 1. Linked libraries via otool -L (with Mach-O load-command fallback).
    linked_libraries: list[dict[str, Any]]
    try:
        otool_l_out = apple_tool(["otool", "-arch", selected_arch, "-L", resolved])
        linked_libraries = parse_otool_libraries(otool_l_out)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        warnings.append(f"otool -L unavailable, fell back to Mach-O load commands: {exc}")
        linked_libraries = parse_header_libraries(header)
    privacy_frameworks = classify_privacy_frameworks(linked_libraries)

    # 2. Undefined external symbols via nm -u.
    imported_symbols: list[str] = []
    try:
        nm_u_out = apple_tool(["nm", "-arch", selected_arch, "-u", resolved])
        imported_symbols = parse_nm_undefined(nm_u_out)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        warnings.append(f"nm -u unavailable: {exc}")

    # 3. Indirect stubs/GOT via otool -Iv.
    stubs_by_va: dict[int, str] = {}
    gots_by_va: dict[int, str] = {}
    try:
        otool_iv_out = apple_tool(["otool", "-arch", selected_arch, "-Iv", resolved])
        stubs_by_va, gots_by_va = parse_otool_indirect_symbols(otool_iv_out)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        warnings.append(f"otool -Iv unavailable: {exc}")

    # 4. Library bindings via dyld_info -fixups (best-effort).
    sym_to_lib: dict[str, str] = {}
    try:
        fixups_out = dyld_info(path, image, "-fixups")
        sym_to_lib, _ = parse_dyld_fixup_libraries(fixups_out)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        warnings.append(f"dyld_info -fixups unavailable: {exc}")

    # 5. Defined local symbols (for enclosing function names) + LC_FUNCTION_STARTS.
    defined_syms: list[tuple[int, str]] = []
    try:
        nm_def_out = apple_tool(["nm", "-arch", selected_arch, "-nU", resolved])
        defined_syms = parse_nm_defined(nm_def_out)
    except (OSError, subprocess.SubprocessError, ValueError):
        defined_syms = []
    if defined_syms:
        demangled = swift_names([name for _, name in defined_syms])
        if demangled:
            defined_syms = [(addr, demangled.get(name, name)) for addr, name in defined_syms]
    func_starts = _extract_function_starts(path, image, header)

    # 6. Entitlements via codesign.
    entitlements = inspect_codesign_entitlements(path, warnings)

    # Merge all observed external symbols (nm -u, stubs, GOT, dyld fixups).
    all_raw_symbols: set[str] = set(imported_symbols)
    all_raw_symbols.update(stubs_by_va.values())
    all_raw_symbols.update(gots_by_va.values())
    all_raw_symbols.update(sym_to_lib.keys())

    # Match catalog symbols.
    matched_records: dict[str, dict[str, Any]] = {}
    matched_raw_symbols: set[str] = set()
    for raw_sym in sorted(all_raw_symbols):
        hit = match_catalog_symbol(raw_sym)
        if not hit:
            continue
        canonical, cat_id, severity, desc, match_kind = hit
        matched_raw_symbols.add(raw_sym)
        rec = matched_records.setdefault(
            canonical,
            {
                "symbol": canonical,
                "category": cat_id,
                "raw_symbols": [],
                "match_kind": match_kind,
                "library": None,
                "severity": severity,
                "description": desc,
                "stub_addresses": [],
                "got_addresses": [],
                "caller_count": 0,
                "callers": [],
            },
        )
        if raw_sym not in rec["raw_symbols"]:
            rec["raw_symbols"].append(raw_sym)
        if rec["library"] is None and raw_sym in sym_to_lib:
            rec["library"] = sym_to_lib[raw_sym]

    # Map stubs and GOT slots belonging to matched symbols.
    matched_stubs: dict[int, str] = {}
    for va, raw_sym in sorted(stubs_by_va.items()):
        hit = match_catalog_symbol(raw_sym)
        if hit and hit[0] in matched_records:
            canonical = hit[0]
            matched_stubs[va] = canonical
            hex_va = hex(va)
            if hex_va not in matched_records[canonical]["stub_addresses"]:
                matched_records[canonical]["stub_addresses"].append(hex_va)
    for va, raw_sym in sorted(gots_by_va.items()):
        hit = match_catalog_symbol(raw_sym)
        if hit and hit[0] in matched_records:
            canonical = hit[0]
            hex_va = hex(va)
            if hex_va not in matched_records[canonical]["got_addresses"]:
                matched_records[canonical]["got_addresses"].append(hex_va)

    # Scan __text for direct `bl`/`b` callers to matched stubs.
    callers_by_sym, counts_by_sym = scan_direct_stub_callers(
        path, image, sections, matched_stubs, func_starts, defined_syms, warnings
    )

    # Fallback: if matched symbols exist but no stubs were resolved via otool -Iv,
    # attempt bounded objdump --macho -d parsing on smaller binaries.
    if matched_raw_symbols and not matched_stubs and image["slice_size"] <= 16 << 20:
        try:
            objdump_out = apple_tool(
                ["objdump", "--macho", "-d", f"--arch={selected_arch}", resolved]
            )
            fallback_callers = parse_objdump_callers(objdump_out, matched_raw_symbols)
            for canonical, items in fallback_callers.items():
                callers_by_sym[canonical] = items
                counts_by_sym[canonical] = len(items)
        except (OSError, subprocess.SubprocessError, ValueError):
            pass

    for canonical, rec in matched_records.items():
        rec["callers"] = callers_by_sym.get(canonical, [])
        rec["caller_count"] = counts_by_sym.get(canonical, len(rec["callers"]))

    # Scan __cstring for hardware/platform indicator strings (e.g. IOPlatformExpertDevice).
    cstring_hits = scan_cstring_indicators(path, image, sections)
    for indicator, hits in cstring_hits.items():
        cat_id, desc = CSTRING_INDICATORS[indicator]
        if indicator in matched_records:
            matched_records[indicator]["string_hits"] = hits
        else:
            matched_records[indicator] = {
                "symbol": indicator,
                "category": cat_id,
                "raw_symbols": [],
                "match_kind": "cstring_indicator",
                "library": None,
                "severity": AUDIT_CATALOG[cat_id]["severity"],
                "description": desc,
                "stub_addresses": [],
                "got_addresses": [],
                "caller_count": 0,
                "callers": [],
                "string_hits": hits,
            }

    # Assemble deterministic categorized output.
    categories = _empty_categories()
    for canonical in sorted(matched_records):
        rec = dict(matched_records[canonical])
        cat_id = rec.pop("category")
        categories[cat_id]["matches"].append(rec)
        categories[cat_id]["matched_count"] += 1
        categories[cat_id]["caller_count"] += rec["caller_count"]

    explained_count = 0
    if explain_callers:
        explained_count = attach_caller_explanations(
            path,
            selected_arch,
            categories,
            max_callers=max_callers,
            warnings=warnings,
        )

    return _finalize_report(
        mode="cli",
        analysis_state="offline",
        binary_name=path.name,
        binary_display=str(binary),
        file_type=file_type,
        image=image,
        entitlements=entitlements,
        linked_libraries=linked_libraries,
        privacy_frameworks=privacy_frameworks,
        total_imported_symbols=len(all_raw_symbols),
        categories=categories,
        explained_caller_count=explained_count,
        warnings=warnings,
    )


def audit_hopper_document(
    document: Any,
    *,
    explain_callers: bool = True,
    max_callers: int = DEFAULT_MAX_CALLERS,
    optional_helpers: bool = True,
) -> dict[str, Any]:
    """Audit the currently open Mach-O document directly via Hopper 6's Python API."""
    if document is None:
        raise ValueError("Open a Mach-O document first")
    image, header = document_image(document)
    selected_arch = image["architecture"]
    if selected_arch not in ("arm64", "arm64e"):
        raise ValueError("Select an arm64 or arm64e Mach-O document")

    warnings: list[str] = []
    bg_active = bool(optional(document, "backgroundProcessActive", default=False))
    analysis_state = "incomplete" if bg_active else "ready"
    if bg_active:
        warnings.append("Hopper is still analyzing. Repeat after analysis finishes.")

    exec_path_raw = optional(document, "getExecutableFilePath", default="")
    exec_path = Path(exec_path_raw) if exec_path_raw else Path("document")
    _, file_type = _extract_text_sections(header)

    # Linked libraries & entitlements from the backing Mach-O file (read-only).
    linked_libraries = parse_header_libraries(header)
    if exec_path.is_file():
        try:
            otool_l_out = apple_tool(
                ["otool", "-arch", selected_arch, "-L", str(exec_path.resolve())]
            )
            parsed = parse_otool_libraries(otool_l_out)
            if parsed:
                linked_libraries = parsed
        except (OSError, subprocess.SubprocessError, ValueError):
            pass
        entitlements = inspect_codesign_entitlements(exec_path, warnings)
    else:
        entitlements = {
            "status": "unavailable",
            "identifier": None,
            "team_id": None,
            "entitlements": {},
            "privacy_entitlements": [],
        }
    privacy_frameworks = classify_privacy_frameworks(linked_libraries)

    # Inspect named symbols and xrefs directly across Hopper segments.
    image_base = int(image["image_base"], 16)
    segments = list(optional(document, "getSegmentsList", default=()) or ())
    seen_external: set[str] = set()
    matched_records: dict[str, dict[str, Any]] = {}

    def record_caller(canonical: str, site: int, stub_addr: int | None) -> None:
        caller_seg = optional(document, "getSegmentAtAddress", site)
        if caller_seg is None:
            return
        seg_name = optional(caller_seg, "getName", default="")
        if seg_name not in ("__TEXT", "TEXT"):
            return
        rec = matched_records[canonical]
        if any(c["call_site"] == hex(site) for c in rec["callers"]):
            return
        rec["caller_count"] += 1
        if len(rec["callers"]) >= MAX_STORED_CALLERS_PER_SYMBOL:
            return
        raw_bytes = optional(caller_seg, "readBytes", site, 4)
        bytes_hex = raw_bytes.hex() if isinstance(raw_bytes, (bytes, bytearray)) else ""
        mnemonic = "bl"
        if isinstance(raw_bytes, (bytes, bytearray)) and len(raw_bytes) == 4:
            word = int.from_bytes(raw_bytes, "little")
            if word >> 26 == 0x05:
                mnemonic = "b"
            elif word >> 26 != 0x25:
                instr_obj = optional(caller_seg, "getInstructionAtAddress", site)
                instr_str = optional(instr_obj, "getInstructionString", default="") if instr_obj else ""
                mnemonic = instr_str.split()[0] if instr_str else "xref"
        proc = optional(caller_seg, "getProcedureAtAddress", site)
        entry = optional(proc, "getEntryPoint") if proc is not None else None
        enclosing_sym = (
            optional(document, "getNameAtAddress", entry)
            or optional(caller_seg, "getNameAtAddress", entry)
            if entry is not None
            else None
        )
        rec["callers"].append(
            {
                "call_site": hex(site),
                "offset": hex(site - image_base),
                "bytes": bytes_hex,
                "mnemonic": mnemonic,
                "stub_address": hex(stub_addr) if stub_addr is not None else None,
                "enclosing_function": hex(entry) if entry is not None else None,
                "enclosing_symbol": enclosing_sym,
            }
        )

    def resolve_refs_from_segment(seg: Any, addr: int, canonical: str, depth: int = 0) -> None:
        if depth > 2:
            return
        refs = optional(seg, "getReferencesOfAddress", addr, default=()) or ()
        for ref in sorted(refs):
            ref_seg = optional(document, "getSegmentAtAddress", ref)
            if ref_seg is None:
                continue
            ref_sec = optional(ref_seg, "getSectionAtAddress", ref)
            ref_sec_name = optional(ref_sec, "getName", default="") if ref_sec else ""
            if ref_sec_name in STUB_SECTION_NAMES:
                hex_stub = hex(ref)
                if hex_stub not in matched_records[canonical]["stub_addresses"]:
                    matched_records[canonical]["stub_addresses"].append(hex_stub)
                resolve_refs_from_segment(ref_seg, ref, canonical, depth + 1)
            elif ref_sec_name in GOT_SECTION_NAMES:
                hex_got = hex(ref)
                if hex_got not in matched_records[canonical]["got_addresses"]:
                    matched_records[canonical]["got_addresses"].append(hex_got)
                resolve_refs_from_segment(ref_seg, ref, canonical, depth + 1)
            else:
                stub_addr = addr if depth > 0 else None
                record_caller(canonical, ref, stub_addr)

    for seg in segments:
        seg_name = optional(seg, "getName", default="")
        named_addrs = optional(seg, "getNamedAddresses", default=()) or ()
        for addr in named_addrs:
            raw_sym = (
                optional(seg, "getNameAtAddress", addr)
                or optional(document, "getNameAtAddress", addr)
                or ""
            )
            if not raw_sym:
                continue
            sec = optional(seg, "getSectionAtAddress", addr)
            sec_name = optional(sec, "getName", default="") if sec else ""
            is_external_or_stub = (
                seg_name == "External Symbols"
                or sec_name in STUB_SECTION_NAMES
                or sec_name in GOT_SECTION_NAMES
                or raw_sym.startswith(("imp___stubs__", "imp___auth_stubs__", "_OBJC_CLASS_$_"))
            )
            if not is_external_or_stub:
                continue
            seen_external.add(raw_sym)
            hit = match_catalog_symbol(raw_sym)
            if not hit:
                continue
            canonical, cat_id, severity, desc, match_kind = hit
            rec = matched_records.setdefault(
                canonical,
                {
                    "symbol": canonical,
                    "category": cat_id,
                    "raw_symbols": [],
                    "match_kind": match_kind,
                    "library": None,
                    "severity": severity,
                    "description": desc,
                    "stub_addresses": [],
                    "got_addresses": [],
                    "caller_count": 0,
                    "callers": [],
                },
            )
            if raw_sym not in rec["raw_symbols"]:
                rec["raw_symbols"].append(raw_sym)
            if sec_name in STUB_SECTION_NAMES and hex(addr) not in rec["stub_addresses"]:
                rec["stub_addresses"].append(hex(addr))
            elif sec_name in GOT_SECTION_NAMES and hex(addr) not in rec["got_addresses"]:
                rec["got_addresses"].append(hex(addr))
            resolve_refs_from_segment(seg, addr, canonical, depth=1 if sec_name in STUB_SECTION_NAMES else 0)

        # Check strings in segment for cstring indicators (e.g. IOPlatformExpertDevice).
        strings = optional(seg, "getStringsList", default=()) or ()
        for item in strings:
            if not isinstance(item, (tuple, list)) or len(item) != 2:
                continue
            s_addr, s_val = item
            if isinstance(s_val, str) and s_val in CSTRING_INDICATORS:
                cat_id, desc = CSTRING_INDICATORS[s_val]
                hit_entry = {
                    "address": hex(s_addr),
                    "bytes": (s_val.encode("ascii") + b"\0").hex(),
                    "value": s_val,
                }
                if s_val in matched_records:
                    matched_records[s_val].setdefault("string_hits", []).append(hit_entry)
                else:
                    matched_records[s_val] = {
                        "symbol": s_val,
                        "category": cat_id,
                        "raw_symbols": [],
                        "match_kind": "cstring_indicator",
                        "library": None,
                        "severity": AUDIT_CATALOG[cat_id]["severity"],
                        "description": desc,
                        "stub_addresses": [],
                        "got_addresses": [],
                        "caller_count": 0,
                        "callers": [],
                        "string_hits": [hit_entry],
                    }

    # Sort callers deterministically per symbol.
    categories = _empty_categories()
    for canonical in sorted(matched_records):
        rec = dict(matched_records[canonical])
        rec["callers"].sort(key=lambda c: int(c["call_site"], 16))
        cat_id = rec.pop("category")
        categories[cat_id]["matches"].append(rec)
        categories[cat_id]["matched_count"] += 1
        categories[cat_id]["caller_count"] += rec["caller_count"]

    explained_count = 0
    if explain_callers and exec_path.is_file() and analysis_state == "ready":
        explained_count = attach_caller_explanations(
            exec_path,
            selected_arch,
            categories,
            max_callers=max_callers,
            document=document,
            warnings=warnings,
            optional_helpers=optional_helpers,
        )

    return _finalize_report(
        mode="hopper",
        analysis_state=analysis_state,
        binary_name=exec_path.name,
        binary_display=exec_path.name,
        file_type=file_type,
        image=image,
        entitlements=entitlements,
        linked_libraries=linked_libraries,
        privacy_frameworks=privacy_frameworks,
        total_imported_symbols=len(seen_external),
        categories=categories,
        explained_caller_count=explained_count,
        warnings=warnings,
    )


def render_markdown(report: dict[str, Any]) -> str:
    """Render a deterministic, human-readable Markdown privacy import audit report."""
    img = report["image"]
    summary = report["summary"]
    ent = report["entitlements"]
    lines: list[str] = [
        f"# Privacy & Anti-Analysis Import Audit: {safe_code_span(report['binary']['name'])}",
        "",
        f"**Summary:** {summary['text']} (highest severity: **{summary['highest_severity']}**)",
        "",
        "## Binary Slice Identity",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Binary | {safe_code_span(report['binary']['name'])} ({report['binary']['file_type']}) |",
        f"| Architecture | `{img['architecture']}` |",
        f"| UUID | `{img['uuid']}` |",
        f"| SHA-256 | `{img['sha256']}` |",
        f"| Slice Offset / Size | `{img['slice_offset']}` / `{img['slice_size']}` bytes |",
        f"| Preferred / Image Base | `{img['preferred_base']}` / `{img['image_base']}` |",
        f"| Mode / State | `{report['mode']}` / `{report['analysis_state']}` |",
        "",
        "## Code Signing & Entitlements",
        "",
        f"- **Status:** `{ent['status']}`",
    ]
    if ent.get("identifier"):
        lines.append(f"- **Signing Identifier:** {safe_code_span(ent['identifier'])}")
    if ent.get("team_id"):
        lines.append(f"- **Team ID:** {safe_code_span(ent['team_id'])}")
    priv_ents = ent.get("privacy_entitlements", [])
    if priv_ents:
        lines.extend(
            [
                "",
                "| Entitlement | Value | Note |",
                "|---|---|---|",
            ]
        )
        for item in priv_ents:
            val_text = json.dumps(item["value"], ensure_ascii=False)
            lines.append(
                f"| {safe_code_span(item['key'])} | {safe_code_span(val_text)} | {item['description']} |"
            )
    else:
        lines.append("- **Privacy-Relevant Entitlements:** None recorded.")

    lines.extend(["", "## Linked Privacy-Relevant Frameworks", ""])
    frameworks = report.get("privacy_frameworks", [])
    if frameworks:
        lines.extend(
            [
                "| Framework | Category | Severity | Link | Install Path |",
                "|---|---|---|---|---|",
            ]
        )
        for fw in frameworks:
            link_kind = "weak" if fw["weak"] else "required"
            lines.append(
                f"| {safe_code_span(fw['name'])} | `{fw['category']}` | **{fw['severity']}** | {link_kind} | {safe_code_span(fw['path'])} |"
            )
    else:
        lines.append("No cataloged privacy-relevant frameworks linked.")

    lines.extend(["", "## Categorized Import Findings", ""])
    any_match = False
    for cat_id, cat in report["categories"].items():
        if not cat["matches"]:
            continue
        any_match = True
        lines.extend(
            [
                f"### {cat['title']} (`{cat_id}` — {cat['severity']})",
                "",
                cat["description"],
                "",
                "| Symbol | Kind | Library | Stubs | Callers | Note |",
                "|---|---|---|---|---:|---|",
            ]
        )
        for match in cat["matches"]:
            stubs_str = ", ".join(f"`{a}`" for a in match["stub_addresses"][:3]) or "—"
            lib_str = safe_code_span(match["library"]) if match.get("library") else "—"
            lines.append(
                f"| {safe_code_span(match['symbol'])} | `{match['match_kind']}` | {lib_str} | {stubs_str} | {match['caller_count']} | {match['description']} |"
            )
        # Detail callers and optional path/branch evidence.
        detailed_lines: list[str] = []
        for match in cat["matches"]:
            for caller in match["callers"]:
                fn_label = ""
                if caller.get("enclosing_symbol"):
                    fn_label = f" in {safe_code_span(caller['enclosing_symbol'])}"
                elif caller.get("enclosing_function"):
                    fn_label = f" in `{caller['enclosing_function']}`"
                detailed_lines.append(
                    f"- `{caller['call_site']}` (`{caller['mnemonic']}` → {safe_code_span(match['symbol'])}){fn_label}"
                )
                ce = caller.get("call_explanation")
                if isinstance(ce, dict) and "error" not in ce:
                    if ce.get("scope"):
                        detailed_lines.append(f"  - Call trace scope: {ce['scope']}")
                    resolved_inputs = [
                        f"{reg}={v['text_candidate']!r}"
                        if "text_candidate" in v
                        else f"{reg}={v['value']}"
                        for reg, v in ce.get("inputs", {}).items()
                        if "value" in v or "text_candidate" in v
                    ]
                    if resolved_inputs:
                        detailed_lines.append(
                            "  - Traced inputs: " + ", ".join(safe_code_span(x) for x in resolved_inputs)
                        )
                be = caller.get("branch_explanation")
                if isinstance(be, dict) and "error" not in be and be.get("site"):
                    detailed_lines.append(
                        f"  - Guarding branch `{be['site']}` (`{be.get('mnemonic')}`): status=`{be.get('status')}`, taken=`{be.get('taken')}`"
                    )
            for hit in match.get("string_hits", []):
                detailed_lines.append(
                    f"- `{hit['address']}` (`__cstring` indicator {safe_code_span(hit['value'])})"
                )
        if detailed_lines:
            lines.extend(["", "**Evidence & Caller Sites:**", "", *detailed_lines])
        lines.append("")

    if not any_match:
        lines.append("No cataloged privacy, credential, or anti-analysis imports matched.")
        lines.append("")

    next_cmds = report.get("next_commands", [])
    if next_cmds:
        lines.extend(["## Recommended Next Commands", "", "```sh", *next_cmds, "```", ""])

    if report.get("warnings"):
        lines.extend(["## Warnings & Limits", ""])
        for warning in report["warnings"]:
            lines.append(f"- {warning}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def render_text_summary(report: dict[str, Any]) -> str:
    """Compact plain-text summary for CLI stdout and Hopper's log/dialog."""
    img = report["image"]
    summary = report["summary"]
    lines = [
        f"Privacy Import Audit · {report['binary']['name']} ({img['architecture']})",
        f"SHA-256  {img['sha256']}",
        f"Signing  {report['entitlements']['status']}"
        + (
            f" ({report['entitlements']['identifier']})"
            if report["entitlements"].get("identifier")
            else ""
        ),
        f"Summary  {summary['text']} [highest: {summary['highest_severity']}]",
    ]
    if report["privacy_frameworks"]:
        fw_names = ", ".join(fw["name"] for fw in report["privacy_frameworks"])
        lines.append(f"Frameworks  {fw_names}")
    for cat_id, cat in report["categories"].items():
        if not cat["matches"]:
            continue
        syms = ", ".join(
            f"{m['symbol']}({m['caller_count']})" for m in cat["matches"]
        )
        lines.append(f"[{cat['severity'].upper()}] {cat['title']}: {syms}")
    if report["warnings"]:
        lines.extend(f"Warning  {w}" for w in report["warnings"])
    return "\n".join(lines)


def _safe_filename_stem(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._")
    return cleaned or "binary"


def save_to_investigation_dir(
    investigation_dir: Path,
    binary: Path,
    report: dict[str, Any],
) -> tuple[Path, Path]:
    """Save JSON + Markdown audit outputs into an investigation directory safely.

    If `investigation_dir` is a `hopper-workspace-1` folder (contains `manifest.json`),
    writes into `investigation_dir/audits/` so `reports/` stays strictly compatible with
    Hopper Investigations' `Workspace.records()` allowlist.
    """
    root = Path(investigation_dir)
    if root.is_symlink() or (root.exists() and not root.is_dir()):
        raise ValueError(f"Expected a directory for --investigation-dir: {root}")
    root.mkdir(parents=True, exist_ok=True)
    target_dir = root
    manifest_path = root / "manifest.json"
    if manifest_path.is_file():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            manifest = None
        if isinstance(manifest, dict) and manifest.get("format") == "hopper-workspace-1":
            target_dir = root / "audits"
            if target_dir.is_symlink():
                raise ValueError(f"Refusing symlink at {target_dir}")
            target_dir.mkdir(exist_ok=True)

    stem = _safe_filename_stem(report["binary"]["name"])
    arch = report["image"]["architecture"]
    json_path = target_dir / f"{stem}.{arch}.privacy_audit.json"
    md_path = target_dir / f"{stem}.{arch}.privacy_audit.md"
    check_outputs(binary, json_path, md_path)
    write_json(json_path, report)
    with atomic_output(md_path) as stream:
        stream.write(render_markdown(report))
    return json_path, md_path


def _flat_caller_entries(report: dict[str, Any]) -> list[tuple[str, str, str]]:
    """Return [(call_site, symbol, category_id), ...] for Hopper navigation."""
    rows: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    for cat_id, cat in report["categories"].items():
        for match in cat["matches"]:
            for caller in match["callers"]:
                site = caller["call_site"]
                if site not in seen:
                    seen.add(site)
                    rows.append((site, match["symbol"], cat_id))
    return rows


def run_in_hopper() -> None:
    document = Document.getCurrentDocument()
    if document is None:
        raise ValueError("Open a Mach-O document first")
    exec_path = Path(document.getExecutableFilePath())
    report = audit_hopper_document(
        document,
        explain_callers=True,
        max_callers=DEFAULT_MAX_CALLERS,
        optional_helpers=True,
    )
    summary = render_text_summary(report)
    callers = _flat_caller_entries(report)
    log_lines = [summary]
    if callers:
        log_lines.append("Caller sites:")
        for idx, (site, sym, cat_id) in enumerate(callers, 1):
            log_lines.append(f"  {idx}. {site}  {sym} ({cat_id})")
    document.log("\n".join(log_lines))

    buttons = ["Close", "Save report…"]
    if callers:
        buttons.append("Go to caller…")
    dialog_lines = summary.splitlines()[:14]
    if callers:
        dialog_lines.append(f"Logged {len(callers)} caller site(s). Use Go to caller… to jump.")
    choice = Document.message("\n".join(dialog_lines), buttons)
    if choice is None or not 0 < choice < len(buttons):
        return
    if Document.getCurrentDocument() != document:
        raise ValueError("Active document changed")

    action = buttons[choice]
    if action == "Go to caller…":
        selected = Document.ask("Caller number from the audit report in the log")
        if not selected or not selected.strip():
            return
        index = int(selected.strip()) - 1
        if not 0 <= index < len(callers):
            raise ValueError("Choose a caller number from the log")
        document.setCurrentAddress(int(callers[index][0], 16))
        return

    output = Document.askFile(
        "Save privacy audit report (.json or .md)", str(exec_path.parent), True
    )
    if not output:
        return
    check_outputs(exec_path, optional(document, "getDatabaseFilePath"), Path(output))
    if Path(output).suffix.lower() in (".md", ".markdown"):
        with atomic_output(output) as stream:
            stream.write(render_markdown(report))
    else:
        write_json(output, report)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="Mach-O executable, .dylib, or .node addon")
    parser.add_argument("--arch", choices=("arm64", "arm64e"), help="Mach-O slice architecture")
    parser.add_argument("--out-json", type=Path, help="Write deterministic JSON audit report")
    parser.add_argument("--out-md", type=Path, help="Write Markdown audit report")
    parser.add_argument(
        "--investigation-dir",
        type=Path,
        help="Save JSON and Markdown audit reports into an investigation directory",
    )
    parser.add_argument(
        "--explain-callers",
        action="store_true",
        help="Attach bounded hopper_explain_call / hopper_explain_branch evidence to callers",
    )
    parser.add_argument(
        "--max-callers",
        type=int,
        default=DEFAULT_MAX_CALLERS,
        help=f"Maximum callers to explain with --explain-callers (default: {DEFAULT_MAX_CALLERS})",
    )
    args = parser.parse_args(argv)
    if args.max_callers < 0:
        parser.error("--max-callers must be >= 0")

    try:
        check_outputs(args.binary, args.out_json, args.out_md)
        report = audit_binary(
            args.binary,
            arch=args.arch,
            explain_callers=args.explain_callers,
            max_callers=args.max_callers,
        )
        if args.out_json:
            write_json(args.out_json, report)
        if args.out_md:
            with atomic_output(args.out_md) as stream:
                stream.write(render_markdown(report))
        if args.investigation_dir:
            json_path, md_path = save_to_investigation_dir(
                args.investigation_dir, args.binary, report
            )
            print(f"Saved investigation audit: {json_path} and {md_path}")
    except (ValueError, OSError) as error:
        parser.error(str(error))

    print(render_text_summary(report))
    if report["next_commands"]:
        print("\nNext commands:")
        for cmd in report["next_commands"][:5]:
            print("  " + cmd)


if HAS_HOPPER:
    try:
        run_in_hopper()
    except (ValueError, OSError, TypeError, RuntimeError) as error:
        Document.message(str(error), ["Close"])
elif __name__ == "__main__":
    main()
