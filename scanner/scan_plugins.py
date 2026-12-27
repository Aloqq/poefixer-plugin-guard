#!/usr/bin/env python3
"""
POEFixer Plugin Security Scanner (zero external dependencies).

Performs static PE32/PE32+ analysis (imports, section entropy, ASCII & UTF-16LE
strings, HTTP POST/PUT detection, webhooks, dangerous WinAPI calls), optional
VirusTotal v3 lookup/upload, capability diffing against a previous manifest,
and outputs `plugins_security.json` for POEFixer's Plugin Manager.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import math
import os
import re
import struct
import sys
import time
import urllib.error
import urllib.request
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


# --- Capability rules ---------------------------------------------------------

DLL_IMPORT_RULES: dict[str, tuple[str, str]] = {
    "winhttp.dll": ("network_http", "Uses WinHTTP for external HTTP/HTTPS requests"),
    "wininet.dll": ("network_http", "Uses WinINet for external HTTP/HTTPS requests"),
    "urlmon.dll": ("network_http", "Uses URLMon (URLDownloadToFile / HTTP)"),
    "ws2_32.dll": ("network_sockets", "Uses raw WinSock2 network sockets"),
    "wsock32.dll": ("network_sockets", "Uses legacy WinSock network sockets"),
}

FUNC_IMPORT_RULES: dict[str, tuple[str, str]] = {
    # Process / shell execution
    "createprocessa": ("process_exec", "Can launch external processes (CreateProcessA)"),
    "createprocessw": ("process_exec", "Can launch external processes (CreateProcessW)"),
    "shellexecutea": ("process_exec", "Can execute shell commands/files (ShellExecuteA)"),
    "shellexecutew": ("process_exec", "Can execute shell commands/files (ShellExecuteW)"),
    "shellexecuteexa": ("process_exec", "Can execute shell commands/files (ShellExecuteExA)"),
    "shellexecuteexw": ("process_exec", "Can execute shell commands/files (ShellExecuteExW)"),
    "winexec": ("process_exec", "Can launch external programs (WinExec)"),
    "system": ("process_exec", "Can run shell commands (system)"),
    # Memory / injection
    "virtualallocex": ("memory_injection", "Allocates memory in another process (VirtualAllocEx)"),
    "writeprocessmemory": ("memory_injection", "Writes memory into another process (WriteProcessMemory)"),
    "createremotethread": ("memory_injection", "Spawns threads in another process (CreateRemoteThread)"),
    "setwindowshookexa": ("memory_injection", "Installs global Windows hooks (SetWindowsHookExA)"),
    "setwindowshookexw": ("memory_injection", "Installs global Windows hooks (SetWindowsHookExW)"),
    "ntunmapviewofsection": ("memory_injection", "Process hollowing API (NtUnmapViewOfSection)"),
    # Credential / DPAPI access
    "cryptunprotectdata": ("credential_access", "Calls DPAPI CryptUnprotectData (used to decrypt browser/app secrets)"),
    "credreada": ("credential_access", "Reads Windows Credential Manager (CredReadA)"),
    "credreadw": ("credential_access", "Reads Windows Credential Manager (CredReadW)"),
    # Registry persistence
    "regsetvalueexa": ("registry_write", "Writes to Windows Registry (RegSetValueExA)"),
    "regsetvalueexw": ("registry_write", "Writes to Windows Registry (RegSetValueExW)"),
    "regcreatekeyexa": ("registry_write", "Creates Windows Registry keys (RegCreateKeyExA)"),
    "regcreatekeyexw": ("registry_write", "Creates Windows Registry keys (RegCreateKeyExW)"),
    # Clipboard
    "getclipboarddata": ("clipboard_access", "Reads system clipboard (GetClipboardData)"),
    # Mouse / keyboard input automation
    "sendinput": ("input_automation", "Can simulate mouse clicks and keyboard input (SendInput)"),
    "mouse_event": ("input_automation", "Can simulate mouse input (mouse_event)"),
    "keybd_event": ("input_automation", "Can simulate keyboard input (keybd_event)"),
    "postmessagea": ("input_automation", "Can post synthetic window/input messages (PostMessageA)"),
    "postmessagew": ("input_automation", "Can post synthetic window/input messages (PostMessageW)"),
    # URL download
    "urldownloadtofilea": ("file_download", "Downloads files directly to disk (URLDownloadToFileA)"),
    "urldownloadtofilew": ("file_download", "Downloads files directly to disk (URLDownloadToFileW)"),
}

HIGH_RISK_CAPABILITIES = {
    "process_exec",
    "memory_injection",
    "credential_access",
    "webhook_exfil",
    "file_download",
    "high_entropy_packed",
    "shell_command_strings",
}

CAUTION_CAPABILITIES = {
    "network_http",
    "network_sockets",
    "http_post_upload",
    "input_automation",
    "registry_write",
    "clipboard_access",
}

WEBHOOK_PATTERNS = (
    "discord.com/api/webhooks",
    "discordapp.com/api/webhooks",
    "api.telegram.org/bot",
    "webhook.site",
    "pastebin.com/api",
)

SHELL_STRING_PATTERNS = (
    "powershell.exe",
    "powershell -",
    "cmd.exe /c",
    "mshta.exe",
    "certutil -urlcache",
    "bitsadmin /transfer",
)

URL_RE = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,200}")


# --- PE32 / PE32+ static analyzer --------------------------------------------

def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    length = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / length
            ent -= p * math.log2(p)
    return ent


def read_cstr(data: bytes, offset: int, max_len: int = 256) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + max_len))
    if end == -1:
        end = min(len(data), offset + max_len)
    return data[offset:end].decode("ascii", errors="ignore")


def rva_to_offset(rva: int, sections: list[dict[str, int]]) -> int | None:
    for s in sections:
        vaddr = s["virtual_address"]
        span = max(s["virtual_size"], s["raw_size"])
        if vaddr <= rva < vaddr + span:
            return s["raw_offset"] + (rva - vaddr)
    return None


def parse_pe(data: bytes) -> dict[str, Any]:
    if len(data) < 0x100 or data[:2] != b"MZ":
        raise ValueError("Not a valid PE file (missing MZ header)")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
        raise ValueError("Not a valid PE file (missing PE signature)")

    machine, num_sections, _, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", data, pe_off + 4)
    opt_off = pe_off + 24
    magic = struct.unpack_from("<H", data, opt_off)[0]
    is_pe64 = magic == 0x20B
    if magic not in (0x10B, 0x20B):
        raise ValueError(f"Unsupported PE optional header magic: 0x{magic:x}")

    dd_off = opt_off + (112 if is_pe64 else 96)
    num_rva_sizes = struct.unpack_from("<I", data, opt_off + (108 if is_pe64 else 92))[0]
    import_rva = 0
    if num_rva_sizes > 1 and dd_off + 16 <= len(data):
        import_rva, _ = struct.unpack_from("<II", data, dd_off + 8)

    sec_off = opt_off + opt_size
    sections: list[dict[str, Any]] = []
    for i in range(num_sections):
        off = sec_off + i * 40
        if off + 40 > len(data):
            break
        raw_name = data[off:off + 8].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
        vsize, vaddr, rsize, roff = struct.unpack_from("<IIII", data, off + 8)
        chars = struct.unpack_from("<I", data, off + 36)[0]
        sec_bytes = data[roff:roff + rsize] if roff < len(data) else b""
        sections.append({
            "name": raw_name,
            "virtual_size": vsize,
            "virtual_address": vaddr,
            "raw_size": rsize,
            "raw_offset": roff,
            "characteristics": chars,
            "executable": bool(chars & 0x20000000),
            "entropy": round(shannon_entropy(sec_bytes), 3),
        })

    imports: dict[str, list[str]] = {}
    if import_rva:
        imp_off = rva_to_offset(import_rva, sections)
        if imp_off is not None:
            idx = 0
            while imp_off + (idx + 1) * 20 <= len(data):
                orig_first, _, _, name_rva, first_thunk = struct.unpack_from("<IIIII", data, imp_off + idx * 20)
                if orig_first == 0 and name_rva == 0 and first_thunk == 0:
                    break
                name_off = rva_to_offset(name_rva, sections)
                dll_name = read_cstr(data, name_off).lower() if name_off is not None else ""
                thunk_rva = orig_first or first_thunk
                thunk_off = rva_to_offset(thunk_rva, sections)
                funcs: list[str] = []
                if thunk_off is not None:
                    step = 8 if is_pe64 else 4
                    ord_flag = (1 << 63) if is_pe64 else (1 << 31)
                    fmt = "<Q" if is_pe64 else "<I"
                    pos = thunk_off
                    while pos + step <= len(data):
                        val = struct.unpack_from(fmt, data, pos)[0]
                        if val == 0:
                            break
                        if val & ord_flag:
                            funcs.append(f"ordinal_{val & 0xFFFF}")
                        else:
                            hint_off = rva_to_offset(val & 0x7FFFFFFF, sections)
                            if hint_off is not None:
                                fn = read_cstr(data, hint_off + 2)
                                if fn:
                                    funcs.append(fn)
                        pos += step
                if dll_name:
                    imports.setdefault(dll_name, []).extend(funcs)
                idx += 1

    return {
        "arch": "x64" if is_pe64 else "x86",
        "machine": hex(machine),
        "sections": sections,
        "imports": imports,
    }


def extract_ascii_and_utf16_strings(data: bytes) -> tuple[list[str], list[str]]:
    """Extract printable ASCII strings and UTF-16LE strings (min length 4)."""
    ascii_strs = [m.decode("ascii", errors="ignore") for m in re.findall(rb"[ -~]{4,200}", data)]
    utf16_raw = re.findall(rb"(?:[ -~]\x00){4,200}", data)
    utf16_strs = [m.decode("utf-16le", errors="ignore") for m in utf16_raw]
    return ascii_strs, utf16_strs


def analyze_dll(dll_path: Path) -> dict[str, Any]:
    raw = dll_path.read_bytes()
    sha256 = hashlib.sha256(raw).hexdigest().lower()
    pe = parse_pe(raw)

    capabilities: set[str] = set()
    warnings: list[str] = []
    seen_warnings: set[str] = set()

    def add_cap(cap: str, msg: str) -> None:
        capabilities.add(cap)
        if msg not in seen_warnings:
            seen_warnings.add(msg)
            warnings.append(msg)

    # 1. Imported DLLs & functions
    all_funcs_lower: set[str] = set()
    for dll_name, funcs in pe["imports"].items():
        if dll_name in DLL_IMPORT_RULES:
            cap, msg = DLL_IMPORT_RULES[dll_name]
            add_cap(cap, msg)
        for fn in funcs:
            fn_l = fn.lower()
            all_funcs_lower.add(fn_l)
            if fn_l in FUNC_IMPORT_RULES:
                cap, msg = FUNC_IMPORT_RULES[fn_l]
                add_cap(cap, msg)

    # 2. High entropy executable sections (packers / protectors / obfuscators)
    max_exec_entropy = 0.0
    for sec in pe["sections"]:
        if sec["executable"] and sec["raw_size"] >= 4096:
            max_exec_entropy = max(max_exec_entropy, sec["entropy"])
            if sec["entropy"] > 7.2:
                add_cap(
                    "high_entropy_packed",
                    f"Executable section '{sec['name']}' has high entropy ({sec['entropy']}) — possibly packed or obfuscated",
                )

    # 3. Strings (both ASCII and UTF-16LE for WinHTTP wide calls like L"POST")
    ascii_strs, utf16_strs = extract_ascii_and_utf16_strings(raw)
    all_strs = ascii_strs + utf16_strs
    lower_blob = "\n".join(all_strs).lower()

    has_network = ("network_http" in capabilities) or ("network_sockets" in capabilities)

    # Check exact HTTP write verbs (avoid matching substrings like "DEPOSIT" or "OUTPOST")
    if has_network:
        exact_verbs = {s.strip() for s in all_strs if s.strip() in ("POST", "PUT", "DELETE", "PATCH")}
        if "POST" in exact_verbs or "PUT" in exact_verbs:
            verbs_str = "/".join(sorted(exact_verbs & {"POST", "PUT"}))
            add_cap(
                "http_post_upload",
                f"Plugin contains HTTP {verbs_str} method strings alongside network APIs (may send data to external servers)",
            )

    # Extract URLs (ASCII + UTF-16LE)
    urls: set[str] = set()
    for m in URL_RE.findall(raw):
        urls.add(m.decode("ascii", errors="ignore"))
    for s in utf16_strs:
        if "http://" in s or "https://" in s:
            for um in re.findall(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,200}", s):
                urls.add(um)

    # Check webhook / exfiltration patterns
    for pat in WEBHOOK_PATTERNS:
        if pat in lower_blob:
            add_cap("webhook_exfil", f"Contains known webhook/exfiltration endpoint pattern: {pat}")

    # Check shell command strings
    for pat in SHELL_STRING_PATTERNS:
        if pat in lower_blob:
            add_cap("shell_command_strings", f"Contains suspicious shell command string: '{pat}'")

    return {
        "sha256": sha256,
        "size_bytes": len(raw),
        "arch": pe["arch"],
        "max_exec_entropy": round(max_exec_entropy, 3),
        "imported_dlls": sorted(pe["imports"].keys()),
        "capabilities": sorted(capabilities),
        "urls": sorted(urls)[:25],
        "warnings": warnings,
    }


# --- VirusTotal v3 client -----------------------------------------------------

def vt_request(url: str, api_key: str, method: str = "GET", data: bytes | None = None, content_type: str | None = None) -> dict[str, Any] | None:
    headers = {"x-apikey": api_key, "Accept": "application/json"}
    if content_type:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


def build_multipart_file(field_name: str, filename: str, file_bytes: bytes) -> tuple[bytes, str]:
    boundary = f"----POEFixerGuard{uuid.uuid4().hex}"
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'
        f"Content-Type: application/octet-stream\r\n\r\n"
    ).encode("utf-8") + file_bytes + f"\r\n--{boundary}--\r\n".encode("utf-8")
    return body, f"multipart/form-data; boundary={boundary}"


def check_virustotal(dll_path: Path, sha256: str, api_key: str, allow_upload: bool = True) -> dict[str, Any]:
    report_url = f"https://www.virustotal.com/gui/file/{sha256}"
    result: dict[str, Any] = {
        "checked": True,
        "status": "unknown",
        "malicious": 0,
        "suspicious": 0,
        "total_engines": 0,
        "report_url": report_url,
    }

    try:
        existing = vt_request(f"https://www.virustotal.com/api/v3/files/{sha256}", api_key)
        if existing and "data" in existing:
            stats = existing["data"]["attributes"].get("last_analysis_stats", {})
            mal = int(stats.get("malicious", 0))
            susp = int(stats.get("suspicious", 0))
            total = mal + susp + int(stats.get("undetected", 0)) + int(stats.get("harmless", 0))
            result.update(status="completed", malicious=mal, suspicious=susp, total_engines=total)
            return result

        if not allow_upload:
            result["status"] = "not_found"
            return result

        body, ctype = build_multipart_file("file", dll_path.name, dll_path.read_bytes())
        up = vt_request("https://www.virustotal.com/api/v3/files", api_key, method="POST", data=body, content_type=ctype)
        analysis_id = up["data"]["id"] if up and "data" in up else None
        if not analysis_id:
            result["status"] = "upload_failed"
            return result

        result["status"] = "queued"
        for _ in range(9):
            time.sleep(10)
            ana = vt_request(f"https://www.virustotal.com/api/v3/analyses/{analysis_id}", api_key)
            if ana and ana.get("data", {}).get("attributes", {}).get("status") == "completed":
                stats = ana["data"]["attributes"].get("stats", {})
                mal = int(stats.get("malicious", 0))
                susp = int(stats.get("suspicious", 0))
                total = mal + susp + int(stats.get("undetected", 0)) + int(stats.get("harmless", 0))
                result.update(status="completed", malicious=mal, suspicious=susp, total_engines=total)
                return result
    except Exception as exc:
        result["status"] = f"error: {exc}"
    return result


# --- Risk classification & capability diffing --------------------------------

def classify_and_build_entry(
    plugin_id: str,
    version: str,
    analysis: dict[str, Any],
    vt: dict[str, Any] | None,
    prev_entry: dict[str, Any] | None,
) -> dict[str, Any]:
    caps = set(analysis["capabilities"])
    warnings = list(analysis["warnings"])

    prev_caps = set(prev_entry.get("capabilities", [])) if prev_entry else set()
    new_caps = sorted(caps - prev_caps) if prev_entry else []

    if new_caps:
        for nc in new_caps:
            if nc == "http_post_upload":
                warnings.insert(0, "NEW in this update: Plugin now sends external HTTP POST/PUT requests!")
            elif nc in HIGH_RISK_CAPABILITIES:
                warnings.insert(0, f"NEW in this update: High-risk capability detected ({nc})!")
            elif nc in CAUTION_CAPABILITIES:
                warnings.insert(0, f"NEW in this update: New capability detected ({nc}).")

    vt_mal = int(vt.get("malicious", 0)) if vt else 0
    vt_susp = int(vt.get("suspicious", 0)) if vt else 0

    if vt_mal >= 2:
        risk_level = "blocked"
        warnings.insert(0, f"VirusTotal flagged {vt_mal}/{vt.get('total_engines', 0)} engines as malicious.")
    elif vt_mal == 1 or vt_susp > 0:
        risk_level = "high_risk"
        warnings.insert(0, f"VirusTotal reported {vt_mal} malicious / {vt_susp} suspicious detections.")
    elif caps & HIGH_RISK_CAPABILITIES:
        risk_level = "high_risk"
    elif "http_post_upload" in new_caps or (set(new_caps) & HIGH_RISK_CAPABILITIES):
        risk_level = "high_risk"
    elif caps & CAUTION_CAPABILITIES:
        risk_level = "caution"
    else:
        risk_level = "safe"

    block_by_default = risk_level in ("high_risk", "blocked") or ("http_post_upload" in caps)

    return {
        "plugin_id": plugin_id,
        "version": version,
        "sha256": analysis["sha256"],
        "size_bytes": analysis["size_bytes"],
        "arch": analysis["arch"],
        "risk_level": risk_level,
        "block_by_default": block_by_default,
        "capabilities": analysis["capabilities"],
        "new_capabilities": new_caps,
        "urls": analysis["urls"],
        "warnings": warnings,
        "virustotal": vt or {"checked": False},
        "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


# --- GitHub release fetcher for registry mode --------------------------------

def fetch_latest_github_dll(repo: str, tmp_dir: Path) -> tuple[str, Path]:
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "POEFixer-Plugin-Guard"}
    gh_token = os.environ.get("GITHUB_TOKEN")
    if gh_token:
        headers["Authorization"] = f"Bearer {gh_token}"

    req = urllib.request.Request(f"https://api.github.com/repos/{repo}/releases/latest", headers=headers)
    with urllib.request.urlopen(req, timeout=30) as resp:
        rel = json.loads(resp.read().decode("utf-8"))

    tag = rel.get("tag_name", "unknown")
    assets = rel.get("assets", [])
    asset = next((a for a in assets if a["name"].lower().endswith((".zip", ".dll"))), None)
    if not asset:
        raise RuntimeError(f"No .zip or .dll release asset found for {repo} ({tag})")

    dl_req = urllib.request.Request(asset["browser_download_url"], headers=headers)
    with urllib.request.urlopen(dl_req, timeout=60) as resp:
        blob = resp.read()

    tmp_dir.mkdir(parents=True, exist_ok=True)
    if asset["name"].lower().endswith(".dll"):
        out = tmp_dir / asset["name"]
        out.write_bytes(blob)
        return tag, out

    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        dll_entry = next((n for n in zf.namelist() if n.lower().endswith(".dll")), None)
        if not dll_entry:
            raise RuntimeError(f"No .dll found inside {asset['name']}")
        out = tmp_dir / Path(dll_entry).name
        out.write_bytes(zf.read(dll_entry))
        return tag, out


# --- CLI ---------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(description="POEFixer Plugin Security Scanner")
    parser.add_argument("--dll", type=Path, help="Scan a single local DLL file")
    parser.add_argument("--plugin-id", default="CustomPlugin", help="Plugin identifier (with --dll)")
    parser.add_argument("--version", default="local", help="Plugin version (with --dll)")
    parser.add_argument("--registry", type=Path, help="Path to plugins.json registry of GitHub repos")
    parser.add_argument("--manifest", type=Path, default=Path("plugins_security.json"), help="Output security manifest JSON")
    parser.add_argument("--vt-upload", action="store_true", help="Upload unknown DLLs to VirusTotal if VIRUSTOTAL_API_KEY is set")
    args = parser.parse_args()

    api_key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()

    prev_manifest: dict[str, Any] = {"schema_version": 1, "plugins": {}}
    if args.manifest.exists():
        try:
            prev_manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
        except Exception:
            pass

    plugins_out: dict[str, Any] = dict(prev_manifest.get("plugins", {}))

    targets: list[tuple[str, str, Path]] = []
    if args.dll:
        targets.append((args.plugin_id, args.version, args.dll))
    elif args.registry:
        reg = json.loads(args.registry.read_text(encoding="utf-8"))
        tmp_root = Path(".scan_cache")
        for item in reg.get("plugins", []):
            pid = item["id"]
            repo = item["github_repo"]
            print(f"[fetch] {pid} ({repo})...")
            tag, dll_path = fetch_latest_github_dll(repo, tmp_root / pid)
            targets.append((pid, tag, dll_path))
    else:
        parser.error("Provide either --dll or --registry")

    for pid, ver, dll_path in targets:
        print(f"[scan] {pid} {ver} -> {dll_path}")
        analysis = analyze_dll(dll_path)
        prev_entry = plugins_out.get(pid)

        # Reuse cached VT result if SHA-256 has not changed
        if prev_entry and prev_entry.get("sha256") == analysis["sha256"] and prev_entry.get("virustotal", {}).get("status") == "completed":
            vt = prev_entry["virustotal"]
        elif api_key:
            vt = check_virustotal(dll_path, analysis["sha256"], api_key, allow_upload=args.vt_upload)
        else:
            vt = {"checked": False, "report_url": f"https://www.virustotal.com/gui/file/{analysis['sha256']}"}

        entry = classify_and_build_entry(pid, ver, analysis, vt, prev_entry if (prev_entry and prev_entry.get("sha256") != analysis["sha256"]) else None)
        plugins_out[pid] = entry

        print(f"  SHA-256:          {entry['sha256']}")
        print(f"  Risk level:       {entry['risk_level']} (block_by_default={entry['block_by_default']})")
        print(f"  Capabilities:     {', '.join(entry['capabilities']) or 'none'}")
        if entry["new_capabilities"]:
            print(f"  NEW capabilities: {', '.join(entry['new_capabilities'])}")
        if entry["virustotal"].get("checked"):
            v = entry["virustotal"]
            print(f"  VirusTotal:       {v.get('status')} ({v.get('malicious', 0)}/{v.get('total_engines', 0)} malicious)")
        for w in entry["warnings"]:
            print(f"  ! {w}")

    manifest_doc = {
        "schema_version": 1,
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "plugins": plugins_out,
    }
    args.manifest.write_text(json.dumps(manifest_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"[done] Wrote {args.manifest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
