"""Import / export analysis with dangerous-API flagging (PE) and
dangerous-symbol flagging (ELF)."""

# API name -> (category, weight, why it matters)
DANGEROUS_APIS = {
    # Process injection / memory manipulation
    "VirtualAllocEx": ("injection", 8, "Allocate memory in another process"),
    "WriteProcessMemory": ("injection", 8, "Write into another process"),
    "CreateRemoteThread": ("injection", 8, "Execute code in another process"),
    "NtUnmapViewOfSection": ("injection", 8, "Process hollowing primitive"),
    "QueueUserAPC": ("injection", 6, "APC injection primitive"),
    "SetThreadContext": ("injection", 6, "Hijack thread execution"),
    "NtCreateThreadEx": ("injection", 6, "Remote thread creation"),
    "VirtualAlloc": ("injection", 4, "Memory allocation (used by injectors)"),
    "VirtualProtect": ("injection", 3, "Change memory protections (RWX)"),
    "ReadProcessMemory": ("injection", 4, "Read another process memory"),
    "ResumeThread": ("injection", 2, "Resume suspended/injected thread"),
    # Anti-analysis
    "IsDebuggerPresent": ("anti_analysis", 5, "Debugger detection"),
    "CheckRemoteDebuggerPresent": ("anti_analysis", 6, "Remote debugger detection"),
    "NtQueryInformationProcess": ("anti_analysis", 5, "Process anti-debug queries"),
    "NtSetInformationThread": ("anti_analysis", 4, "Hide thread from debugger"),
    "OutputDebugStringA": ("anti_analysis", 2, "Anti-debug trick"),
    "OutputDebugStringW": ("anti_analysis", 2, "Anti-debug trick"),
    "CreateToolhelp32Snapshot": ("anti_analysis", 3, "Enumerate processes"),
    "Process32FirstW": ("anti_analysis", 2, "Process enumeration"),
    "Process32NextW": ("anti_analysis", 2, "Process enumeration"),
    "Process32First": ("anti_analysis", 2, "Process enumeration"),
    "Process32Next": ("anti_analysis", 2, "Process enumeration"),
    "SetUnhandledExceptionFilter": ("anti_analysis", 3, "Exception-based anti-debug"),
    "GetTickCount": ("anti_analysis", 1, "Timing check (sandbox/anti-debug)"),
    "QueryPerformanceCounter": ("anti_analysis", 1, "Timing check"),
    # Keylogging
    "GetAsyncKeyState": ("keylog", 6, "Keystroke capture"),
    "GetKeyState": ("keylog", 5, "Keystroke capture"),
    "GetKeyboardState": ("keylog", 5, "Keystroke capture"),
    "MapVirtualKeyW": ("keylog", 3, "Key code translation"),
    "MapVirtualKeyA": ("keylog", 3, "Key code translation"),
    "SetWindowsHookExW": ("keylog", 5, "Global hook (keylog/UI spy)"),
    "SetWindowsHookExA": ("keylog", 5, "Global hook (keylog/UI spy)"),
    "GetForegroundWindow": ("keylog", 3, "Active window tracking"),
    # Network
    "InternetOpenA": ("network", 3, "WinINET session"),
    "InternetOpenW": ("network", 3, "WinINET session"),
    "InternetOpenUrlA": ("network", 4, "Download from URL"),
    "InternetOpenUrlW": ("network", 4, "Download from URL"),
    "InternetReadFile": ("network", 3, "Read remote data"),
    "URLDownloadToFileA": ("network", 5, "Download file from URL"),
    "URLDownloadToFileW": ("network", 5, "Download file from URL"),
    "WinHttpOpen": ("network", 3, "WinHTTP session"),
    "WinHttpConnect": ("network", 3, "HTTP connection"),
    "WinHttpSendRequest": ("network", 3, "HTTP C2 communication"),
    "WinHttpReadData": ("network", 3, "HTTP C2 communication"),
    "WSASocketA": ("network", 3, "Raw socket creation"),
    "WSASocketW": ("network", 3, "Raw socket creation"),
    "socket": ("network", 2, "Socket creation"),
    "connect": ("network", 3, "Outbound connection (C2)"),
    "getaddrinfo": ("network", 1, "DNS resolution"),
    # Persistence
    "RegSetValueExA": ("persistence", 4, "Write registry value"),
    "RegSetValueExW": ("persistence", 4, "Write registry value"),
    "RegCreateKeyExA": ("persistence", 3, "Create registry key"),
    "RegCreateKeyExW": ("persistence", 3, "Create registry key"),
    "RegDeleteKeyA": ("persistence", 3, "Delete registry key"),
    "RegDeleteKeyW": ("persistence", 3, "Delete registry key"),
    "StartServiceA": ("persistence", 4, "Start service"),
    "StartServiceW": ("persistence", 4, "Start service"),
    "CreateServiceA": ("persistence", 5, "Install service"),
    "CreateServiceW": ("persistence", 5, "Install service"),
    # Execution
    "WinExec": ("execution", 4, "Execute command"),
    "ShellExecuteA": ("execution", 4, "Execute program/document"),
    "ShellExecuteW": ("execution", 4, "Execute program/document"),
    "ShellExecuteExA": ("execution", 4, "Execute program/document"),
    "ShellExecuteExW": ("execution", 4, "Execute program/document"),
    "CreateProcessA": ("execution", 3, "Create process"),
    "CreateProcessW": ("execution", 3, "Create process"),
    "CreateProcessAsUserW": ("execution", 5, "Execute as another user"),
    # Dynamic loading (packers / obfuscation)
    "LoadLibraryA": ("dynamic", 3, "Runtime DLL loading"),
    "LoadLibraryW": ("dynamic", 3, "Runtime DLL loading"),
    "LoadLibraryExA": ("dynamic", 2, "Runtime DLL loading"),
    "LoadLibraryExW": ("dynamic", 2, "Runtime DLL loading"),
    "GetProcAddress": ("dynamic", 3, "Runtime API resolution (obfuscation)"),
    "LdrLoadDll": ("dynamic", 4, "Native DLL loading"),
    # Crypto
    "CryptEncrypt": ("crypto", 3, "Data encryption (ransom-ish)"),
    "CryptDecrypt": ("crypto", 3, "Data decryption"),
    "CryptCreateHash": ("crypto", 2, "Hashing"),
    "CryptHashData": ("crypto", 2, "Hashing"),
    "CryptAcquireContextA": ("crypto", 2, "Crypto context"),
    "CryptAcquireContextW": ("crypto", 2, "Crypto context"),
    "BCryptEncrypt": ("crypto", 3, "CNG encryption"),
    "BCryptDecrypt": ("crypto", 3, "CNG decryption"),
    "CryptBinaryToStringA": ("crypto", 2, "Base64 encode"),
    "CryptStringToBinaryA": ("crypto", 2, "Base64 decode"),
    # Evasion / stealth
    "SetFileAttributesA": ("evasion", 3, "Hide files (hidden/system)"),
    "SetFileAttributesW": ("evasion", 3, "Hide files (hidden/system)"),
    "DeleteFileA": ("evasion", 2, "Delete files"),
    "DeleteFileW": ("evasion", 2, "Delete files"),
    "MoveFileA": ("evasion", 2, "Move/rename files"),
    "MoveFileW": ("evasion", 2, "Move/rename files"),
    "CopyFileA": ("evasion", 2, "Self-copy / spread"),
    "CopyFileW": ("evasion", 2, "Self-copy / spread"),
    "GetTempPathA": ("evasion", 2, "Stage payload in temp"),
    "GetTempPathW": ("evasion", 2, "Stage payload in temp"),
    # Screen capture / clipboard
    "BitBlt": ("screen", 4, "Screen capture primitive"),
    "GetDC": ("screen", 3, "Device context (screen grab)"),
    "GetDesktopWindow": ("screen", 3, "Desktop access"),
    "GetWindowDC": ("screen", 3, "Window capture"),
    "OpenClipboard": ("clipboard", 3, "Clipboard access"),
    "GetClipboardData": ("clipboard", 4, "Clipboard theft"),
}

# libc / ELF dynamic symbols -> (category, weight, why)
DANGEROUS_LIBC = {
    "system": ("execution", 5, "Run shell commands"),
    "popen": ("execution", 4, "Run command and read output"),
    "execve": ("execution", 5, "Execute program"),
    "execl": ("execution", 5, "Execute program"),
    "execvp": ("execution", 5, "Execute program"),
    "fork": ("execution", 3, "Process duplication"),
    "ptrace": ("anti_analysis", 5, "Anti-debug / process tracing"),
    "socket": ("network", 2, "Socket creation"),
    "connect": ("network", 4, "Outbound connection (C2)"),
    "bind": ("network", 2, "Listen on port"),
    "listen": ("network", 2, "Listen on port"),
    "accept": ("network", 2, "Accept connections (backdoor)"),
    "dlopen": ("dynamic", 4, "Runtime library loading"),
    "dlsym": ("dynamic", 3, "Runtime symbol resolution"),
    "mprotect": ("injection", 4, "Make memory executable (RWX)"),
    "chmod": ("evasion", 3, "Permission tampering"),
    "unlink": ("evasion", 3, "Delete files"),
    "remove": ("evasion", 1, "Delete files"),
    "kill": ("execution", 3, "Signal processes"),
    "setuid": ("execution", 4, "Privilege change"),
    "setgid": ("execution", 3, "Privilege change"),
    "dup2": ("network", 3, "FD redirection (reverse shell)"),
    "gethostbyname": ("network", 2, "DNS resolution"),
    "inet_addr": ("network", 2, "Address parsing"),
}

CATEGORY_LABELS = {
    "injection": "Process injection",
    "anti_analysis": "Anti-analysis",
    "keylog": "Keylogging",
    "network": "Network / C2",
    "persistence": "Persistence",
    "execution": "Execution",
    "dynamic": "Dynamic loading",
    "crypto": "Crypto",
    "evasion": "Evasion",
    "screen": "Screen capture",
    "clipboard": "Clipboard",
}


def flag_api(name):
    """Return ``(category, weight, why)`` if *name* is a dangerous API."""
    return DANGEROUS_APIS.get(name)


def flag_symbol(name):
    """Return ``(category, weight, why)`` for dangerous libc/ELF symbols."""
    return DANGEROUS_LIBC.get(name)


def flag_apis(names):
    """Return sorted list of ``(name, category, weight, why)`` for dangerous APIs."""
    found = []
    for name in names:
        hit = flag_api(name)
        if hit:
            found.append((name, hit[0], hit[1], hit[2]))
    found.sort(key=lambda item: item[2], reverse=True)
    return found


def flag_symbols(names):
    """Same as :func:`flag_apis` but for ELF/libc symbols."""
    found = []
    for name in names:
        hit = flag_symbol(name)
        if hit:
            found.append((name, hit[0], hit[1], hit[2]))
    found.sort(key=lambda item: item[2], reverse=True)
    return found


def category_totals(flagged):
    """Sum weights per category from :func:`flag_apis` output."""
    totals = {}
    for _name, category, weight, _why in flagged:
        totals[category] = totals.get(category, 0) + weight
    return totals


def pe_import_report(pe_details):
    """Build the imports analysis dict from :func:`get_pe_details` output."""
    dangerous = []
    dll_danger = {}
    for entry in pe_details["dlls"]:
        funcs = entry["functions"]
        flagged = flag_apis(funcs)
        if flagged:
            dll_danger[entry["dll"]] = len(flagged)
            dangerous.extend((name, entry["dll"], cat, w, why) for name, cat, w, why in flagged)
    dangerous.sort(key=lambda item: item[3], reverse=True)
    return {
        "n_dlls": pe_details["n_dlls"],
        "n_imports": pe_details["n_imports"],
        "dangerous": dangerous,
        "n_dangerous": len(dangerous),
        "dll_danger": dll_danger,
        "category_totals": category_totals([(d[0], d[2], d[3], d[4]) for d in dangerous]),
        "dlls": [(e["dll"], len(e["functions"])) for e in pe_details["dlls"]],
    }


def elf_symbol_report(elf_details):
    """Build the symbol analysis dict from :func:`get_elf_details` output."""
    imported = elf_details["imported_symbols"]
    dangerous = flag_symbols(imported)
    return {
        "needed_libs": elf_details["needed_libs"],
        "n_imported": len(imported),
        "n_exported": elf_details["n_exports"],
        "dangerous": dangerous,
        "n_dangerous": len(dangerous),
        "category_totals": category_totals(dangerous),
    }
