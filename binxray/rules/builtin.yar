/*
    BinXray built-in YARA rules
    Author  : BinXray (AHMEDSAMI11/binxray)
    Purpose : quick static triage signatures bundled with the tool.
    Note    : these are lightweight indicators, not verdicts.
*/

rule Packer_UPX_Marker
{
    meta:
        description = "UPX executable packer byte marker"
        severity = "medium"
        author = "BinXray"
    strings:
        $upx = "UPX!"
    condition:
        $upx
}

rule Packer_FSG_Marker
{
    meta:
        description = "FSG packer byte marker"
        severity = "medium"
        author = "BinXray"
    strings:
        $fsg = "FSG!"
    condition:
        $fsg
}

rule Process_Injection_API_Chain
{
    meta:
        description = "Classic process injection API chain in strings"
        severity = "high"
        author = "BinXray"
    strings:
        $a = "VirtualAllocEx" ascii
        $b = "WriteProcessMemory" ascii
        $c = "CreateRemoteThread" ascii
    condition:
        all of them
}

rule Anti_Debug_APIs_Multiple
{
    meta:
        description = "Multiple anti-debug API references"
        severity = "medium"
        author = "BinXray"
    strings:
        $a = "IsDebuggerPresent" ascii
        $b = "CheckRemoteDebuggerPresent" ascii
        $c = "NtQueryInformationProcess" ascii
        $d = "OutputDebugString" ascii
    condition:
        2 of them
}

rule PowerShell_Encoded_Command
{
    meta:
        description = "PowerShell with encoded command (classic dropper)"
        severity = "high"
        author = "BinXray"
    strings:
        $ps = /powershell(\.exe)?/ nocase
        $enc1 = "-enc " nocase
        $enc2 = "-encodedcommand" nocase
        $hidden = "-w hidden" nocase
        $bypass = "-noprofile" nocase
    condition:
        $ps and (1 of ($enc*, $hidden, $bypass))
}

rule Registry_Run_Key_Persistence
{
    meta:
        description = "Autostart persistence via CurrentVersion\\\\Run"
        severity = "high"
        author = "BinXray"
    strings:
        $run = /software\\(microsoft\\)?windows\\currentversion\\run/ nocase
    condition:
        $run
}

rule Shadow_Copy_Deletion
{
    meta:
        description = "Anti-recovery: vssadmin shadow copy deletion"
        severity = "high"
        author = "BinXray"
    strings:
        $a = "vssadmin" nocase
        $b = "delete shadows" nocase
    condition:
        all of them
}

rule Credential_Dumping_References
{
    meta:
        description = "Credential dumping tool or LSASS references"
        severity = "high"
        author = "BinXray"
    strings:
        $a = "mimikatz" nocase
        $b = "sekurlsa" nocase
        $c = "lsadump" nocase
        $d = "procdump" nocase
    condition:
        any of them
}

rule Keylogger_API_Chain
{
    meta:
        description = "Keystroke logging API chain"
        severity = "high"
        author = "BinXray"
    strings:
        $a = "GetAsyncKeyState" ascii
        $b = "GetKeyState" ascii
        $c = "SetWindowsHookEx" ascii
    condition:
        any of ($a, $c) or ($a and $b)
}

rule Linux_Reverse_Shell_Strings
{
    meta:
        description = "Reverse shell indicators in Unix binaries"
        severity = "high"
        author = "BinXray"
    strings:
        $a = "/bin/sh" ascii
        $b = "/bin/bash -i" ascii
        $c = "/dev/tcp/" ascii
        $d = "nc -e" ascii
    condition:
        2 of them
}

rule Unix_Persistence_Strings
{
    meta:
        description = "Unix persistence mechanisms (cron/rc.local)"
        severity = "medium"
        author = "BinXray"
    strings:
        $a = "/etc/rc.local" ascii
        $b = "crontab" ascii
        $c = "/etc/cron" ascii
        $d = "nohup " ascii
    condition:
        2 of them
}

rule Suspicious_IP_Address_V4
{
    meta:
        description = "Dotted-quad IPv4 present (info only, high FP rate)"
        severity = "info"
        author = "BinXray"
    strings:
        $ip = /((25[0-5]|2[0-4][0-9]|[0-1]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[0-1]?[0-9][0-9]?)/
    condition:
        $ip
}

rule Crypto_Wallet_Address_BTC
{
    meta:
        description = "Possible Bitcoin address (ransomware indicator)"
        severity = "medium"
        author = "BinXray"
    strings:
        $btc = /\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b/
    condition:
        $btc
}

rule URL_Download_Crads
{
    meta:
        description = "Direct download execution chain (certutil/bitsadmin)"
        severity = "high"
        author = "BinXray"
    strings:
        $a = "certutil -urlcache" nocase
        $b = "bitsadmin /transfer" nocase
        $c = "URLDownloadToFile" ascii
    condition:
        any of them
}

rule Embedded_Executable_Image
{
    meta:
        description = "Embedded PE image (MZ header) inside another file"
        severity = "medium"
        author = "BinXray"
    strings:
        $mz = { 4D 5A 90 00 }
    condition:
        uint16(0) != 0x5A4D and $mz
}
