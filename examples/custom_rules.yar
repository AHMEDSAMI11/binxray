/*
    Example custom YARA rules for BinXray.
    Use with:  binxray yara sample.exe --rules examples/custom_rules.yar
*/

rule Suspicious_C2_Path_Pattern
{
    meta:
        description = "HTTP request to a suspicious gate/c2/update path"
        severity = "medium"
        author = "your-name"
    strings:
        $a = /https?:\/\/[a-z0-9.]{4,40}\/(gate|c2|panel|update|api\/login)/ nocase
    condition:
        $a
}

rule Hardcoded_Private_Key_Block
{
    meta:
        description = "PEM private key embedded in the binary"
        severity = "medium"
        author = "your-name"
    strings:
        $a = "-----BEGIN RSA PRIVATE KEY-----" ascii
        $b = "-----BEGIN PRIVATE KEY-----" ascii
    condition:
        any of them
}

rule Generic_Dropper_Chain
{
    meta:
        description = "Generic dropper chain: scheduled task + encoded PS"
        severity = "high"
        author = "your-name"
    strings:
        $a = "schtasks /create" nocase
        $b = "-enc" ascii nocase
        $c = "-w hidden" ascii nocase
    condition:
        $a and 1 of ($b, $c)
}
