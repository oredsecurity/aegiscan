/*
 * AegiScan by ORED Security — Droppers, Installers, UAC Bypass & Evaders
 */

rule Aegis_UAC_Bypass_Fodhelper_MsSettings {
    meta:
        description = "File references Windows UAC bypass registry hijack paths (ms-settings / fodhelper / eventvwr)"
        severity = "high"
        score = 78
        mitre = "T1548.002"
        category = "signature_match"
        author = "ORED Security"
    strings:
        $r1 = "Software\\Classes\\ms-settings\\Shell\\Open\\command" ascii wide nocase
        $r2 = "Software\\Classes\\mscfile\\shell\\open\\command" ascii wide nocase
        $d1 = "DelegateExecute" ascii wide nocase
        $b1 = "fodhelper.exe" ascii wide nocase
        $b2 = "computerdefaults.exe" ascii wide nocase
        $b3 = "eventvwr.exe" ascii wide nocase
    condition:
        filesize < 15MB and (1 of ($r*)) and ($d1 or (1 of ($b*)))
}

rule Aegis_CHM_Compiled_Help_Dropper {
    meta:
        description = "Compiled HTML Help (.chm) embeds ActiveX/Shortcut command execution dropper"
        severity = "high"
        score = 80
        mitre = "T1218.001"
        category = "signature_match"
        author = "ORED Security"
    strings:
        $itsf = "ITSF"
        $clsid = "adb880a6-d8ff-11cf-9377-00aa003b7a11" ascii nocase
        $cmd1 = "powershell" ascii nocase
        $cmd2 = "cmd.exe" ascii nocase
        $cmd3 = "mshta" ascii nocase
        $cmd4 = "Item1" ascii nocase
    condition:
        $itsf at 0 and filesize < 15MB and $clsid and $cmd4 and (1 of ($cmd1, $cmd2, $cmd3))
}

rule Aegis_OneNote_Embedded_Script_Dropper {
    meta:
        description = "Microsoft OneNote file embeds executable script or HTA payload"
        severity = "high"
        score = 78
        mitre = "T1204.002"
        category = "signature_match"
        author = "ORED Security"
    strings:
        $one = { E4 52 5C 7B 8C D8 A7 4D AE B1 53 78 D0 29 96 D3 }
        $hta = "<hta:application" ascii wide nocase
        $ws = "WScript.Shell" ascii wide nocase
        $ps = /powershell(\.exe)?\s+[^\r\n]{0,80}(-enc|-w\s+hidden|iex)/ ascii wide nocase
    condition:
        $one at 0 and filesize < 25MB and ($hta or $ws or $ps)
}

rule Aegis_PyInstaller_Discord_Stealer_Bundle {
    meta:
        description = "PyInstaller executable embeds browser/Discord token stealer strings"
        severity = "critical"
        score = 88
        mitre = "T1555.003,T1027.002"
        category = "signature_match"
        author = "ORED Security"
    strings:
        $mei = { 4D 45 49 0C 0B 0A 0B 0E }
        $s1 = "discord.com/api/webhooks/" ascii wide nocase
        $s2 = "api.telegram.org/bot" ascii wide nocase
        $b1 = "Local State" ascii wide
        $b2 = "Login Data" ascii wide
        $b3 = "dQw4w9WgXcQ:" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 40MB and $mei and (1 of ($s*)) and (1 of ($b*))
}

rule Aegis_Crypto_Clipboard_Hijacker {
    meta:
        description = "File monitors clipboard contents and swaps cryptocurrency wallet addresses"
        severity = "high"
        score = 75
        mitre = "T1115"
        category = "signature_match"
        author = "ORED Security"
    strings:
        $c1 = "GetClipboardData" ascii wide
        $c2 = "SetClipboardData" ascii wide
        $c3 = "OpenClipboard" ascii wide
        $w1 = "bc1" ascii wide
        $w2 = "0x" ascii wide
        $r1 = "^(bc1|[13])[a-zA-HJ-NP-Z0-9]" ascii wide
        $r2 = "^0x[a-fA-F0-9]{40}" ascii wide
    condition:
        filesize < 15MB and ($c1 and $c2 and $c3) and ((1 of ($r*)) or ($w1 and $w2))
}
