/*
 * AegisScan Script, LOLBin & Living-off-the-Land Static Threat Ruleset
 */

rule Aegis_PS_Download_And_Execute_Cradle {
    meta:
        description = "PowerShell download-and-execute cradle (IEX / Invoke-Expression combined with remote fetch)"
        severity = "high"
        score = 75
        mitre = "T1059.001"
        category = "signature_match"
        author = "AegisScan"
    strings:
        $iex1 = "Invoke-Expression" ascii wide nocase
        $iex2 = /\biex\s*[\(\$\']/ ascii wide nocase
        $dl1 = "DownloadString(" ascii wide nocase
        $dl2 = "DownloadData(" ascii wide nocase
        $dl3 = "Invoke-WebRequest" ascii wide nocase
        $dl4 = "Invoke-RestMethod" ascii wide nocase
        $dl5 = "Net.WebClient" ascii wide nocase
    condition:
        filesize < 4MB and (1 of ($iex*)) and (1 of ($dl*))
}

rule Aegis_PS_AMSI_Bypass_Pattern {
    meta:
        description = "Script attempts to bypass Windows AMSI (Antimalware Scan Interface)"
        severity = "critical"
        score = 88
        mitre = "T1562.001"
        category = "signature_match"
        author = "AegisScan"
    strings:
        $a1 = "amsiInitFailed" ascii wide nocase
        $a2 = "AmsiUtils" ascii wide nocase
        $a3 = "AmsiScanBuffer" ascii wide nocase
        $a4 = "amsiContext" ascii wide nocase
        $ref = "SetValue(" ascii wide nocase
        $vp = "VirtualProtect" ascii wide nocase
    condition:
        filesize < 4MB and (($a1 and $a2) or ($a1 and $ref) or ($a3 and $vp) or ($a4 and $vp))
}

rule Aegis_PS_Defender_Tampering {
    meta:
        description = "Script disables or excludes paths from Windows Defender real-time protection"
        severity = "critical"
        score = 85
        mitre = "T1562.001"
        category = "signature_match"
        author = "AegisScan"
    strings:
        $d1 = "DisableRealtimeMonitoring" ascii wide nocase
        $d2 = "Add-MpPreference" ascii wide nocase
        $d3 = "ExclusionPath" ascii wide nocase
        $d4 = "DisableBehaviorMonitoring" ascii wide nocase
        $d5 = "DisableIOAVProtection" ascii wide nocase
    condition:
        filesize < 4MB and ($d1 or ($d2 and $d3) or ($d4 and $d5))
}

rule Aegis_Script_ShadowCopy_Wiper {
    meta:
        description = "Script deletes Windows Volume Shadow Copies or disables boot recovery"
        severity = "critical"
        score = 90
        mitre = "T1490"
        category = "signature_match"
        author = "AegisScan"
    strings:
        $vss = /vssadmin(\.exe)?\s+delete\s+shadows/ ascii wide nocase
        $wmic = /wmic(\.exe)?\s+shadowcopy\s+delete/ ascii wide nocase
        $ps_vss = "Win32_ShadowCopy" ascii wide nocase
        $del = "Delete()" ascii wide nocase
        $bcd = /bcdedit(\.exe)?\s+\/set\s+\{default\}\s+recoveryenabled\s+no/ ascii wide nocase
    condition:
        filesize < 4MB and ($vss or $wmic or ($ps_vss and $del) or $bcd)
}

rule Aegis_LOLBin_Certutil_Mshta_Dropper {
    meta:
        description = "Script abuses Windows LOLBins (certutil, mshta, regsvr32, bitsadmin) to retrieve remote payloads"
        severity = "high"
        score = 72
        mitre = "T1105"
        category = "signature_match"
        author = "AegisScan"
    strings:
        $certutil = /certutil(\.exe)?\s+[^\r\n]{0,80}(-urlcache|-decode)/ ascii wide nocase
        $mshta = /mshta(\.exe)?\s+[^\r\n]{0,40}https?:\/\// ascii wide nocase
        $regsvr = /regsvr32(\.exe)?\s+[^\r\n]{0,60}\/i:https?:\/\// ascii wide nocase
        $bits = /bitsadmin(\.exe)?\s+[^\r\n]{0,60}\/transfer\s+/ ascii wide nocase
    condition:
        filesize < 4MB and any of them
}

rule Aegis_HTA_Script_Dropper {
    meta:
        description = "HTML Application (.hta) launches shell or PowerShell execution"
        severity = "high"
        score = 78
        mitre = "T1218.005"
        category = "signature_match"
        author = "AegisScan"
    strings:
        $hta = "<hta:application" ascii wide nocase
        $wshell = "WScript.Shell" ascii wide nocase
        $ps = "powershell" ascii wide nocase
        $cmd = "cmd.exe" ascii wide nocase
        $run = ".Run(" ascii wide nocase
    condition:
        filesize < 4MB and $hta and ($wshell or $run) and ($ps or $cmd)
}
