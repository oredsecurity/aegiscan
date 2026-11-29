/*
 * AegiScan by ORED Security — Modern Threats, Stealers, C2 Frameworks & Initial-Access Lures (v2.2)
 * Engineered for strict zero false positives on signed Windows OS binaries and benign developer repos.
 */

rule Aegis_Stealer_LummaC2_Markers {
    meta:
        description = "PE binary exhibits LummaC2 infostealer behavioral strings and wallet/browser exfil markers"
        severity = "critical"
        score = 92
        mitre = "T1555.003,T1041"
        category = "signature_match"
        author = "ORED Security"
    strings:
        $l1 = "LummaC2" ascii wide nocase
        $l2 = "act=life" ascii
        $l3 = "lid=" ascii
        $l4 = "System.txt" ascii wide
        $b1 = "Local State" ascii wide
        $b2 = "Login Data" ascii wide
        $w1 = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii wide // MetaMask Chrome extension ID
        $w2 = "bfnaelmomeimhlpmgjnjophhpkkoljpa" ascii wide // Phantom wallet extension ID
    condition:
        uint16(0) == 0x5A4D and filesize < 20MB and
        ($l1 or (($l2 and $l3) and (1 of ($b*, $w*))) or ((1 of ($w*)) and $b1 and $b2 and $l4))
}

rule Aegis_Stealer_RedLine_Vidar_Profile {
    meta:
        description = "Binary targets Chromium/Gecko credential stores alongside crypto wallet extension IDs and C2 exfil markers"
        severity = "critical"
        score = 90
        mitre = "T1555.003,T1539"
        category = "signature_match"
        author = "ORED Security"
    strings:
        $ext1 = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii wide // MetaMask
        $ext2 = "fhbohimaelbohpjbbldcngcnapndodjp" ascii wide // Binance
        $ext3 = "hnfanknocfeofbddgcijnmhnfnkdnaad" ascii wide // Coinbase
        $ext4 = "ejbalbakoplchlghecdalmeeeajnimhm" ascii wide // MetaMask Edge
        $ext5 = "ibnejdfjmmkpcnlpebklmnkoeoihofec" ascii wide // TronLink
        $db1 = "Login Data" ascii wide
        $db2 = "Local State" ascii wide
        $db3 = "Web Data" ascii wide
        $db4 = "key4.db" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 25MB and
        (2 of ($ext*)) and (2 of ($db*))
}

rule Aegis_C2_Sliver_Implant_Markers {
    meta:
        description = "Binary contains Sliver C2 framework implant protobuf or package markers"
        severity = "critical"
        score = 92
        mitre = "T1071,T1059"
        category = "signature_match"
        author = "ORED Security"
    strings:
        $s1 = "github.com/bishopfox/sliver" ascii
        $s2 = "sliverpb" ascii
        $s3 = "implant/sliver/transports" ascii
        $s4 = "implant/sliver/handlers" ascii
    condition:
        filesize < 45MB and (2 of them)
}

rule Aegis_C2_Havoc_Demon_Agent {
    meta:
        description = "PE binary contains Havoc C2 Demon agent sleep-mask or reflective command markers"
        severity = "critical"
        score = 92
        mitre = "T1071.001,T1055"
        category = "signature_match"
        author = "ORED Security"
    strings:
        $h1 = "DEMON_MAGIC_VALUE" ascii
        $h2 = "DemonMain" ascii
        $h3 = "EkkoObf" ascii
        $h4 = "ZileanObf" ascii
        $h5 = "FoliageObf" ascii
        $h6 = "PackageCreate" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 20MB and (2 of them)
}

rule Aegis_RAT_Remcos_Markers {
    meta:
        description = "PE binary embeds Remcos RAT mutex, keylogger, or configuration section indicators"
        severity = "critical"
        score = 92
        mitre = "T1219,T1056.001"
        category = "signature_match"
        author = "ORED Security"
    strings:
        $r1 = "Remcos_Mutex_Inj" ascii wide
        $r2 = "Remcos Pro" ascii wide
        $r3 = "Breaking-Security.Net" ascii wide nocase
        $r4 = "SETTINGS" ascii
        $r5 = "Keylogger Started" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 20MB and
        ($r1 or ($r2 and $r3) or ($r3 and $r4 and $r5))
}

rule Aegis_Lure_HTML_SVG_Smuggling {
    meta:
        description = "HTML or SVG file implements client-side Blob/Uint8Array smuggling to drop payloads locally"
        severity = "high"
        score = 76
        mitre = "T1027.006"
        category = "signature_match"
        author = "ORED Security"
    strings:
        $tag1 = "<svg" ascii nocase
        $tag2 = "<html" ascii nocase
        $tag3 = "<!doctype html" ascii nocase
        $dec1 = "atob(" ascii nocase
        $dec2 = "Uint8Array" ascii
        $blob1 = "new Blob(" ascii
        $blob2 = "createObjectURL" ascii
        $blob3 = "msSaveOrOpenBlob" ascii
    condition:
        filesize < 5MB and (1 of ($tag*)) and $dec1 and $dec2 and (1 of ($blob*))
}

rule Aegis_Lure_HTA_Script_Dropper {
    meta:
        description = "HTML Application (.hta) pairs HTA container with ActiveX/WScript shell execution"
        severity = "critical"
        score = 84
        mitre = "T1218.005"
        category = "signature_match"
        author = "ORED Security"
    strings:
        $hta = "<hta:application" ascii wide nocase
        $ax1 = "WScript.Shell" ascii wide nocase
        $ax2 = "ActiveXObject" ascii wide nocase
        $cmd1 = "powershell" ascii wide nocase
        $cmd2 = "cmd.exe" ascii wide nocase
        $cmd3 = "mshta" ascii wide nocase
        $cmd4 = "http://" ascii wide nocase
        $cmd5 = "https://" ascii wide nocase
    condition:
        filesize < 5MB and $hta and (1 of ($ax*)) and (1 of ($cmd*))
}

rule Aegis_Lure_MSI_Malicious_CustomAction {
    meta:
        description = "Windows Installer (.msi) OLE2 package contains CustomAction alongside hidden PowerShell or WScript.Shell"
        severity = "high"
        score = 80
        mitre = "T1218.007"
        category = "signature_match"
        author = "ORED Security"
    strings:
        $ole = { D0 CF 11 E0 A1 B1 1A E1 }
        $ca = "CustomAction" ascii wide
        $p1 = "WScript.Shell" ascii wide nocase
        $p2 = "-EncodedCommand" ascii wide nocase
        $p3 = "-w hidden" ascii wide nocase
        $p4 = "Invoke-Expression" ascii wide nocase
        $p5 = "mshta http" ascii wide nocase
    condition:
        $ole at 0 and filesize < 25MB and $ca and (1 of ($p*))
}

rule Aegis_Evasion_Indirect_Syscall_Gadgets {
    meta:
        description = "PE binary embeds repeated x64 indirect syscall stub prologues (SysWhispers3 / Halo's Gate)"
        severity = "high"
        score = 74
        mitre = "T1106,T1562.001"
        category = "signature_match"
        author = "ORED Security"
    strings:
        // mov r10, rcx; mov eax, <imm32>; jmp r11 / jmp qword ptr [rip+...]
        $ind_r11 = { 4C 8B D1 B8 ?? ?? 00 00 41 FF E3 }
        $ind_rip = { 4C 8B D1 B8 ?? ?? 00 00 FF 25 ?? ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and filesize < 15MB and (#ind_r11 + #ind_rip) >= 2
}

rule Aegis_Evasion_ETW_AMSI_Memory_Patcher {
    meta:
        description = "Binary targets both EtwEventWrite and NtProtectVirtualMemory/VirtualProtect for user-mode telemetry blinding"
        severity = "high"
        score = 74
        mitre = "T1562.001"
        category = "signature_match"
        author = "ORED Security"
    strings:
        $etw1 = "EtwEventWrite" ascii wide
        $etw2 = "NtTraceEvent" ascii wide
        $amsi = "AmsiScanBuffer" ascii wide
        $vp1 = "VirtualProtect" ascii wide
        $vp2 = "NtProtectVirtualMemory" ascii wide
        $nt = "ntdll.dll" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and filesize < 15MB and
        $nt and ($etw1 and $etw2) and ($vp1 or $vp2) and $amsi
}

rule Aegis_Ransomware_LockBit_ALPHV_Markers {
    meta:
        description = "Binary contains distinctive LockBit / ALPHV (BlackCat) / Akira ransomware note or encryption markers"
        severity = "critical"
        score = 94
        mitre = "T1486"
        category = "signature_match"
        author = "ORED Security"
    strings:
        $lb1 = "Restore-My-Files.txt" ascii wide nocase
        $lb2 = "LockBit Black" ascii wide nocase
        $lb3 = "lockbitapt" ascii wide nocase
        $bc1 = "RECOVER-" ascii wide
        $bc3 = "--access-token" ascii wide
        $ak1 = "akira_readme.txt" ascii wide nocase
    condition:
        filesize < 25MB and (($lb1 and ($lb2 or $lb3)) or ($bc1 and $bc3) or $ak1)
}

rule Aegis_Linux_LD_PRELOAD_Rootkit {
    meta:
        description = "ELF binary references /etc/ld.so.preload alongside dlsym/RTLD_NEXT syscall hooking patterns"
        severity = "critical"
        score = 86
        mitre = "T1574.006,T1014"
        category = "signature_match"
        author = "ORED Security"
    strings:
        $elf = { 7F 45 4C 46 }
        $ld = "/etc/ld.so.preload" ascii
        $dlsym = "dlsym" ascii
        $h1 = "readdir" ascii
        $h2 = "getdents" ascii
        $h3 = "openat" ascii
    condition:
        $elf at 0 and filesize < 10MB and $ld and $dlsym and (1 of ($h*))
}

rule Aegis_MacOS_AppleScript_InfoStealer {
    meta:
        description = "Script or binary uses macOS osascript fake password prompts paired with Keychain or browser/wallet theft"
        severity = "critical"
        score = 88
        mitre = "T1059.002,T1555.001"
        category = "signature_match"
        author = "ORED Security"
    strings:
        $osa = "osascript" ascii nocase
        $dlg = "display dialog" ascii nocase
        $hid = "with hidden answer" ascii nocase
        $t1 = "login.keychain-db" ascii nocase
        $t2 = "Application Support/Google/Chrome" ascii nocase
        $t3 = "Application Support/Exodus" ascii nocase
    condition:
        filesize < 15MB and $osa and $dlg and $hid and (1 of ($t*))
}
