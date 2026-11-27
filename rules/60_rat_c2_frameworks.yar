/*
 * AegiScan by ORED Security — C2 Frameworks, RATs & Tunneling Indicators
 */

rule Aegis_C2_CobaltStrike_Beacon_Strings {
    meta:
        description = "Binary contains classic Cobalt Strike Beacon reflective loader or named-pipe artifacts"
        severity = "critical"
        score = 92
        mitre = "T1071.001,T1055"
        category = "signature_match"
        author = "ORED Security"
    strings:
        $s1 = "%s as %s\\%s: %d" ascii
        $s2 = "ReflectiveLoader" ascii
        $s3 = "\\\\.\\pipe\\MSSE-" ascii wide
        $s4 = "\\\\.\\pipe\\postex_" ascii wide
        $s5 = "beacon.x64.dll" ascii nocase
        $s6 = "beacon.dll" ascii nocase
    condition:
        uint16(0) == 0x5A4D and filesize < 20MB and (2 of them)
}

rule Aegis_C2_Meterpreter_Reflective_DLL {
    meta:
        description = "Binary contains Metasploit Meterpreter reflective injection or stdapi markers"
        severity = "critical"
        score = 92
        mitre = "T1055.001"
        category = "signature_match"
        author = "ORED Security"
    strings:
        $m1 = "metsrv.dll" ascii wide nocase
        $m2 = "ext_server_stdapi" ascii
        $m3 = "ReflectiveLoader" ascii
        $m4 = "stdapi_sys_process_execute" ascii
    condition:
        filesize < 20MB and (2 of them)
}

rule Aegis_DotNet_AsyncRAT_Family_Markers {
    meta:
        description = ".NET assembly contains AsyncRAT / DcRAT configuration and mutex indicators"
        severity = "critical"
        score = 90
        mitre = "T1219"
        category = "signature_match"
        author = "ORED Security"
    strings:
        $clr = "mscoree.dll" ascii nocase
        $a1 = "AsyncClient" ascii wide
        $a2 = "AsyncMutex_" ascii wide
        $a3 = "Pastebin" ascii wide
        $a4 = "Anti_Analysis" ascii wide
        $a5 = "InstallFolder" ascii wide
        $a6 = "Hwid" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 15MB and $clr and ($a1 or $a2) and (2 of ($a3, $a4, $a5, $a6))
}

rule Aegis_DotNet_AgentTesla_Keylogger_Exfil {
    meta:
        description = ".NET assembly combines keylogger/clipboard markers with SMTP/FTP/Telegram exfiltration strings typical of AgentTesla"
        severity = "critical"
        score = 90
        mitre = "T1056.001,T1555"
        category = "signature_match"
        author = "ORED Security"
    strings:
        $clr = "mscoree.dll" ascii nocase
        $k1 = "KeyboardProc" ascii wide
        $k2 = "GetForegroundWindow" ascii wide
        $k3 = "VaultEnumerateItems" ascii wide
        $e1 = "SmtpClient" ascii wide
        $e2 = "NetworkCredential" ascii wide
        $e3 = "EnableSsl" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 15MB and $clr and (2 of ($k*)) and (2 of ($e*))
}

rule Aegis_Credential_Tool_Mimikatz_Rubeus {
    meta:
        description = "Binary or script contains credential-dumping tool signatures (Mimikatz / Rubeus / SharpHound)"
        severity = "critical"
        score = 92
        mitre = "T1003"
        category = "signature_match"
        author = "ORED Security"
    strings:
        $m1 = "sekurlsa::logonpasswords" ascii wide nocase
        $m2 = "gentilkiwi" ascii wide nocase
        $m3 = "lsadump::dcsync" ascii wide nocase
        $r1 = "kerberoast" ascii wide nocase
        $r2 = "asreproast" ascii wide nocase
        $r3 = "Rubeus.Program" ascii wide
    condition:
        filesize < 25MB and (($m1 or $m3) or ($m2 and $m1) or ($r3 and (1 of ($r1, $r2))))
}

rule Aegis_Covert_Tunnel_Chisel_FRP {
    meta:
        description = "Binary embeds covert SOCKS/reverse-tunneling markers (Chisel / FRP) commonly abused for lateral movement"
        severity = "medium"
        score = 48
        mitre = "T1572"
        category = "signature_match"
        author = "ORED Security"
    strings:
        $c1 = "jpillora/chisel" ascii
        $c2 = "chisel-v" ascii
        $f1 = "fatedier/frp" ascii
        $f2 = "frpc.ini" ascii
    condition:
        filesize < 40MB and (($c1 and $c2) or ($f1 and $f2))
}
