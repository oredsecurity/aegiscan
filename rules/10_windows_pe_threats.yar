/*
 * AegisScan Windows PE Static Threat & Capability Ruleset
 * Focused on high-signal static malware indicators with low false-positive rates.
 */

rule Aegis_PE_Process_Hollowing_APIs {
    meta:
        description = "PE binary references classic process hollowing API cluster (NtUnmapViewOfSection + WriteProcessMemory + SetThreadContext)"
        severity = "high"
        score = 72
        mitre = "T1055.012"
        category = "signature_match"
        author = "AegisScan"
    strings:
        $unmap1 = "NtUnmapViewOfSection" ascii wide
        $unmap2 = "ZwUnmapViewOfSection" ascii wide
        $alloc = "VirtualAllocEx" ascii wide
        $write = "WriteProcessMemory" ascii wide
        $ctx1 = "SetThreadContext" ascii wide
        $ctx2 = "NtSetContextThread" ascii wide
        $resume = "ResumeThread" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 25MB and
        (1 of ($unmap*)) and $alloc and $write and (1 of ($ctx*)) and $resume
}

rule Aegis_PE_LSASS_Credential_Dumper {
    meta:
        description = "PE binary contains LSASS process enumeration and memory-dump credential harvesting indicators"
        severity = "critical"
        score = 88
        mitre = "T1003.001"
        category = "signature_match"
        author = "AegisScan"
    strings:
        $lsass = "lsass.exe" ascii wide nocase
        $dump = "MiniDumpWriteDump" ascii wide
        $priv = "SeDebugPrivilege" ascii wide
        $dbghelp = "dbghelp.dll" ascii wide nocase
        $enum1 = "CreateToolhelp32Snapshot" ascii wide
        $enum2 = "Process32First" ascii wide
        $pss = "PssCaptureSnapshot" ascii wide
        $read1 = "NtReadVirtualMemory" ascii wide
        $read2 = "ZwReadVirtualMemory" ascii wide
        $art1 = "lsass.dmp" ascii wide nocase
        $art2 = "sekurlsa" ascii wide nocase
        $art3 = "comsvcs.dll" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and filesize < 25MB and
        $lsass and $dump and ($priv or $dbghelp) and
        (1 of ($enum1, $enum2, $pss, $read1, $read2, $art1, $art2, $art3))
}

rule Aegis_PE_Ransomware_Shadow_Inhibit {
    meta:
        description = "PE binary embeds shadow-copy deletion and recovery-inhibition commands typical of ransomware"
        severity = "critical"
        score = 90
        mitre = "T1490"
        category = "signature_match"
        author = "AegisScan"
    strings:
        $vss1 = "vssadmin delete shadows" ascii wide nocase
        $vss2 = "vssadmin.exe delete shadows" ascii wide nocase
        $wmic = "shadowcopy delete" ascii wide nocase
        $bcd1 = "bcdedit /set {default} recoveryenabled no" ascii wide nocase
        $bcd2 = "bcdedit /set {default} bootstatuspolicy ignoreallfailures" ascii wide nocase
        $wbadmin = "wbadmin delete catalog" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and filesize < 30MB and
        (2 of them or ($vss1 and $bcd1) or ($vss2 and $wbadmin))
}

rule Aegis_PE_UPX_Packed_Header {
    meta:
        description = "PE binary carries UPX packer section signatures (common in both packed utilities and malware loaders)"
        severity = "low"
        score = 18
        mitre = "T1027.002"
        category = "pe_anomaly"
        author = "AegisScan"
    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx_sig = "UPX!" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 50MB and $upx0 and $upx1 and $upx_sig
}

rule Aegis_PE_Direct_Syscall_Stub_Pattern {
    meta:
        description = "PE binary contains inline x64 direct syscall stub pattern (EDR hooking evasion)"
        severity = "medium"
        score = 45
        mitre = "T1106"
        category = "pe_anomaly"
        author = "AegisScan"
    strings:
        // mov r10, rcx; mov eax, <imm32>; syscall; ret
        $x64_syscall = { 4C 8B D1 B8 ?? ?? 00 00 0F 05 C3 }
    condition:
        uint16(0) == 0x5A4D and filesize < 15MB and #x64_syscall >= 4
}

rule Aegis_PE_AMSI_ETW_Patch_Strings {
    meta:
        description = "PE binary references both AMSI and ETW patching targets used to blind Windows telemetry"
        severity = "high"
        score = 72
        mitre = "T1562.001"
        category = "signature_match"
        author = "AegisScan"
    strings:
        $amsi1 = "AmsiScanBuffer" ascii wide
        $amsi2 = "amsi.dll" ascii wide nocase
        $etw1 = "EtwEventWrite" ascii wide
        $etw2 = "NtTraceEvent" ascii wide
        $vprot = "VirtualProtect" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 20MB and
        ($amsi1 and $amsi2) and (1 of ($etw*)) and $vprot
}
