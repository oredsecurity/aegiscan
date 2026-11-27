/*
 * AegisScan Document & Shortcut Static Threat Ruleset
 */

rule Aegis_PDF_AutoAction_JavaScript {
    meta:
        description = "PDF document combines automatic open action (/OpenAction or /AA) with embedded JavaScript"
        severity = "high"
        score = 72
        mitre = "T1204.002"
        category = "signature_match"
        author = "AegisScan"
    strings:
        $pdf = "%PDF-"
        $open1 = "/OpenAction" ascii
        $open2 = "/AA" ascii
        $js1 = "/JavaScript" ascii
        $js2 = "/JS" ascii
    condition:
        $pdf at 0 and filesize < 25MB and (1 of ($open*)) and (1 of ($js*))
}

rule Aegis_PDF_Launch_Action {
    meta:
        description = "PDF document contains a /Launch action capable of executing local commands"
        severity = "high"
        score = 76
        mitre = "T1204.002"
        category = "signature_match"
        author = "AegisScan"
    strings:
        $pdf = "%PDF-"
        $launch = "/Launch" ascii
        $cmd1 = "cmd.exe" ascii nocase
        $cmd2 = "powershell" ascii nocase
        $cmd3 = "/Win" ascii
    condition:
        $pdf at 0 and filesize < 25MB and $launch and (1 of ($cmd*))
}

rule Aegis_Office_DDE_Command_Injection {
    meta:
        description = "Office XML or RTF document contains a DDEAUTO command execution field"
        severity = "high"
        score = 78
        mitre = "T1559.002"
        category = "signature_match"
        author = "AegisScan"
    strings:
        $dde = "DDEAUTO" ascii wide nocase
        $exec1 = "cmd" ascii wide nocase
        $exec2 = "powershell" ascii wide nocase
        $exec3 = "mshta" ascii wide nocase
    condition:
        filesize < 15MB and $dde and (1 of ($exec*))
}
