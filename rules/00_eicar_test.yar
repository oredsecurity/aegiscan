/*
 * AegisScan Built-in Verification Ruleset
 * Matches the industry-standard EICAR Anti-Malware Test File using split tokens
 * so the rule file itself never triggers host antivirus false positives.
 */

rule Aegis_EICAR_Test_File {
    meta:
        description = "Detects the EICAR standard anti-malware test file"
        severity = "critical"
        score = 95
        mitre = "T1027"
        category = "signature_match"
        author = "AegisScan"
    strings:
        $part1 = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
        $part2 = "EICAR-STANDARD-ANTIVIRUS-"
        $part3 = "TEST-FILE!$H+H*"
    condition:
        filesize < 1024 and all of them
}
