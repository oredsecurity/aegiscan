/*
 * AegisScan Infostealer & Cryptominer Static Threat Ruleset
 */

rule Aegis_Infostealer_Browser_Discord_Exfil {
    meta:
        description = "File combines browser credential/wallet database paths with Discord webhook or Telegram exfiltration endpoints"
        severity = "critical"
        score = 88
        mitre = "T1555.003"
        category = "signature_match"
        author = "AegisScan"
    strings:
        $b1 = "Login Data" ascii wide
        $b2 = "Local State" ascii wide
        $b3 = "Cookies" ascii wide
        $b4 = "leveldb" ascii wide nocase
        $w1 = "wallet.dat" ascii wide nocase
        $w2 = "MetaMask" ascii wide nocase
        $ex1 = "discord.com/api/webhooks/" ascii wide nocase
        $ex2 = "discordapp.com/api/webhooks/" ascii wide nocase
        $ex3 = "api.telegram.org/bot" ascii wide nocase
    condition:
        filesize < 25MB and (2 of ($b1, $b2, $b3, $b4, $w1, $w2)) and (1 of ($ex*))
}

rule Aegis_Cryptominer_Stratum_Config {
    meta:
        description = "Binary or script embeds Stratum mining pool protocol and XMRig/RandomX indicators"
        severity = "high"
        score = 70
        mitre = "T1496"
        category = "signature_match"
        author = "AegisScan"
    strings:
        $s1 = "stratum+tcp://" ascii wide nocase
        $s2 = "stratum+ssl://" ascii wide nocase
        $m1 = "xmrig" ascii wide nocase
        $m2 = "cryptonight" ascii wide nocase
        $m3 = "randomx" ascii wide nocase
        $m4 = "donate-level" ascii wide nocase
    condition:
        filesize < 25MB and (1 of ($s*)) and (1 of ($m*))
}
