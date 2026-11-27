/*
 * AegiScan by ORED Security — Linux, macOS & Cloud/Container Static Threats
 */

rule Aegis_Linux_SSH_Key_Persistence_Hijack {
    meta:
        description = "Script injects unauthorized public SSH keys into authorized_keys for persistence"
        severity = "high"
        score = 72
        mitre = "T1098.004"
        category = "signature_match"
        author = "ORED Security"
    strings:
        $ak = ".ssh/authorized_keys" ascii
        $key1 = "ssh-rsa AAAA" ascii
        $key2 = "ssh-ed25519 AAAA" ascii
        $redir = ">>" ascii
    condition:
        filesize < 2MB and $ak and $redir and (1 of ($key*))
}

rule Aegis_Linux_LD_Preload_Rootkit_Install {
    meta:
        description = "Script or binary modifies /etc/ld.so.preload to hijack shared library loading"
        severity = "critical"
        score = 86
        mitre = "T1574.006"
        category = "signature_match"
        author = "ORED Security"
    strings:
        $ldp = "/etc/ld.so.preload" ascii
        $so = ".so" ascii
        $hook1 = "readdir" ascii
        $hook2 = "dlsym" ascii
        $hook3 = "echo " ascii
    condition:
        filesize < 10MB and $ldp and $so and (1 of ($hook*))
}

rule Aegis_macOS_AppleScript_Credential_Phish {
    meta:
        description = "macOS script displays a fake password dialog via osascript and exfiltrates credentials"
        severity = "high"
        score = 80
        mitre = "T1056.002"
        category = "signature_match"
        author = "ORED Security"
    strings:
        $osa = "osascript" ascii nocase
        $dlg = "display dialog" ascii nocase
        $hid = "with hidden answer" ascii nocase
        $ex1 = "curl " ascii nocase
        $ex2 = "dscl " ascii nocase
    condition:
        filesize < 2MB and $osa and $dlg and $hid and (1 of ($ex*))
}

rule Aegis_Container_Escape_Privileged_Mount {
    meta:
        description = "Script attempts Docker/Linux cgroup release_agent container escape"
        severity = "critical"
        score = 88
        mitre = "T1611"
        category = "signature_match"
        author = "ORED Security"
    strings:
        $c1 = "release_agent" ascii
        $c2 = "notify_on_release" ascii
        $c3 = "cgroup.procs" ascii
    condition:
        filesize < 2MB and all of them
}

rule Aegis_Cloud_Metadata_IMDS_Credential_Theft {
    meta:
        description = "Script queries AWS/GCP/Azure cloud instance metadata (169.254.169.254) alongside outbound upload"
        severity = "high"
        score = 72
        mitre = "T1552.005"
        category = "signature_match"
        author = "ORED Security"
    strings:
        $imds = "169.254.169.254" ascii
        $aws = "/latest/meta-data/iam/security-credentials" ascii
        $gcp = "metadata.google.internal/computeMetadata" ascii
        $az = "/metadata/identity/oauth2/token" ascii
        $send = /curl\s+[^\r\n]{0,80}(-X\s+POST|-d\s+|--data)|requests\.post/ ascii
    condition:
        filesize < 2MB and ($imds or $gcp) and (1 of ($aws, $gcp, $az)) and $send
}
