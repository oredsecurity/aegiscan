/*
 * AegisScan Webshell & Reverse Shell Static Ruleset
 */

rule Aegis_PHP_Webshell_Eval_Input {
    meta:
        description = "PHP script passes untrusted HTTP request parameters directly into code/command execution"
        severity = "critical"
        score = 88
        mitre = "T1505.003"
        category = "signature_match"
        author = "AegisScan"
    strings:
        $php = "<?php" ascii nocase
        $exec1 = /\b(eval|assert|system|passthru|shell_exec|exec|popen|proc_open)\s*\(\s*(\$_(POST|GET|REQUEST|COOKIE)|base64_decode|gzinflate|str_rot13)/ ascii nocase
        $exec2 = /\bcall_user_func\s*\(\s*\$_(POST|GET|REQUEST)/ ascii nocase
    condition:
        filesize < 2MB and $php and (1 of ($exec*))
}

rule Aegis_ASPX_JSP_Webshell {
    meta:
        description = "ASP.NET or JSP webshell executing OS commands from HTTP request parameters"
        severity = "critical"
        score = 88
        mitre = "T1505.003"
        category = "signature_match"
        author = "AegisScan"
    strings:
        $asp1 = "ProcessStartInfo" ascii nocase
        $asp2 = "Request[" ascii nocase
        $asp3 = "Request.Form" ascii nocase
        $asp4 = "Request.QueryString" ascii nocase
        $jsp1 = "Runtime.getRuntime().exec(" ascii
        $jsp2 = "request.getParameter(" ascii
    condition:
        filesize < 2MB and (($asp1 and (1 of ($asp2, $asp3, $asp4))) or ($jsp1 and $jsp2))
}

rule Aegis_Unix_Reverse_Shell {
    meta:
        description = "Script contains a classic Unix/Python/Bash interactive reverse shell one-liner"
        severity = "critical"
        score = 85
        mitre = "T1059.004"
        category = "signature_match"
        author = "AegisScan"
    strings:
        $bash = /\/dev\/tcp\/[0-9]{1,3}(\.[0-9]{1,3}){3}\/[0-9]{1,5}/ ascii
        $nc = /\bnc(\.traditional)?\s+[^\r\n]{0,40}-e\s+\/bin\/(ba)?sh/ ascii
        $py_sock = "socket.socket(" ascii
        $py_dup = "os.dup2(" ascii
        $py_pty = "pty.spawn(" ascii
        $py_sh = "/bin/sh" ascii
    condition:
        filesize < 2MB and ($bash or $nc or ($py_sock and $py_dup and ($py_pty or $py_sh)))
}
