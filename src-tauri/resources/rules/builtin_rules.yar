// 104Defender Built-in Curated YARA Rules v0.3.0
// Safe static indicators only — distinguishes genuine Trojan/stealer threats from generic memory/modding tools.

rule Defender104_Suspicious_PowerShell_Encoded {
    meta:
        description = "Detects encoded or policy-bypass PowerShell execution flags"
        severity = "high"
        category = "execution"
        version = "0.2.0"
    strings:
        $ps1 = "powershell" nocase
        $enc1 = "-EncodedCommand" nocase
        $enc2 = " -enc " nocase
        $bypass = "-ExecutionPolicy Bypass" nocase
        $hidden = "-WindowStyle Hidden" nocase
    condition:
        $ps1 and ($enc1 or $enc2 or ($bypass and $hidden))
}

rule Defender104_Discord_Webhook_Exfiltration {
    meta:
        description = "Detects a Discord webhook endpoint; bots and integrations may use this legitimately"
        severity = "medium"
        category = "network_indicator"
        version = "0.2.0"
    strings:
        $w1 = "discord.com/api/webhooks/" nocase
        $w2 = "discordapp.com/api/webhooks/" nocase
        $w3 = "canary.discord.com/api/webhooks/" nocase
    condition:
        any of them
}

rule Defender104_Telegram_Bot_Exfiltration {
    meta:
        description = "Detects Telegram Bot API message sending; benign bots also use this endpoint"
        severity = "medium"
        category = "network_indicator"
        version = "0.3.0"
    strings:
        $tg1 = "api.telegram.org/bot" nocase
        $tg2 = "sendDocument" ascii
        $tg3 = "sendMessage" ascii
    condition:
        $tg1 and ($tg2 or $tg3)
}

rule Defender104_Browser_Credential_Stealer {
    meta:
        description = "Detects multiple Chromium/Firefox credential store and DPAPI decryption indicators"
        severity = "critical"
        category = "stealer_exfil"
        version = "0.2.0"
    strings:
        $ld = "Login Data" ascii wide
        $ls = "Local State" ascii wide
        $ck = "Network\\Cookies" ascii wide
        $dp = "CryptUnprotectData" ascii
        $enc = "encrypted_key" ascii
        $ff = "logins.json" ascii
    condition:
        ($dp and ($ld or $ls or $ck or $enc)) or ($ld and $ls and ($ck or $enc or $ff))
}

rule Defender104_Crypto_Wallet_Targeting {
    meta:
        description = "Detects references to multiple cryptocurrency wallet locations"
        severity = "medium"
        category = "wallet_access"
        version = "0.2.0"
    strings:
        $w1 = "wallet.dat" ascii wide nocase
        $w2 = "Exodus\\exodus.wallet" ascii wide nocase
        $w3 = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii wide
        $w4 = "Electrum\\wallets" ascii wide nocase
        $w5 = "Atomic\\Local Storage" ascii wide nocase
    condition:
        2 of them
}

rule Defender104_Persistence_Registry_Or_Task {
    meta:
        description = "Detects autorun persistence combined with shell or stealth launch flags"
        severity = "high"
        category = "persistence"
        version = "0.3.0"
    strings:
        $run1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide nocase
        $sch = "schtasks" ascii wide nocase
        $cre = "/create" ascii wide nocase
        $regadd = "reg add" ascii wide nocase
    condition:
        ($run1 and $regadd) or ($sch and $cre)
}

rule Defender104_Defense_Tampering_Or_Shadow_Delete {
    meta:
        description = "Detects Defender disabling/exclusion or Volume Shadow Copy deletion attempts"
        severity = "critical"
        category = "tampering"
        version = "0.2.0"
    strings:
        $mp1 = "DisableRealtimeMonitoring" ascii wide nocase
        $mp2 = "Add-MpPreference" ascii wide nocase
        $mp3 = "ExclusionPath" ascii wide nocase
        $vss = "vssadmin" ascii wide nocase
        $del = "delete shadows" ascii wide nocase
    condition:
        ($mp2 and ($mp1 or $mp3)) or ($vss and $del)
}

rule Defender104_AMSI_ETW_Patching {
    meta:
        description = "Detects references to Windows AMSI/ETW bypass symbols"
        severity = "high"
        category = "evasion"
        version = "0.2.0"
    strings:
        $a1 = "AmsiScanBuffer" ascii wide
        $a2 = "AmsiInitialize" ascii wide
        $e1 = "EtwEventWrite" ascii wide
        $v1 = "VirtualProtect" ascii
    condition:
        ($a1 or $a2) and ($e1 or $v1)
}

rule Defender104_Memory_Tooling_APIs {
    meta:
        description = "Detects cross-process memory APIs (present in game mods/trainers as well as loaders)"
        severity = "informational"
        category = "memory_tooling"
        version = "0.2.0"
    strings:
        $m1 = "VirtualAllocEx" ascii
        $m2 = "WriteProcessMemory" ascii
        $m3 = "CreateRemoteThread" ascii
        $m4 = "OpenProcess" ascii
    condition:
        3 of them
}

rule Defender104_UPX_Packed_Header {
    meta:
        description = "Detects UPX packer section signatures"
        severity = "informational"
        category = "packer"
        version = "0.1.0"
    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx_bang = "UPX!" ascii
    condition:
        $upx_bang or ($upx0 and $upx1)
}

rule Defender104_PyInstaller_Overlay_Marker {
    meta:
        description = "Detects PyInstaller cookie magic marker"
        severity = "informational"
        category = "bundler"
        version = "0.1.0"
    strings:
        $mei = "MEI\x0c\x0b\x0a\x0b\x0e"
        $pyi = "PYZ-00.pyz" ascii
    condition:
        any of them
}

rule Defender104_EICAR_Test_Signature {
    meta:
        description = "Detects standard EICAR antivirus test string (benign test file)"
        severity = "informational"
        category = "test_artifact"
        version = "0.1.0"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}
