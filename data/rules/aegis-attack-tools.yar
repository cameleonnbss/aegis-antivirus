// Aegis — outils d'attaque et vol d'identifiants
// author: contributeurs Aegis (session deepai-docs-qa)
// license: AGPL-3.0-or-later ; motifs documentés publiquement (MITRE ATT&CK T1003,
//          LOLBAS https://lolbas-project.github.io/, analyses Palo Alto/Mandiant)
// Sous-ensemble moteur : voir l'en-tête de aegis-ransomware.yar.

rule Hacktool_Mimikatz_Commands
{
    // Commandes internes à Mimikatz : pas d'équivalent légitime dans un fichier utilisateur.
    strings:
        $a = "privilege::debug" nocase
        $b = "sekurlsa::logonpasswords" nocase
        $c = "lsadump::sam" nocase
        $d = "kerberos::ptt" nocase
        $e = "sekurlsa::msv" nocase
    condition: any of them
}

rule Hacktool_Mimikatz_Banner
{
    strings:
        $a = "mimikatz" nocase
        $b = "gentilkiwin" nocase
    condition: any of them
}

rule Hacktool_Lsass_Dump_Utilities
{
    strings:
        $a = "comsvcs.dll, #48" nocase
        $b = "comsvcs #48" nocase
        $c = "MiniDump" nocase
        $d = "lsass dump" nocase
    condition: 2 of them
}

rule Hacktool_Security_Miner_Tools
{
    strings:
        $a = "secretsdump.py" nocase
        $b = "getsecrets.py" nocase
        $c = "psexec.py" nocase
        $d = "wmiexec.py" nocase
        $e = "nxc smb" nocase
        $f = "crackmapexec" nocase
    condition: 2 of them
}

// ---- Abus d'utilitaires légitimes (LOLBins) : toujours 2 motifs, jamais 1 seul ----

rule LOLBin_Certutil_Download
{
    strings:
        $a = "certutil" nocase
        $b = "urlcache" nocase
        $c = "-decode" nocase
    condition: 2 of them
}

rule LOLBin_Bitsadmin_Transfer
{
    strings:
        $a = "bitsadmin" nocase
        $b = "/transfer" nocase
        $c = "/rawreturn" nocase
    condition: 2 of them
}

rule LOLBin_Squiblydoo
{
    // regsvr32 / mshta chargant une ressource distante.
    strings:
        $a = "regsvr32 /s /n /u /i:" nocase
        $b = "scrobj.dll" nocase
        $c = "mshta http" nocase
        $d = "mshta javascript" nocase
    condition: any of them
}

rule LOLBin_Rundll32_Javascript
{
    strings:
        $a = "rundll32 javascript:" nocase
        $b = "url.dll,fileproto" nocase
        $c = "ieexec.exe" nocase
    condition: any of them
}

rule LOLBin_Installutil_Reflection
{
    strings:
        $a = "installutil" nocase
        $b = "/logfile=" nocase
        $c = "microsoft.csharp" nocase
    condition: 2 of them
}

// ---- Chargement de code distant et exécution sans fichier ----

rule Fileless_DownloadCrader_Patterns
{
    strings:
        $a = "downloadstring" nocase
        $b = "downloadfile" nocase
        $c = "invoke-expression" nocase
        $d = "new-object net.webclient" nocase
    condition: 2 of them
}

rule Fileless_Powershell_Reflected_Assembly
{
    strings:
        $a = "reflection.assembly.load" nocase
        $b = "frombase64string" nocase
        $c = "invoke-method" nocase
    condition: 2 of them
}

rule Fileless_AMSI_Bypass
{
    // Contournements d'AMSI documentés publiquement.
    strings:
        $a = "amsiinitfailed" nocase
        $b = "amscancontext" nocase
        $c = "amsiutils" nocase
        $d = "amsi scanbuf" nocase
        $e = "amsiinit" nocase
    condition: 2 of them
}

// ---- Persistance ----

rule Persistence_Scheduled_Task_From_Script
{
    strings:
        $a = "schtasks /create" nocase
        $b = "new-scheduledtask" nocase
        $c = "register-scheduledtask" nocase
        $d = "register-task" nocase
    condition: any of them
}

rule Persistence_Run_Key_From_Script
{
    strings:
        $a = "currentversion\run" nocase
        $b = "currentversion\runonce" nocase
        $c = "set-itemproperty" nocase
    condition: 2 of them
}

rule Persistence_Startup_Folder_Write
{
    strings:
        $a = "start menu\programs\startup" nocase
        $b = "startup\appdata" nocase
    condition: any of them
}

rule Persistence_Wmi_Event_Subscription
{
    // Volatility via permanent WMI event subscriptions (T1546.003).
    strings:
        $a = "__eventfilter" nocase
        $b = "commandlineeventconsumer" nocase
        $c = "consumertobindings" nocase
        $d = "set-wmiinstance" nocase
    condition: 2 of them
}

rule Persistence_Autorun_Ini
{
    // linter: allow-short-needle  (section [autorun] et argument open= des supports amovibles)
    strings:
        $a = "[autorun]"
        $b = "open=" nocase
        $c = "shell\auto" nocase
    condition: 2 of them
}
