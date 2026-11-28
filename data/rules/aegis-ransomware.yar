// Aegis — règles anti-ransomware
// author: contributeurs Aegis (session deepai-docs-qa)
// license: AGPL-3.0-or-later ; certains motifs s'inspirent de travaux publics
//          (Neo23x0, Raccine / gen_ransomware_command_lines.yar, DRL-1.1,
//          https://github.com/Neo23x0/Raccine)
//
// CONTRAINTES DU MOTEUR LOCAL (crates/aegis-yara/src/lib.rs) — à lire avant d'ajouter :
//   1. `condition:` doit être sur la MÊME ligne que sa valeur (`condition: any of them`).
//      Le parseur lit la fin de ligne : `condition:` seul = erreur de chargement, et le
//      service refuse alors de démarrer. Contrôlé par tools/lint_rules.py.
//   2. Seuls `any of them`, `all of them` et `N of them` sont acceptés : pas de
//      `any of ($a*)`, pas de `$a and $b`, pas de `filesize`, pas de hex, pas de regex,
//      pas de `wide`, pas de modules.
//   3. Les blocs `meta:` sont ignorés et le moteur applique ThreatSeverity::High à TOUT
//      match YARA : une règle à signal faible devient un verdict « Malicious ».
//
// Chaque règle ci-dessous cible donc un motif sans usage légitime plausible dans un
// fichier personnel ou un binaire signé.

rule Ransomware_Note_Your_Files_Encrypted
{
    // Tournure absente d'un logiciel légitime : « vos fichiers sont chiffrés » + promesse de restauration.
    strings:
        $a = "your files have been encrypted" nocase
        $b = "to restore your files" nocase
    condition: all of them
}

rule Ransomware_Note_Payment_In_Bitcoin
{
    strings:
        $a = "send bitcoin" nocase
        $b = "btc address" nocase
        $c = "your id is" nocase
    condition: 2 of them
}

rule Ransomware_Note_Decryption_Key_Promised
{
    strings:
        $a = "private key" nocase
        $b = "decrypt" nocase
        $c = "without paying" nocase
    condition: all of them
}

rule Ransomware_Note_WannaCry_Style
{
    // Textes rendus publics par l'analyse de WannaCry / Petya.
    strings:
        $a = "oops, your files have been" nocase
        $b = "you have been lucky" nocase
        $c = "payment must be sent to" nocase
    condition: any of them
}

rule Ransomware_Note_File_Marker
{
    // linter: allow-short-needle  (noms de fichiers de rançon imposés par la famille)
    strings:
        $a = "how_to_recover.txt" nocase
        $b = "recovery_file.txt" nocase
        $c = "restore_files.txt" nocase
        $d = "encrypt_note.txt" nocase
        $e = "how to recover your files" nocase
    condition: any of them
}

// ---- Désactivation des moyens de secours (lignes de commande vues dans les scripts de rançonneurs) ----

rule Ransomware_Delete_Shadow_Copies_Wmic
{
    // linter: allow-short-needle  (« wmic » seul ne suffit jamais : all() avec « shadowcopy delete »)
    strings:
        $a = "shadowcopy delete" nocase
        $b = "wmic" nocase
    condition: all of them
}

rule Ransomware_Vssadmin_For_C_All
{
    // linter: allow-short-needle  (« /for= » n'est jamais seul : all() avec « delete shadows »)
    strings:
        $a = "delete shadows" nocase
        $b = "/for=" nocase
    condition: all of them
}

rule Ransomware_Vssadmin_Resize_Storage
{
    strings:
        $a = "vssadmin" nocase
        $b = "shadows storage" nocase
        $c = "unbounded" nocase
    condition: 2 of them
}

rule Ransomware_Diskshadow_Script_Mode
{
    strings:
        $a = "diskshadow" nocase
        $b = "/script=" nocase
        $c = "delete shadows all" nocase
    condition: 2 of them
}

rule Ransomware_Wbadmin_Delete_Catalog
{
    // linter: allow-short-needle  (« -quiet » exige wbadmin + delete catalog)
    strings:
        $a = "wbadmin" nocase
        $b = "delete catalog" nocase
        $c = "-quiet" nocase
    condition: all of them
}

rule Ransomware_Disable_Recovery_Bcdedit
{
    // Suppression des copies d'ombre puis de la possibilité de restaurer le système.
    strings:
        $a = "bcdedit" nocase
        $b = "recoveryenabled" nocase
        $c = "safeboot" nocase
    condition: 2 of them
}

rule Ransomware_Clear_Event_Logs
{
    // Effacement des journaux avant ou après le chiffrement.
    strings:
        $a = "wevtutil cl" nocase
        $b = "wevtutil el" nocase
        $c = "clear-eventlog" nocase
        $d = "limit-psdrivertools" nocase
    condition: any of them
}

rule Ransomware_Bulk_Encryption_Tool
{
    strings:
        $a = "gpg --batch --yes --encrypt" nocase
        $b = "7z a -p -mhe=on" nocase
        $c = "cryptolock" nocase
    condition: any of them
}

rule Ransomware_Note_Tor_Payment_Page
{
    // linter: allow-short-needle  (« .onion » : deux motifs requis)
    strings:
        $a = "tor browser" nocase
        $b = ".onion" nocase
        $c = "copy and paste" nocase
    condition: 2 of them
}
