// Règles YARA locales — aucune chaîne EICAR n'est stockée sur disque (Defender la
// supprime à la volée, os error 225, et cela faisait échouer `selftest`).
//
// Réformatée le 2026-11-28 par la session deepai-docs-qa : le parseur de
// `crates/aegis-yara` lit la valeur de `condition:` sur la MÊME ligne. Avec la
// forme canonique YARA (`condition:` puis la valeur sur la ligne suivante), le
// chargeur renvoyait `AegisError::Config` et **le service ne démarrait plus**.
// `tools/lint_rules.py` interdit désormais ce motif. Aucun changement de sens :
// mêmes règles, mêmes chaînes, mêmes conditions.
//
// Les blocs meta: étant ignorés par le moteur, la description et la sévérité
// voulues sont conservées en commentaires (lisibles dans le dépôt, pas dans l'alerte).

rule Suspicious_Encoded_PowerShell
{
    // description : Commande PowerShell avec charge utile encodée
    // severite visee : high
    strings:
        $a = "powershell -enc" nocase
        $b = "frombase64string" nocase
    condition: any of them
}

rule Suspicious_Shadow_Copy_Deletion
{
    // description : Tentative de suppression des copies d'ombre (rançonneurs)
    // severite visee : high
    strings:
        $a = "vssadmin delete shadows" nocase
        $b = "wmic shadowcopy delete" nocase
    condition: any of them
}

rule Suspicious_Process_Injection_String
{
    // description : Chaînes d'API d'injection de processus
    // severite visee : medium — attention, le moteur classe tout match YARA en « elevated »,
    // donc cette règle peut produire un verdict Malicious sur un binaire légitime qui
    // importe ces API. Voir docs/RULES-GUIDE.md et REQUESTS/deepai-docs-qa.md.
    strings:
        $a = "VirtualAllocEx"
        $b = "WriteProcessMemory"
        $c = "CreateRemoteThread"
    condition: 2 of them
}
