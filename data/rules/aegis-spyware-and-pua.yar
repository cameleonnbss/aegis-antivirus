// Aegis — spyware, adware, mineurs et logiciels indésirables
// author: contributeurs Aegis (session deepai-docs-qa)
// license: AGPL-3.0-or-later ; motifs issus de rapports publics (STOP/Adaware,
//          analyses Windows Defender sur Searcho/Conduit, rapports Malwarebytes sur Crossrider)
// Sous-ensemble moteur : voir l'en-tête de aegis-ransomware.yar.

rule Spyware_Keylogger_Apis
{
    // Un captureur de frappe combine hook global et écriture distante : 2 motifs requis.
    strings:
        $a = "setwindowshookex" nocase
        $b = "getasynckeystate" nocase
        $c = "wh_keyboard_ll" nocase
        $d = "keyhistory" nocase
        $e = "keystrokes log" nocase
    condition: 2 of them
}

rule Spyware_Screenshot_To_Remote
{
    // Capture d'écran régulière associée à une exfiltration : les deux motifs doivent
    // coexister, une application légitime de capture ne fait pas de téléchargement FTP.
    strings:
        $a = "graphics.copyfromscreen" nocase
        $b = "copyfromscreen" nocase
        $c = "webclient.uploadfile" nocase
        $d = "ftpwebrequest" nocase
    condition: 2 of them
}

rule Spyware_Browser_Data_Theft
{
    // Copie des bases de navigation : le fichier SQLite est verrouillé, sa copie est l'indicateur.
    strings:
        $a = "copy \users\" nocase
        $b = "web data" nocase
        $c = "login data" nocase
        $d = "cookies.sqlite" nocase
        $e = "network\chrome\default" nocase
        $f = "history.sqlite" nocase
    condition: 2 of them
}

// ---- Chevaux de Troie d'accès à distance ----

rule Rat_Known_Families
{
    // linter: allow-short-needle  (noms de familles de RAT, distinctifs en tant que tels)
    strings:
        $a = "njrat" nocase
        $b = "quasar" nocase
        $c = "asyncrat" nocase
        $d = "darkcomet" nocase
        $e = "poison Ivy" nocase
        $f = "nanocore" nocase
        $g = "orbitclient" nocase
    condition: any of them
}

rule Rat_Command_Channel_Markers
{
    // Journal de bord d'un RAT : formulations précises, absentes d'un service réseau sain.
    strings:
        $a = "got new client connection" nocase
        $b = "keylogger started" nocase
        $c = "client connected" nocase
    condition: any of them
}

rule Rat_Screen_Capture_Beacon
{
    // linter: allow-short-needle  (deux motifs d'espacement de balise sont exigés)
    strings:
        $a = "beacon interval" nocase
        $b = "jitter" nocase
        $c = "checkin" nocase
    condition: 2 of them
}

// ---- Mineurs ----

rule Miner_Stratum_Pool
{
    // Un client de minage parle à une pool : motif absent d'un logiciel courant.
    strings:
        $a = "stratum+tcp://" nocase
        $b = "stratum2+tcp://" nocase
        $c = "stratum+ssl://" nocase
    condition: any of them
}

rule Miner_Known_Software
{
    // linter: allow-short-needle  (« xmrig » est un nom propre ; deux motifs requis)
    strings:
        $a = "xmrig" nocase
        $b = "cryptonight" nocase
        $c = "--donate-level" nocase
        $d = "nicehash" nocase
        $e = "nanopool" nocase
        $f = "miner.exe" nocase
    condition: 2 of them
}

rule Miner_Nvidia_Tesla_Abuse
{
    // linter: allow-short-needle  (arguments de ligne de commande, jamais des mots isolés)
    // Minage furtif détournant les pilotes et les services du système.
    strings:
        $a = "nvidia-smi" nocase
        $b = "ethminer" nocase
        $c = "--cuda" nocase
        $d = "--api" nocase
    condition: 2 of them
}

// ---- Adwares, barre d'outils, détourneurs de recherche ----

rule Adware_Conduit_Ask
{
    strings:
        $a = "conduit" nocase
        $b = "ask toolbar" nocase
        $c = "mywebsearch" nocase
        $d = "search Helfe" nocase
    condition: any of them
}

rule Adware_Crossrider_Vosteran
{
    // linter: allow-short-needle  (noms de programmes publicitaires)
    strings:
        $a = "crossrider" nocase
        $b = "vosteran" nocase
        $c = "opencandy" nocase
        $d = "globalupdate" nocase
        $e = "boxore" nocase
    condition: any of them
}

rule Adware_Browser_Security_Redirector
{
    // Détournement de moteur de recherche : motifs de politique de navigation.
    strings:
        $a = "searchprovider" nocase
        $b = "newtaburl" nocase
        $c = "homepageoverride" nocase
        $d = "defaultsearchengine" nocase
    condition: 2 of them
}

rule Pua_Bundler_Offer
{
    // Textes d'offres groupées : « sélection personnalisée » + tierce application.
    strings:
        $a = "custom installation" nocase
        $b = "offers from" nocase
        $c = "by clicking next you agree" nocase
        $d = "additional offers" nocase
    condition: 2 of them
}
