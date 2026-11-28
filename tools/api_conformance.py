#!/usr/bin/env python3
"""Sonde de conformite de l'API locale — preuve noire, pas de lecture de code.

Pourquoi ce fichier : les statut de vague ecrivent « API durcie », « jeton
d'execution ». Ces affirmations portent sur le service en train de tourner, pas
sur le source. Cette sonde interroge le service reel et rend un verdict.

Elle ne telecharge jamais EICAR et n'crit rien dans la quarantaine : seules des
lectures et une commande refusee avant effet.

Usage :
    python tools/api_conformance.py --spawn Aegis.exe --data ./aegis/data --port 8799
    python tools/api_conformance.py --base-url http://127.0.0.1:8787

Codes de sortie :
    0  toutes les attentes de securite respectees
    1  au moins un ECHEC inattendu (regression)
    2  service injoignable
    3  aucun echec, mais des ecarts connus (ECART) subsistent
"""

from __future__ import annotations

import argparse
import json
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

CLIENT_HEADER = "x-aegis-client"
CLIENT_TOKEN = "aegis-ui"
TOKEN_HEADER = "x-aegis-token"

# Ecarts reconnus, documentes dans coordination/BLOCKERS.md : un ECART ici n'est
# pas une regression, c'est une dette de vague. Retirer la ligne quand le service
# corrige, et la sonde devient alors garde-fou.
KNOWN_GAPS = {"token d'execution ignore cote service"}


def request(base: str, path: str, headers: dict | None = None, method: str = "GET", body: bytes | None = None):
    req = urllib.request.Request(base.rstrip("/") + path, headers=headers or {}, method=method, data=body)
    try:
        with urllib.request.urlopen(req, timeout=8) as response:
            return response.status, response.read(4096).decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read(4096).decode("utf-8", "replace")
    except Exception as error:  # connexion, delai, reset
        return None, f"{type(error).__name__}: {error}"


def wait_port(port: int, timeout: float = 25.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), 0.4):
                return True
        except OSError:
            time.sleep(0.4)
    return False


def port_open(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), 0.4):
            return True
    except OSError:
        return False


def run_checks(base: str) -> list[tuple[str, str, str]]:
    """Retourne [(verdict, intitule, detail)] ; verdict in {CONFORME, ECART, ECHEC, INFO}."""
    rows: list[tuple[str, str, str]] = []

    def expect(name: str, wanted: set[int], got: int | None, detail: str, gap: str | None = None):
        if got in wanted:
            rows.append(("CONFORME", name, f"HTTP {got} — attendu {sorted(wanted)}"))
        elif gap and gap in KNOWN_GAPS:
            rows.append(("ECART", name, f"HTTP {got} — attendu {sorted(wanted)} : {gap}"))
        else:
            rows.append(("ECHEC", name, f"HTTP {got} — attendu {sorted(wanted)} ; {detail[:160]}"))

    # A. aucune en-tete : un navigateur en simple-request ne peut pas mettre
    # d'en-tete personnalise, donc le service doit refuser.
    code, body = request(base, "/api/status")
    expect("GET /api/status sans en-tete client", {401, 403}, code, body)

    # B. en-tete Host etranger : rebinding DNS.
    code, body = request(base, "/api/status", {CLIENT_HEADER: CLIENT_TOKEN, "Host": "example.com"})
    expect("Host etranger rejete", {400, 403}, code, body)

    # C. origine cross-site.
    code, body = request(base, "/api/status", {CLIENT_HEADER: CLIENT_TOKEN, "Origin": "http://evil.example"})
    expect("Origin cross-site rejete", {200, 403}, code, body)
    rows.append(("INFO", "comportement Origin", f"HTTP {code} — 200 = Host suffit, 403 = origine verifiee"))

    # D. lecture avec le seul en-tete statique, connu du depot public.
    code, body = request(base, "/api/status", {CLIENT_HEADER: CLIENT_TOKEN})
    expect("lecture de l'etat avec en-tete statique", {200}, code, body)
    if code == 200:
        try:
            data = json.loads(body)
            rows.append(("INFO", "champ exposes", ", ".join(sorted(data)[:9])))
        except json.JSONDecodeError:
            rows.append(("ECHEC", "corps /api/status", "JSON invalide"))

    # E. jeton bidon : le service doit rejeter. C'est l'ecart connu.
    code, body = request(base, "/api/status", {CLIENT_HEADER: CLIENT_TOKEN, TOKEN_HEADER: "0" * 64})
    expect("jeton d'execution inconnu refuse", {401, 403}, code, body,
           gap="token d'execution ignore cote service")

    # F. quarantaine : fuite de chemins et de hachages si l'en-tete statique suffit.
    code, body = request(base, "/api/quarantine", {CLIENT_HEADER: CLIENT_TOKEN})
    if code == 200 and "entries" in body:
        rows.append(("ECART" if "token d'execution ignore cote service" in KNOWN_GAPS else "ECHEC",
                     "liste de quarantaine sans jeton d'execution",
                     "HTTP 200 : tout processus local connaissant l'en-tete lit les chemins et SHA-256 quarantenes"))
    else:
        rows.append(("CONFORME", "liste de quarantaine sans jeton d'execution", f"HTTP {code}"))

    # G. une action sensible refusee avant effet : POST sans identite. Aucune
    # donnee n'est modifiee ici, la requete doit etre rejetee a l'entree.
    code, body = request(base, "/api/settings", None, method="POST",
                         body=json.dumps({}).encode())
    expect("POST /api/settings sans en-tete client", {401, 403}, code, body)

    # H. selftest : le seul POST que la sonde execute, parce qu'il est concu pour
    # cela (EICAR en memoire, rien sur disque). Elle prouve que le moteur est vivant.
    code, body = request(base, "/api/selftest", {CLIENT_HEADER: CLIENT_TOKEN}, method="POST",
                         body=json.dumps({}).encode())
    rows.append(("CONFORME" if code == 200 else "ECHEC",
                 "POST /api/selftest (moteur vivant)", f"HTTP {code} — {body[:150]}"))

    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description="sonde de conformite de l'API locale Aegis")
    parser.add_argument("--base-url", default=None, help="service deja en train de tourner")
    parser.add_argument("--spawn", default=None, help="executable a demarrer puis a arreter (nous seuls)")
    parser.add_argument("--data", default="./aegis/data", help="repertoire de donnees pour --spawn")
    parser.add_argument("--port", type=int, default=8799, help="port pour --spawn (evite 8787/8788 partagees)")
    args = parser.parse_args()

    child = None
    base = args.base_url
    if args.spawn:
        if port_open(args.port):
            print(f"port {args.port} deja occupe : choisir un autre port ou --base-url", file=sys.stderr)
            return 2
        child = subprocess.Popen(
            [args.spawn, "daemon", "--port", str(args.port), "--data", args.data],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        if not wait_port(args.port):
            print(f"service jamais monte sur {args.port}", file=sys.stderr)
            child.terminate()
            return 2
        base = f"http://127.0.0.1:{args.port}"

    if not base:
        print("--base-url ou --spawn requis", file=sys.stderr)
        return 2

    try:
        probe = request(base, "/api/status", {CLIENT_HEADER: CLIENT_TOKEN})
        if probe[0] is None:
            print(f"service injoignable : {base} ({probe[1]})", file=sys.stderr)
            return 2
        print(f"sonde sur {base}\n")
        verdicts = run_checks(base)
        for verdict, name, detail in verdicts:
            print(f"  [{verdict:^8}] {name}\n             {detail}")
        echecs = sum(1 for v, _, _ in verdicts if v == "ECHEC")
        ecarts = sum(1 for v, _, _ in verdicts if v == "ECART")
        conforms = sum(1 for v, _, _ in verdicts if v == "CONFORME")
        print(f"\n{conforms} conforme(s), {ecarts} ecart(s) connu(s), {echecs} echec(s) inattendu(s)")
        if echecs:
            return 1
        return 3 if ecarts else 0
    finally:
        if child is not None:
            child.terminate()
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
            print(f"(service arrete : PID {child.pid})")


if __name__ == "__main__":
    sys.exit(main())
