"""
Sonde multi-chemins de tous les FortiGate du parc.
N'affiche jamais le mot de passe. Usage :
  python scripts/probe_all_fortigates.py
"""
from __future__ import annotations

import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, ".")

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from config.loader import get_all_devices
from naica.collect.fortigate_api import get_credentials, FortiGateClient, FortiGateError

TARGETS: List[Tuple[str, int]] = [
    ("https", 11443),
    ("https", 443),
    ("https", 8443),
    ("http", 11443),
    ("http", 443),
    ("http", 80),
]


def tcp_check(host: str, port: int, timeout: float = 3.0) -> Tuple[bool, str]:
    try:
        t0 = time.time()
        with socket.create_connection((host, port), timeout=timeout):
            return True, f"open {round((time.time() - t0) * 1000)}ms"
    except Exception as e:
        return False, type(e).__name__ + ": " + str(e)[:80]


def try_login(host: str, scheme: str, port: int, user: str, password: str, timeout: int = 6) -> Dict[str, Any]:
    base = f"{scheme}://{host}:{port}"
    s = requests.Session()
    s.verify = False
    out: Dict[str, Any] = {"base": base, "ok": False, "detail": ""}
    try:
        r = s.post(
            f"{base}/logincheck",
            data={"username": user, "secretkey": password},
            timeout=timeout,
        )
        out["http"] = r.status_code
        cookies = [(c.name, (c.value or "")[:12] + "…") for c in s.cookies]
        csrf = None
        for c in s.cookies:
            n = (c.name or "").lower()
            if n == "ccsrftoken" or n.startswith("ccsrftoken_"):
                csrf = True
                break
        aps = any((c.name or "").upper().startswith("APSCOOKIE") for c in s.cookies)
        if csrf or aps:
            out["ok"] = True
            out["detail"] = f"LOGIN OK csrf={bool(csrf)} aps={aps} cookies={len(list(s.cookies))}"
            # mini health
            try:
                h = s.get(f"{base}/api/v2/monitor/system/status", timeout=timeout)
                out["status_api"] = h.status_code
            except Exception as e:
                out["status_api"] = str(e)[:60]
            try:
                for path in (
                    "/api/v2/monitor/virtual-wan/health-check",
                    "/api/v2/monitor/system/sdwan/health-check",
                ):
                    hr = s.get(f"{base}{path}", timeout=timeout)
                    if hr.status_code == 200:
                        out["sdwan"] = path
                        break
                    out.setdefault("sdwan_try", []).append(f"{path}:{hr.status_code}")
            except Exception as e:
                out["sdwan"] = f"err {e}"[:60]
        else:
            body = (r.text or "")[:80].replace("\n", " ")
            out["detail"] = f"auth refusee status={r.status_code} body={body!r} cookies={cookies}"
    except Exception as e:
        out["detail"] = f"{type(e).__name__}: {e}"[:120]
    return out


def try_token(host: str, scheme: str, port: int, token: str, timeout: int = 6) -> Dict[str, Any]:
    base = f"{scheme}://{host}:{port}"
    out: Dict[str, Any] = {"base": base, "ok": False, "detail": ""}
    try:
        r = requests.get(
            f"{base}/api/v2/monitor/system/status",
            headers={"Authorization": f"Bearer {token}"},
            verify=False,
            timeout=timeout,
        )
        out["http"] = r.status_code
        out["ok"] = r.status_code == 200
        out["detail"] = f"token status={r.status_code}"
    except Exception as e:
        out["detail"] = f"{type(e).__name__}: {e}"[:120]
    return out


def probe_one(d: Dict[str, Any], creds: Dict[str, str]) -> Dict[str, Any]:
    host = d["ip"]
    site = d.get("site") or "?"
    hostname = d.get("hostname") or "?"
    result: Dict[str, Any] = {
        "site": site,
        "hostname": hostname,
        "ip": host,
        "tcp": {},
        "login_ok": [],
        "login_fail": [],
        "client_ok": False,
        "client_err": None,
        "sdwan_links": 0,
    }

    # 1) TCP scan ports utiles
    for scheme, port in TARGETS:
        key = f"{scheme}/{port}"
        if f"tcp/{port}" not in result["tcp"]:
            ok, msg = tcp_check(host, port, timeout=2.5)
            result["tcp"][f"tcp/{port}"] = msg if ok else f"FAIL {msg}"

    # 2) Login password sur ports TCP ouverts + 11443 toujours
    ports_open = []
    for p in (11443, 443, 8443, 80):
        msg = result["tcp"].get(f"tcp/{p}", "")
        if msg.startswith("open") or p == 11443:
            ports_open.append(p)

    user = creds.get("username") or "admin"
    password = creds.get("password") or ""
    token = creds.get("token") or ""

    tried = set()
    for scheme, port in TARGETS:
        if port not in ports_open and port != 11443:
            continue
        key = (scheme, port)
        if key in tried:
            continue
        tried.add(key)
        # skip http on ports known https-only if tcp closed — still try 11443
        r = try_login(host, scheme, port, user, password, timeout=5)
        if r["ok"]:
            result["login_ok"].append(r)
        else:
            result["login_fail"].append({"base": r["base"], "detail": r["detail"]})

    if token:
        for scheme, port in (("https", 11443), ("https", 443)):
            r = try_token(host, scheme, port, token, timeout=5)
            if r["ok"]:
                result["login_ok"].append({**r, "via": "token"})
            else:
                result["login_fail"].append({"base": r["base"], "detail": r["detail"], "via": "token"})

    # 3) Client NAICA officiel
    try:
        client = FortiGateClient(host, creds, read_only=True)
        client.login()
        snap = client.fetch_wan_snapshot()
        client.logout()
        result["client_ok"] = True
        result["sdwan_links"] = len(snap.get("sdwan_links") or [])
        result["wan_uplinks"] = len(snap.get("wan_uplinks") or [])
        result["snap_errors"] = snap.get("errors") or []
        ops = [x.get("operator") for x in (snap.get("sdwan_links") or []) if x.get("operator")]
        result["operators"] = ops
    except Exception as e:
        result["client_err"] = str(e)[:160]

    return result


def main() -> int:
    creds = get_credentials()
    has_pass = bool(creds.get("password"))
    has_token = bool(creds.get("token"))
    print(f"Creds: user={creds.get('username')!r} password={'YES' if has_pass else 'NO'} token={'YES' if has_token else 'NO'}")
    print(f"Default port/scheme from settings: {creds.get('port')}/{creds.get('scheme')}")

    fws = [d for d in get_all_devices() if (d.get("role") or "") == "firewall" and d.get("ip")]
    fws.sort(key=lambda d: (d.get("site") or "", d.get("hostname") or ""))
    print(f"Firewalls: {len(fws)}\n")

    results = []
    # parallèle pour gagner du temps
    with ThreadPoolExecutor(max_workers=min(7, max(1, len(fws)))) as ex:
        futs = {ex.submit(probe_one, d, creds): d for d in fws}
        for fut in as_completed(futs):
            r = fut.result()
            results.append(r)
            status = "OK" if r["client_ok"] or r["login_ok"] else "FAIL"
            print(f"=== {r['site']} · {r['hostname']} · {r['ip']} → {status}")
            for k, v in sorted(r["tcp"].items()):
                print(f"  {k}: {v}")
            if r["login_ok"]:
                for x in r["login_ok"]:
                    print(f"  LOGIN+: {x.get('base')} {x.get('detail')} sdwan={x.get('sdwan')}")
            else:
                for x in r["login_fail"][:3]:
                    print(f"  LOGIN-: {x.get('base')} {x.get('detail')}")
            if r["client_ok"]:
                print(f"  CLIENT NAICA: OK sdwan_links={r['sdwan_links']} uplinks={r.get('wan_uplinks')} ops={r.get('operators')}")
                if r.get("snap_errors"):
                    print(f"  snap_errors: {r['snap_errors']}")
            else:
                print(f"  CLIENT NAICA: FAIL {r.get('client_err')}")
            print()

    ok = [r for r in results if r["client_ok"] or r["login_ok"]]
    fail = [r for r in results if not (r["client_ok"] or r["login_ok"])]
    print("——— RÉSUMÉ ———")
    print(f"Joignables (auth OK): {len(ok)}/{len(results)}")
    for r in sorted(ok, key=lambda x: x["site"]):
        print(f"  + {r['site']:12} {r['hostname']:16} {r['ip']}")
    print(f"Injoignables: {len(fail)}/{len(results)}")
    for r in sorted(fail, key=lambda x: x["site"]):
        print(f"  - {r['site']:12} {r['hostname']:16} {r['ip']}  tcp11443={r['tcp'].get('tcp/11443')}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
