"""
Identité d'actif Cisco — parseurs `show version / inventory / module / switch / license summary` et assemblage
d'une AssetIdentity à preuves séparées.

Règles :
  - PID exact lu dans `show inventory`            -> confirmed
  - modèle lu dans `show version`                 -> inferred (c'est un libellé de plateforme, parfois tronqué)
  - modèle saisi dans l'inventaire                -> declared
  - rien / plateforme ambiguë                      -> unknown
  - une famille de produit n'est jamais promue en PID exact ; une famille déduite d'un PID suit l'état du PID.
  - l'âge matériel n'est jamais dérivé de la version logicielle (aucun champ « âge » ici).
  - état (nature de la preuve) et confiance (force) sont indépendants : « inferred » reste « inferred » à 0,99.
Lecture seule : ce module ne fait que parser du texte déjà collecté.
"""

import re
from typing import Any, Dict, List, Optional, Tuple

from naica.assurance.model import (
    AssetIdentity, HardwareComponent, ProductIdentity, SoftwareRelease, fact,
)

UNSUPPORTED_RX = re.compile(r"%\s*(Invalid input|Ambiguous command|Incomplete command|Unrecognized command)|"
                            r"Unknown command|command not found|Invalid command", re.I)


def command_status(text: Optional[str]) -> str:
    """ok | unsupported | empty | missing (missing = jamais tentée)."""
    if text is None:
        return "missing"
    t = text.strip()
    if not t:
        return "empty"
    if t.startswith("ERROR:") or UNSUPPORTED_RX.search(t[:400]):
        return "unsupported"
    return "ok"


# ---------------------------------------------------------------------------------------------
# Version logicielle normalisée
# ---------------------------------------------------------------------------------------------

_IOS_RE2 = re.compile(r"^(\d+)\.(\d+)\((\d+)\)([A-Za-z]*?)(\d*)([a-z]?)$")
_XE_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?\.?([A-Za-z]*?)(\d*)$")
_CODENAME = re.compile(r"^(?:[A-Za-z]+)-(?=\d)")


def normalize_version(os_family: Optional[str], raw: Optional[str]) -> Dict[str, Any]:
    """Version -> {major, minor, maint, suffix, rebuild, letter, train, canonical, comparable}.
    `comparable` = clef de tri valable UNIQUEMENT entre versions de même `train`.
    Retourne {} si la forme n'est pas reconnue (jamais une valeur devinée)."""
    if not raw:
        return {}
    v = _CODENAME.sub("", raw.strip().rstrip(","))
    m = _IOS_RE2.match(v)
    if m and os_family in ("ios", None):
        major, minor, maint, suffix, rebuild, letter = m.groups()
        # (15.2(7)E4a) : suffix=E rebuild=4 letter=a ; (12.2(55)SE7) : suffix=SE rebuild=7
        train = f"{int(major)}.{int(minor)}{suffix}"
        return {"family": os_family or "unknown", "major": int(major), "minor": int(minor), "maint": int(maint), "suffix": suffix,
                "rebuild": int(rebuild) if rebuild else 0, "letter": letter or "", "train": train,
                "canonical": f"{int(major)}.{int(minor)}({int(maint)}){suffix}{rebuild}{letter}",
                "comparable": (int(maint), int(rebuild) if rebuild else 0, letter or "")}
    m = _XE_RE.match(v)
    if m and os_family == "iosxe":
        major, minor, maint, sub, suffix, rebuild = m.groups()
        major_i = int(major)
        # 16.x/17.x : lettre minuscule finale = reconstruction (17.3.5b) ; 3.x : suffixe de train en majuscules (E, SG, S)
        letter = ""
        if major_i >= 16 and suffix and suffix.islower():
            letter, suffix = suffix, ""
        train = f"{major_i}.{int(minor)}" + (suffix if major_i < 16 else "")
        return {"family": "iosxe", "major": major_i, "minor": int(minor), "maint": int(maint), "suffix": suffix,
                "rebuild": int(rebuild) if rebuild else 0, "letter": letter, "train": train,
                "canonical": f"{major_i}.{int(minor)}.{int(maint)}{suffix}{rebuild}{letter}",
                "comparable": (int(maint), int(rebuild) if rebuild else 0, letter)}
    return {}


def compare_release(a: Dict[str, Any], b: Dict[str, Any]) -> Optional[int]:
    """-1 / 0 / 1 si a et b sont comparables (même famille ET même train), sinon None."""
    if not a or not b or a.get("family") in (None, "unknown") or a.get("family") != b.get("family") or a.get("train") != b.get("train"):
        return None
    ka, kb = tuple(a["comparable"]), tuple(b["comparable"])     # JSON restitue des listes
    return (ka > kb) - (ka < kb)


# ---------------------------------------------------------------------------------------------
# show version
# ---------------------------------------------------------------------------------------------

def _first(rx: str, text: str, flags: int = re.M) -> Optional[str]:
    m = re.search(rx, text, flags)
    return m.group(1).strip() if m else None


def parse_show_version_full(text: str) -> Dict[str, Any]:
    """Extraction détaillée de `show version` (IOS 12.x/15.x, IOS-XE 3.x/16.x/17.x). Rien n'est supposé : un champ
    absent reste absent."""
    out: Dict[str, Any] = {"os_family": None, "version_raw": None, "image": None, "image_family": None,
                           "model_numbers": [], "processor_model": None, "revision": None, "serials": [],
                           "members": [], "license": {}, "rommon": None, "uptime": None, "config_register": None}
    if not text or command_status(text) in ("unsupported", "empty"):
        return out
    low = text.lower()
    if "nx-os" in low or "nexus operating system" in low:
        out["os_family"] = "nxos"
    elif "adaptive security appliance" in low:
        out["os_family"] = "asa"
    elif re.search(r"ios[ -]xe", low) or re.search(r"\([A-Z0-9_]*IOSXE[A-Z0-9_\-]*\)", text):
        out["os_family"] = "iosxe"
    elif "cisco ios software" in low or "ios (tm)" in low:
        out["os_family"] = "ios"

    for line in text.splitlines():
        if "Version" in line and re.search(r"IOS|NX-OS|Adaptive Security", line) and "ROM" not in line[:6] and "Bootstrap" not in line:
            m = re.search(r"Version\s+([^\s,]+)", line)
            if m:
                out["version_raw"] = m.group(1).strip().rstrip(",")
                im = re.search(r"Software\s+\(([^)]+)\)", line)
                if im:
                    out["image_family"] = im.group(1)
                break
    img = _first(r'System image file is "([^"]+)"', text)
    out["image"] = img
    if not out["image_family"] and img:
        base = re.sub(r"^.*[:/]", "", img)
        out["image_family"] = base.split(".")[0] if base else None

    out["processor_model"] = _first(r"^[Cc]isco\s+(\S+)\s+\([^)]*\)\s+processor", text) \
        or _first(r"^[Cc]isco\s+(\S+)\s+\(revision", text)
    out["revision"] = _first(r"processor \(revision ([^)]+)\)", text) or _first(r"^[Cc]isco\s+\S+\s+\(revision ([^)]+)\)", text)
    out["model_numbers"] = [m.strip() for m in re.findall(r"^\s*Model [Nn]umber\s*:\s*(\S+)", text, re.M)]
    out["serials"] = [s for s in re.findall(r"^\s*System [Ss]erial [Nn]umber\s*:\s*(\S+)", text, re.M)]
    pb = _first(r"Processor board ID\s+(\S+)", text)
    if pb and pb not in out["serials"]:
        out["serials"].append(pb)

    # table de pile : avec ou sans colonne « Serial No. »
    members: List[Dict[str, Any]] = []
    with_serial = re.search(r"Switch\s+Ports\s+Model\s+Serial No\.", text)
    if with_serial:
        rx = re.compile(r"^\s*(\*)?\s*(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4})\s+(\S+)\s+(\S+)")
        for line in text.splitlines():
            m = rx.match(line)
            if m:
                members.append({"member": int(m.group(2)), "ports": int(m.group(3)), "model": m.group(4), "serial": m.group(5),
                                "mac": m.group(6), "hw_version": m.group(7), "sw_version": m.group(8), "current": bool(m.group(1))})
    elif re.search(r"^Switch\s+Ports\s+Model\s+SW Version", text, re.M):
        rx = re.compile(r"^\s*(\*)?\s*(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s*$")
        for line in text.splitlines():
            m = rx.match(line)
            if m:
                members.append({"member": int(m.group(2)), "ports": int(m.group(3)), "model": m.group(4), "serial": None,
                                "sw_version": m.group(5), "image": m.group(6), "current": bool(m.group(1))})
    out["members"] = members

    lic: Dict[str, Any] = {}
    for key, rx in (("level", r"^\s*License Level:\s*(.+)$"), ("type", r"^\s*License Type:\s*(.+)$"),
                    ("next_reload_level", r"^\s*Next reload license Level:\s*(.+)$"),
                    ("next_reload_type", r"^\s*Next reload license Type:\s*(.+)$")):
        v = _first(rx, text)
        if v:
            lic[key] = v.strip()
    out["license"] = lic
    rom = _first(r"^ROM:\s*(.+)$", text) or _first(r"System Bootstrap, Version\s+([^,\s]+)", text)
    out["rommon"] = rom
    out["bootldr"] = _first(r"^BOOTLDR:\s*(.+)$", text)
    out["uptime"] = _first(r"uptime is\s+(.+)$", text)
    out["config_register"] = _first(r"Configuration register is\s+(\S+)", text)
    return out


# ---------------------------------------------------------------------------------------------
# show inventory
# ---------------------------------------------------------------------------------------------

_NAME_RX = re.compile(r'NAME:\s*"([^"]*)"\s*,\s*DESCR:\s*"([^"]*)"', re.I)
_PID_RX = re.compile(r"PID:\s*([^,\n]*?)\s*,\s*VID:\s*([^,\n]*?)\s*,\s*SN:\s*([^\s,]*)", re.I)
_PID_ONLY_RX = re.compile(r"PID:\s*([^,\n]*)", re.I)

_SFP_PID = re.compile(r"^(SFP|GLC|QSFP|XFP|X2|CFP|CVR|GBIC|DWDM|CWDM|WS-G5|FET|SFP\+)", re.I)


def _classify_component(name: str, descr: str, pid: str) -> Tuple[str, Optional[int]]:
    n = name.strip()
    nl = n.lower()
    dl = (descr or "").lower()
    member = None
    m = re.match(r"^(?:switch\s+)?(\d+)\b", nl)
    if m:
        member = int(m.group(1))
    if re.search(r"power supply|\bpsu?\b|\bps\d|\bpower\b", nl) or "power supply" in dl:
        return "power_supply", member
    if "fan" in nl or "fan tray" in dl:
        return "fan", member
    if re.search(r"stack\b", nl) and not re.match(r"^switch\s+\d+$", nl):
        return "stack", member
    if _SFP_PID.match(pid or "") or re.search(r"(gigabit|ethernet)\s*\d+/\d+", nl) and re.search(r"sfp|transceiver|qsfp|xfp|gbic", dl):
        return "transceiver", member
    if re.fullmatch(r"(switch\s+)?\d+", nl) or nl in ("chassis", "chassis 1") or re.match(r"^chassis\b", nl):
        return "chassis", member
    if re.search(r"module|slot|supervisor|line ?card|linecard|nm-|wic|hwic|vwic|sm-|netmod|engine|\bsup\b|fabric|^\d+/\d+$", nl + " " + dl) \
            or re.match(r"^(module|slot)\b", nl):
        return "module", member
    return "other", member


def parse_inventory(text: str) -> List[HardwareComponent]:
    """`show inventory` -> composants. Tolérant : blocs sans PID/SN ignorés ou partiels (PID vide -> None)."""
    if not text or command_status(text) in ("unsupported", "empty"):
        return []
    comps: List[HardwareComponent] = []
    cur: Optional[Dict[str, str]] = None

    def flush():
        nonlocal cur
        if cur and (cur.get("pid") or cur.get("serial")):
            kind, member = _classify_component(cur["name"], cur.get("descr", ""), cur.get("pid") or "")
            comps.append(HardwareComponent(name=cur["name"], kind=kind, pid=cur.get("pid") or None, serial=cur.get("serial") or None,
                                           vid=cur.get("vid") or None, description=cur.get("descr") or None, member=member))
        cur = None

    for raw in text.replace("\r", "").splitlines():
        nm = _NAME_RX.search(raw)
        if nm:
            flush()
            cur = {"name": nm.group(1), "descr": nm.group(2)}
            # certains IOS mettent tout sur une ligne
            pm = _PID_RX.search(raw)
            if pm:
                cur.update(pid=pm.group(1).strip(), vid=pm.group(2).strip(), serial=pm.group(3).strip())
                flush()
            continue
        if cur is not None:
            pm = _PID_RX.search(raw)
            if pm:
                cur.update(pid=pm.group(1).strip(), vid=pm.group(2).strip(), serial=pm.group(3).strip())
                flush()
                continue
            po = _PID_ONLY_RX.search(raw)
            if po:                                  # ligne PID incomplète (inventaire tronqué) : on garde ce qui est lisible
                cur["pid"] = po.group(1).strip().rstrip(",").strip()
                sm = re.search(r"SN:\s*(\S+)", raw)
                if sm:
                    cur["serial"] = sm.group(1)
                flush()
    flush()
    return comps


def chassis_components(comps: List[HardwareComponent]) -> List[HardwareComponent]:
    """Châssis/membres : lignes `chassis` ; à défaut la ligne `stack` (une pile ne se compte qu'une fois)."""
    ch = [c for c in comps if c.kind == "chassis" and c.pid]
    if ch:
        return ch
    return [c for c in comps if c.kind == "stack" and c.pid][:1]


# ---------------------------------------------------------------------------------------------
# show module / show switch / show license summary
# ---------------------------------------------------------------------------------------------

def parse_show_module(text: str) -> Dict[str, Any]:
    out = {"supported": True, "chassis_type": None, "modules": []}
    st = command_status(text)
    if st in ("unsupported", "missing"):
        out["supported"] = False
        return out
    if st == "empty":
        return out
    out["chassis_type"] = _first(r"^\s*Chassis Type\s*:\s*(\S+)", text)
    rx = re.compile(r"^\s*(\d+)\s+(\d+)\s+(.+?)\s{2,}(\S+)\s+([A-Z0-9]{8,})\s*$")
    for line in text.splitlines():
        m = rx.match(line)
        if m:
            out["modules"].append({"slot": int(m.group(1)), "ports": int(m.group(2)), "card_type": m.group(3).strip(),
                                   "model": m.group(4), "serial": m.group(5)})
    return out


def parse_show_switch(text: str) -> Dict[str, Any]:
    out = {"supported": True, "members": []}
    st = command_status(text)
    if st in ("unsupported", "missing"):
        out["supported"] = False
        return out
    rx = re.compile(r"^\s*(\*)?\s*(\d+)\s+(Master|Member|Active|Standby|Slave|Active-Slave)\s+([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4})\s+(\d+)\s+(\S+)\s+(.+?)\s*$", re.I)
    for line in text.splitlines():
        m = rx.match(line)
        if m:
            out["members"].append({"member": int(m.group(2)), "role": m.group(3).lower(), "mac": m.group(4).lower(),
                                   "priority": int(m.group(5)), "hw_version": m.group(6), "state": m.group(7).lower(),
                                   "current": bool(m.group(1))})
    return out


def parse_license_summary(text: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {"supported": True, "smart": {}, "entries": []}
    st = command_status(text)
    if st in ("unsupported", "missing"):
        out["supported"] = False
        return out
    if st == "empty":
        return out
    for key, rx in (("status", r"^\s*Status:\s*(ENABLED|DISABLED)"), ("registration", r"Registration:\s*\n\s*Status:\s*(\S+)"),
                    ("authorization", r"License Authorization:\s*\n\s*Status:\s*(.+)")):
        v = _first(rx, text, re.M | re.I)
        if v:
            out["smart"][key] = v
    rx = re.compile(r"^\s*(\S.*?)\s{2,}\((.+?)\)\s+(\d+)\s+(IN USE|NOT IN USE|EVAL.*?)\s*$", re.I)
    for line in text.splitlines():
        m = rx.match(line)
        if m:
            out["entries"].append({"license": m.group(1).strip(), "tag": m.group(2), "count": int(m.group(3)), "status": m.group(4).strip()})
    return out


# ---------------------------------------------------------------------------------------------
# Familles de produit (déduites d'un PID, jamais l'inverse)
# ---------------------------------------------------------------------------------------------

_FAMILY_RULES: List[Tuple[str, str]] = [
    (r"^(WS-)?C9200", "Catalyst 9200"), (r"^(WS-)?C9300", "Catalyst 9300"), (r"^(WS-)?C94\d\d|^C9400", "Catalyst 9400"),
    (r"^(WS-)?C9500", "Catalyst 9500"), (r"^(WS-)?C9600", "Catalyst 9600"), (r"^C98\d\d|^C9800", "Catalyst 9800"),
    (r"^WS-C3850", "Catalyst 3850"), (r"^WS-C3650", "Catalyst 3650"),
    (r"^WS-C3750X", "Catalyst 3750-X"), (r"^WS-C3750", "Catalyst 3750"),
    (r"^WS-C3560X", "Catalyst 3560-X"), (r"^WS-C3560", "Catalyst 3560"),
    (r"^WS-C2960XR?|^C2960XR?", "Catalyst 2960-X"), (r"^WS-C2960S", "Catalyst 2960-S"),
    (r"^WS-C2960C|^C2960C", "Catalyst 2960-C"), (r"^WS-C2960", "Catalyst 2960"), (r"^WS-C29\d\d", "Catalyst 2900/2950/2970"),
    (r"^WS-C4500X", "Catalyst 4500-X"), (r"^WS-C45\d\d", "Catalyst 4500"), (r"^WS-C65\d\d|^C6807", "Catalyst 6500/6800"),
    (r"^C1000", "Catalyst 1000"), (r"^C8[23]\d\d|^C8500", "Catalyst 8000"),
    (r"^ISR4\d\d\d", "ISR 4000"), (r"^CISCO(19|29|39)\d\d", "ISR G2"), (r"^CISCO8\d\d|^C8\d\d", "ISR 800"),
    (r"^ASR1\d\d\d", "ASR 1000"), (r"^IE-?\d", "Industrial Ethernet"), (r"^AIR-", "Aironet"),
    (r"^N[2-9]K-|^N9K", "Nexus"), (r"^ASA55", "ASA 5500"),
]


def family_from_pid(pid: Optional[str]) -> Optional[str]:
    if not pid:
        return None
    p = pid.strip().upper().rstrip("=")
    for rx, fam in _FAMILY_RULES:
        if re.search(rx, p):
            return fam
    return None


_IMAGE_FAMILY_HINTS: List[Tuple[str, str]] = [
    (r"C2960X", "Catalyst 2960-X"), (r"C2960S", "Catalyst 2960-S"), (r"C2960C", "Catalyst 2960-C"), (r"C2960", "Catalyst 2960"),
    (r"C3750E|C3750X", "Catalyst 3750-X"), (r"C3750", "Catalyst 3750"), (r"C3560E|C3560X", "Catalyst 3560-X"), (r"C3560", "Catalyst 3560"),
    (r"CAT9K", "Catalyst 9000 (plateforme CAT9K)"), (r"CAT3K", "Catalyst 3850/3650 (plateforme CAT3K)"),
    (r"CAT4500|CAT4K|CAT4500E", "Catalyst 4500"), (r"S72033|S3223|CAT6000", "Catalyst 6500"),
    (r"ISR4\w*|ISRV", "ISR 4000"), (r"C1900|C2900|C3900", "ISR G2"),
]


def pid_base(pid: Optional[str]) -> str:
    return re.sub(r"[=\s]+$", "", (pid or "").upper())


def pids_compatible(a: Optional[str], b: Optional[str]) -> bool:
    """Deux PID sont compatibles si l'un est le préfixe de l'autre (WS-C3750X-48 / WS-C3750X-48P-S)."""
    a, b = pid_base(a), pid_base(b)
    if not a or not b:
        return True
    return a == b or a.startswith(b) or b.startswith(a)


# ---------------------------------------------------------------------------------------------
# Assemblage
# ---------------------------------------------------------------------------------------------

def _form_factor(chassis: List[HardwareComponent], members: List[Dict[str, Any]], module_info: Dict[str, Any]) -> str:
    if len(chassis) > 1 or len(members) > 1:
        return "stack"
    if module_info.get("modules") or module_info.get("chassis_type"):
        return "modular"
    if chassis or members:
        return "fixed"
    return "unknown"


def build_asset_identity(hostname: str, outputs: Dict[str, Optional[str]], declared: Optional[Dict[str, Any]] = None,
                         observed_at: Optional[str] = None, vendor: str = "cisco") -> AssetIdentity:
    """outputs : {'show_version','show_inventory','show_module','show_switch','show_license'} (None = non tentée)."""
    declared = declared or {}
    cmds = {k: command_status(outputs.get(k)) for k in ("show_version", "show_inventory", "show_module", "show_switch", "show_license")}
    sv = parse_show_version_full(outputs.get("show_version") or "")
    comps = parse_inventory(outputs.get("show_inventory") or "")
    mod = parse_show_module(outputs.get("show_module"))
    sw = parse_show_switch(outputs.get("show_switch"))
    lic_sum = parse_license_summary(outputs.get("show_license"))
    gaps: List[str] = []
    conflicts: List[Dict[str, Any]] = []

    # --- composants
    for m in mod.get("modules", []):
        if not any(c.pid == m["model"] and c.serial == m["serial"] for c in comps):
            comps.append(HardwareComponent(name=f"Module {m['slot']}", kind="module", pid=m["model"], serial=m["serial"],
                                           description=m["card_type"], member=m["slot"], source="show_module"))
    chassis = chassis_components(comps)

    # --- PID exact
    if chassis:
        pid, serial_src = chassis[0].pid, "show_inventory"
        detail = "PID châssis lu dans `show inventory`" + (f" (pile de {len(chassis)} membres)" if len(chassis) > 1 else "")
        exact = fact(pid, "confirmed", "show_inventory", observed_at, 0.95, detail)
    elif sv["model_numbers"]:
        exact = fact(sv["model_numbers"][0], "inferred", "show_version", observed_at, 0.7,
                     "modèle lu dans `show version` (libellé de plateforme, `show inventory` absent) ; PID exact non établi")
    elif sv["processor_model"]:
        exact = fact(sv["processor_model"], "inferred", "show_version", observed_at, 0.55,
                     "plateforme lue sur la ligne « processor » de `show version` ; PID exact non établi")
    elif declared.get("model"):
        exact = fact(declared["model"], "declared", "inventory", observed_at, 0.5, "modèle saisi dans l'inventaire, non observé")
    else:
        exact = fact()

    # conflit entre sources de PID (jamais une substitution silencieuse)
    vers_models = sv["model_numbers"][:1] + ([sv["processor_model"]] if sv["processor_model"] else [])
    if chassis:
        for src, val in [("show_version", v) for v in vers_models] + ([("inventory", declared["model"])] if declared.get("model") else []):
            if not pids_compatible(chassis[0].pid, val):
                conflicts.append({"field": "pid", "confirmed": chassis[0].pid, "other": val, "other_source": src})

    model_label = fact(sv["processor_model"] or (sv["model_numbers"][0] if sv["model_numbers"] else None),
                       "inferred" if (sv["processor_model"] or sv["model_numbers"]) else "unknown", "show_version", observed_at,
                       0.6, "libellé de plateforme issu de `show version`")

    # --- famille
    fam = family_from_pid(exact["value"]) if exact["value"] else None
    if fam:
        fam_fact = fact(fam, exact["state"], exact["source"], observed_at, min(0.9, (exact["confidence"] or 0.5)),
                        "famille déduite du PID " + ("exact" if exact["state"] == "confirmed" else "(lui-même non confirmé)"))
        if exact["state"] == "confirmed":
            fam_fact["state"] = "confirmed"
    else:
        hint = None
        for rx, f in _IMAGE_FAMILY_HINTS:
            if sv["image_family"] and re.search(rx, sv["image_family"], re.I):
                hint = f
                break
        fam_fact = (fact(hint, "inferred", "show_version", observed_at, 0.45, f"famille déduite du nom d'image « {sv['image_family']} » (pas un PID)")
                    if hint else fact())

    # --- numéros de série
    serial_vals = [c.serial for c in chassis if c.serial] or sv["serials"]
    ser_state, ser_src = ("confirmed", "show_inventory") if [c for c in chassis if c.serial] else ("confirmed", "show_version")
    chassis_serial = fact(serial_vals[0] if serial_vals else None, ser_state if serial_vals else "unknown", ser_src, observed_at, 0.9)
    member_serials = [{"member": c.member, "pid": c.pid, "serial": c.serial, "state": "confirmed", "source": "show_inventory"} for c in chassis if c.serial]
    if not member_serials:
        member_serials = [{"member": m["member"], "pid": m["model"], "serial": m.get("serial"), "state": "confirmed" if m.get("serial") else "unknown",
                           "source": "show_version"} for m in sv["members"] if m.get("serial")]

    # --- pile (fusion show switch + show version + inventory)
    stack: Dict[int, Dict[str, Any]] = {}
    for c in chassis:
        if c.member is not None:
            stack[c.member] = {"member": c.member, "pid": c.pid, "serial": c.serial, "pid_state": "confirmed"}
    for m in sv["members"]:
        e = stack.setdefault(m["member"], {"member": m["member"], "pid": m["model"], "serial": m.get("serial"), "pid_state": "inferred"})
        e.setdefault("sw_version", m.get("sw_version"))
        e["ports"] = m.get("ports")
        e["hw_version"] = m.get("hw_version")
    for m in sw["members"]:
        e = stack.setdefault(m["member"], {"member": m["member"], "pid": None, "serial": None, "pid_state": "unknown"})
        e.update(role=m["role"], state=m["state"], priority=m["priority"], mac=m["mac"])
    stack_members = [stack[k] for k in sorted(stack)] if (len(stack) > 1 or sw["members"]) else []

    # --- logiciel
    os_state = "confirmed" if sv["os_family"] else "unknown"
    os_family = fact(sv["os_family"], os_state, "show_version", observed_at, 0.95 if sv["os_family"] else None,
                     "famille d'OS lue dans la bannière de `show version`")
    ver = normalize_version(sv["os_family"], sv["version_raw"])
    lic = dict(sv["license"])
    if lic_sum["supported"] and (lic_sum["entries"] or lic_sum["smart"]):
        lic["summary"] = {"entries": lic_sum["entries"][:12], "smart": lic_sum["smart"]}
    software = SoftwareRelease(
        os_family=os_family, version_raw=sv["version_raw"], version=ver, image=sv["image"], image_family=sv["image_family"],
        train=ver.get("train") if ver else None, license=lic, rommon=sv["rommon"], uptime=sv["uptime"],
        evidence={"state": "confirmed" if sv["version_raw"] else "unknown", "source": "show_version", "observed_at": observed_at,
                  "confidence": 0.95 if sv["version_raw"] else None,
                  "detail": None if ver or not sv["version_raw"] else "forme de version non reconnue : non normalisée"})

    # --- révision matérielle
    if chassis and chassis[0].vid:
        hw_rev = fact(chassis[0].vid, "confirmed", "show_inventory", observed_at, 0.9, "VID du châssis")
    elif sv["revision"]:
        hw_rev = fact(sv["revision"], "inferred", "show_version", observed_at, 0.6, "révision lue dans `show version`")
    else:
        hw_rev = fact()

    product = ProductIdentity(vendor=vendor, exact_pid=exact, product_family=fam_fact, model_label=model_label,
                              hardware_revision=hw_rev, form_factor=_form_factor(chassis, sv["members"], mod))

    # --- lacunes
    if exact["state"] == "unknown":
        gaps.append("PRODUCT_PID_UNKNOWN")
    elif exact["state"] != "confirmed":
        gaps.append("PRODUCT_PID_NOT_CONFIRMED")
    if not sv["version_raw"] or not sv["os_family"] or not ver:
        gaps.append("DEVICE_IDENTITY_INCOMPLETE")
    if not serial_vals:
        gaps.append("SERIAL_UNKNOWN")
    if cmds["show_inventory"] in ("unsupported", "empty"):
        gaps.append("INVENTORY_COMMAND_UNSUPPORTED" if cmds["show_inventory"] == "unsupported" else "INVENTORY_EMPTY")
    if conflicts:
        gaps.append("IDENTITY_CONFLICT")

    # --- état global (pire des éléments utiles) + confiance numérique indépendante
    if exact["state"] == "confirmed" and ver and sv["os_family"]:
        id_state = "confirmed"
    elif exact["state"] in ("confirmed", "inferred") or fam_fact["state"] == "inferred":
        id_state = "inferred"
    elif exact["state"] == "declared":
        id_state = "declared"
    else:
        id_state = "unknown"
    conf = round(min(1.0, 0.6 * (exact["confidence"] or 0) + 0.25 * (1.0 if ver else 0.0) + 0.15 * (1.0 if serial_vals else 0.0)), 2)

    return AssetIdentity(
        hostname=hostname, vendor=vendor, product=product, chassis_serial=chassis_serial, member_serials=member_serials,
        stack_members=stack_members, components=comps, software=software, observed_at=observed_at, commands=cmds,
        conflicts=conflicts, gaps=gaps, identity_state=id_state, identity_confidence=conf,
        declared={k: declared.get(k) for k in ("model", "serial", "ios_version", "role", "site") if declared.get(k)})
