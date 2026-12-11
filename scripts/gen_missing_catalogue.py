#!/usr/bin/env python3
"""Scaffold findings_catalogue.json entries for any catalogue_id that trawler.py
emits via add_finding(catalogue_id=...) but that the curated catalogue does not
yet document.

The catalogue is a CURATED reference library (schema under key "findings"), NOT
generated from code, so this only ADDS missing ids — it never rewrites a curated
entry. Handles literal catalogue_ids and the one dynamic family
f"TRW-{p.upper()}-001" over the IPP/MQTT/AMQP protocol loop. Fields the
add_finding call carries (title, risk, description, impact, remediation) are
copied in (f-strings reduced to readable templates); richer compliance mappings
are left empty for later curation.

  python3 scripts/gen_missing_catalogue.py          # add missing entries
  python3 scripts/gen_missing_catalogue.py --check   # exit 1 if any id is missing
"""
import ast, json, sys, os

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CAT = os.path.join(REPO, "findings_catalogue.json")
SRC = os.path.join(REPO, "trawler.py")
TRW_PROTOS = ("ipp", "mqtt", "amqp")  # the f"TRW-{p.upper()}-001" loop

SCHEMA_KEYS = ["id", "title", "aliases", "source_tools", "risk", "description", "impact",
    "cwe", "cve_examples", "cvss_v3_base", "cvss_vector", "nessus_plugin_ids", "qualys_qids",
    "owasp_web", "owasp_api", "nist_csf2", "nist_800_53", "nist_800_171", "pci_dss_4",
    "iso_27001", "iso_27002", "soc2", "hitrust", "gdpr", "mitre_attack", "searchsploit_terms",
    "metasploit_modules", "kev", "remediation_brief", "remediation_component",
    "remediation_category", "remediation_effort", "validation_tools"]


def _lit(node, subs=None):
    """Literal from an AST node. subs maps a loop var name -> concrete value, used
    to render f"...{p.upper()}..." style templates for the protocol family."""
    subs = subs or {}
    if node is None:
        return None
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.JoinedStr):
        parts = []
        for v in node.values:
            if isinstance(v, ast.Constant):
                parts.append(str(v.value))
            elif isinstance(v, ast.FormattedValue):
                parts.append(_fmt(v.value, subs))
            else:
                parts.append("{…}")
        return "".join(parts)
    if isinstance(node, (ast.List, ast.Tuple)):
        return [_lit(e, subs) for e in node.elts]
    return None


def _fmt(expr, subs):
    # {p} or {p.upper()} where p is a substituted loop var
    base = None
    if isinstance(expr, ast.Name):
        base = expr.id
    elif isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) \
            and isinstance(expr.func.value, ast.Name):
        base = expr.func.value.id
        if base in subs:
            val = subs[base]
            return val.upper() if expr.func.attr == "upper" else val
    if base in subs:
        return subs[base]
    return "{…}"


def extract_calls():
    tree = ast.parse(open(SRC, encoding="utf-8").read(), filename=SRC)
    out = {}
    for n in ast.walk(tree):
        if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                and n.func.attr == "add_finding"):
            continue
        kw = {k.arg: k.value for k in n.keywords if k.arg}
        cid_node = kw.get("catalogue_id")
        if cid_node is None:
            continue
        # literal id
        if isinstance(cid_node, ast.Constant) and isinstance(cid_node.value, str):
            out.setdefault(cid_node.value, _fields(kw))
        # dynamic TRW-{p.upper()}-001 family -> expand over the protocol loop
        elif isinstance(cid_node, ast.JoinedStr):
            raw = _lit(cid_node)  # e.g. "TRW-{…}-001"
            if raw and raw.startswith("TRW-") and raw.endswith("-001"):
                for p in TRW_PROTOS:
                    out.setdefault(f"TRW-{p.upper()}-001", _fields(kw, subs={"p": p}))
    return out


def _fields(kw, subs=None):
    return {
        "title": _lit(kw.get("title"), subs),
        "risk": _lit(kw.get("risk"), subs),
        "description": _lit(kw.get("description"), subs),
        "impact": _lit(kw.get("impact"), subs),
        "remediation": _lit(kw.get("remediation"), subs),
    }


def build_entry(cid, d):
    return {
        "id": cid,
        "title": d.get("title") or cid,
        "aliases": [],
        "source_tools": ["trawler"],
        "risk": (d.get("risk") or "INFO").upper(),
        "description": d.get("description") or (d.get("title") or ""),
        "impact": d.get("impact") or d.get("description") or (d.get("title") or ""),
        "cwe": [], "cve_examples": [], "cvss_v3_base": None, "cvss_vector": "",
        "nessus_plugin_ids": [], "qualys_qids": [], "owasp_web": "", "owasp_api": "",
        "nist_csf2": [], "nist_800_53": [], "nist_800_171": [], "pci_dss_4": [],
        "iso_27001": [], "iso_27002": [], "soc2": [], "hitrust": [], "gdpr": [],
        "mitre_attack": [], "searchsploit_terms": [], "metasploit_modules": [], "kev": False,
        "remediation_brief": d.get("remediation") or "",
        "remediation_component": "", "remediation_category": "", "remediation_effort": "",
        "validation_tools": ["trawler"],
    }


def main():
    check = "--check" in sys.argv
    doc = json.load(open(CAT))
    key = "findings" if "findings" in doc else "entries"
    cat = doc[key]
    have = {e["id"] for e in cat}
    calls = extract_calls()
    missing = sorted(set(calls) - have)
    if check:
        if missing:
            print("MISSING catalogue entries for emitted ids:", missing)
            sys.exit(1)
        print(f"OK — all {len(calls)} emitted catalogue_ids present in the catalogue")
        return
    if not missing:
        print("nothing to add")
        return
    for cid in missing:
        cat.append(build_entry(cid, calls[cid]))
    cat.sort(key=lambda e: e["id"])
    doc[key] = cat
    json.dump(doc, open(CAT, "w"), indent=2)
    open(CAT, "a").write("\n")
    print(f"added {len(missing)} entries: {missing}")
    print(f"catalogue now {len(cat)} entries")


if __name__ == "__main__":
    main()
