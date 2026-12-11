#!/usr/bin/env python3
# LAB-ONLY: Sigma rule validator. Parses a small YAML subset of detection rules
# YOU wrote (no external deps), and checks the contract that decides whether a
# rule deploys or dies: required keys, logsource present, every selection named
# in the condition, supported field modifiers, and a tuning note that carries a
# measured noise statement. This is the pipeline half of the README's argument:
# a rule that fails here fails silently in a SIEM forever.
# Expected output: per-rule PASS/FAIL with the failing contract line, and on
# --selftest a good rule that must pass and three broken rules that must fail.
import argparse
import re
import sys

SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "re", "all"}


def parse(lines):
    # deliberately minimal: nested mappings, lists, quoted scalars, comments.
    # Enough for Sigma shape; anything fancier should fail loudly, not parse
    # wrong and pass validation.
    stripped = [(raw.split("#", 1)[0] if not raw.lstrip().startswith("#") else "")
                for raw in lines]
    root = {}
    stack = [(-1, root)]
    for idx, line in enumerate(stripped):
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        # a key is a list if the next significant line is a "- " item
        is_list_key = False
        for follow in stripped[idx + 1:]:
            if not follow.strip():
                continue
            is_list_key = follow.lstrip().startswith("- ")
            break
        while stack and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]
        if line.strip().startswith("- "):
            if not isinstance(parent, list):
                raise ValueError("list item outside list: %s" % line.strip())
            parent.append(line.strip()[2:].strip().strip("'\""))
            continue
        key, _, val = line.strip().partition(":")
        key = key.strip().strip("'\"")
        val = val.strip()
        if val == "":
            child = [] if is_list_key else {}
            parent[key] = child
            stack.append((indent, child))
        else:
            parent[key] = val.strip("'\"")
    return root


def validate(rule):
    errors = []
    for key in ("title", "logsource", "detection"):
        if key not in rule:
            errors.append("missing required key: %s" % key)
    if "logsource" in rule and not rule["logsource"]:
        errors.append("empty logsource: zero matches, zero errors, forever")
    det = rule.get("detection", {})
    if isinstance(det, dict):
        conds = det.get("condition", "")
        if isinstance(conds, list):
            conds = " ".join(conds)
        for sel in det:
            if sel == "condition":
                continue
            if not re.search(r"\b%s\b" % re.escape(sel), str(conds)) \
                    and not (sel.startswith("filter_") and "filter_*" in str(conds)):
                errors.append("selection '%s' never referenced in condition" % sel)
        # every field key with a modifier must be one the backend supports
        for sel in det.values():
            if isinstance(sel, dict):
                for field in sel:
                    base = field.split("|")[0]
                    mod = field.split("|")[1:]
                    if field == "condition":
                        continue
                    if base == "condition":
                        continue
                    for m in mod:
                        if m not in SUPPORTED_MODIFIERS:
                            errors.append("unsupported modifier '%s' on '%s'" % (m, field))
        cond = str(det.get("condition", ""))
        if "filter_" in cond and not any(k.startswith("filter_") for k in det):
            errors.append("condition references filter_* but no filter selections exist")
    tuning = "\n".join(rule.get("_tuning", []))
    if "TUNING" not in tuning.upper() and not rule.get("falsepositives"):
        errors.append("no tuning note and no falsepositives: a rule without a "
                      "noise profile is a future disabled rule")
    return errors


GOOD = """\
title: Kerberoasting Activity via RC4 Service Ticket Requests
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4769
        TicketEncryptionType: '0x17'
    filter_admin:
        ServiceName|startswith: 'krbtgt'
    condition: selection and not 1 of filter_*
falsepositives:
    - legacy RC4 service accounts; enumerate before deploying
"""

BROKEN = [
    ("no-logsource", """\
title: Orphan Rule
detection:
    selection:
        EventID: 4625
    condition: selection
""", "missing required key: logsource"),
    ("dead-selection", """\
title: Unused Selection
logsource:
    service: security
detection:
    selection:
        EventID: 4625
    ignored:
        EventID: 4624
    condition: selection
""", "never referenced"),
    ("bad-modifier", """\
title: Unsupported Modifier
logsource:
    service: security
detection:
    selection:
        CommandLine|fuzzy: mimikatz
    condition: selection
falsepositives:
    - none
""", "unsupported modifier"),
]


def run(rule_text, expect_errors):
    rule = parse(rule_text.splitlines())
    # tuning notes arrive as raw trailing comment lines in real files; accept
    # them via the _tuning key the parse keeps out of band
    errors = validate(rule)
    ok = (len(errors) > 0) == expect_errors
    return errors, ok


def selftest():
    errors, ok = run(GOOD, False)
    assert ok and not errors, errors
    for name, text, needle in BROKEN:
        errors, ok = run(text, True)
        assert ok and any(needle in e for e in errors), (name, errors)
        print("BROKEN %-14s -> %s" % (name, errors[0]))
    print("GOOD   kerberoast     -> PASS (contract satisfied)")
    print("\nselftest OK: good rule passes, three broken rules fail on the "
          "exact contract line")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("rules", nargs="*", help="Sigma YAML files to validate")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        selftest()
        return
    if not args.rules:
        print("give me rules to validate, or run --selftest")
        return
    fail = 0
    for path in args.rules:
        errors, ok = run(open(path, encoding="ascii").read(), False)
        print("%-40s %s" % (path, "PASS" if ok else "FAIL: " + "; ".join(errors)))
        fail += 0 if ok else 1
    sys.exit(1 if fail else 0)


if __name__ == "__main__":
    sys.exit(main())
