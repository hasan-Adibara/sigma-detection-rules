# A Sigma rule without a documented noise profile is a future disabled rule, and the lifecycle is predictable enough to call the week

The lifecycle plays out the same way every time: the rule fires fifty times a day, the shift lead mutes it, a junior analyst deletes it in a cleanup pass, and nobody notices until the technique it watched ships in the next real intrusion. Sigma itself is only a language -- YAML with a defined field schema and a backend translation pipeline -- and the gap between reference rule sets (thousands of rules, lab-clean) and deployable ones (dozens of rules, estate-proven) is filled almost entirely by noise documentation that nobody writes down.

This collection exists for that gap. The rules here ship with the three things production rules need and public ones never carry: observed noise sources, safe exclusions, and -- the category that gets people hurt -- exclusions that look safe but are not.

## The rule format is a contract; most rules break it silently

A Sigma rule states its logsource, its detection logic, and its field names. When any of the three is wrong for your environment, the rule produces zero matches and zero errors forever, which looks exactly like a quiet network. Here is a rule from this collection with the production-grade shape, including the tuning notes that make it deployable:

```yaml
title: Kerberoasting Activity via RC4 Service Ticket Requests
id: 502fecb4-4d7e-4a3e-91d4-b4a3d7f2e1c0
status: stable
logsource:
```
product: windows
service: security
```
detection:
```
selection:
```
EventID: 4769
TicketEncryptionType: '0x17'
```
filter_admin:
```
ServiceName|startswith: 'krbtgt'
TicketEncryptionType: '0x17'   # normal TGT-ish traffic pattern
```
filter_legacy:
```
ServiceName|endswith: '$'
```
condition: selection and not 1 of filter_*
```
falsepositives:
```
- legacy RC4 service accounts; enumerate before deploying
- break-glass accounts with DES/RC4-only etypes
```
level: medium
---
# TUNING NOTE (field-observed):
# - Do NOT filter by ServiceName in general. The RC4 etype in a TGS
#   request is normal on estates with legacy service accounts; the
#   anomaly that carries signal is VOLUME from one SourceWorkstation.
# - Pair this rule with a 4769 count-per-source analytic (threshold
#   tuned to estate size; ~20 TGS in 10 min from one host is the floor
#   signal in a 10k-user domain).
```

The lesson inside that tuning note: when a behavior is legitimate in your estate, the detection must anchor on the attribute the adversary cannot make legitimate -- the request volume and the requestor, not the encryption type alone. Rules that anchor on the wrong attribute survive in the lab and fail in the field, and they fail in the worst direction: they either drown you or go quiet. Delivery therefore includes a one-liner that proves the rule's field assumptions against live data before the rule ships:

```spl
index=wineventlog EventCode=4769
| stats count by TicketEncryptionType, ServiceName
| where TicketEncryptionType="0x17"
| top limit=20 ServiceName
```

If that query returns the estate's legitimate RC4 service-account population, the rule's filter list gets built from it in the same session -- tuning against measured noise instead of assumed noise is the difference between a rule that deploys and a rule that dies in week one.

## Exclusions are policy decisions about what you will not see

The most dangerous line in any Sigma rule is a filter added to kill noise. The classic mistake: exclude a parent process to silence daily firings, and silently blind the rule to the technique being delivered through exactly that parent. Excluding `explorer.exe` as a parent for script-host spawns kills the noise of admin one-liners -- and also kills the signature of every delivery chain that runs the payload under the user's shell, which is where most of them run. How would you ever notice? Nothing errors. The rule just stops seeing one class of attack, and nobody removed it.

The discipline here is that every exclusion carries a written justification in three parts: what it excludes, what the exclusion could hide, and why that residual risk is accepted. An undocumented exclusion is not a tuning choice; it is a blind spot with plausible deniability. There is also a lifecycle argument: rules decay as the estate changes -- infrastructure shifts, applications change their process trees, agents upgrade -- and a rule that was correctly tuned last year accumulates noise or blindness this year without anything visibly breaking. Tuning notes are therefore living documents on the same review cadence as the rules they describe, because a stale noise profile is worse than none: it carries the authority of documentation with the accuracy of rumor.

## Logsource correctness is the silent killer

The most common defect in a Sigma rule is not logic -- it is logsource mapping. A rule written against the wrong channel or the wrong category produces zero matches and zero errors, and looks like a quiet environment forever. The failure chains are unglamorous: the SIEM's Windows event collection channel name differs between the local `Security` and the forwarded `WindowsEvent` sourcetype; the backend translator drops a field modifier (`|startswith`, `|endswith`, `|re`) that the target query language does not support natively; the field extraction never ran because the onboarding predates the rule.

Every rule here states its expected event IDs and field names against the actual channel, and the collection treats pipeline verification as part of rule delivery. A deployment story: a client onboarded forty rules from a public collection in a week and reported excellent quietness -- the conversion layer had mapped every `process_creation` category to a sourcetype whose events arrived without `CommandLine` extracted, so every rule was syntactically perfect and structurally dead. Detection is a chain -- log generation, collection, parsing, translation, rule -- and a defect at any link is indistinguishable from a quiet network. Nobody audits a rule that never fires; that is precisely why the ones that never fire need auditing most.

## PowerShell detection earns its noise budget selectively

PowerShell detection has a bad reputation because early rules fired on everything, and the correction went too far -- many teams downscore the entire channel and lose the patterns with real signal. The rules here target scriptblock patterns (4104) with demonstrated intrusion value -- encoded payload scaffolds, `DownloadString`/`DownloadFile` patterns paired with script-host parents, AMSI tampering strings -- and deliberately skip the downscored noise, with the tuning notes saying which is which. Detection engineering is portfolio management under a finite alert budget, and rules that ignore their budget get disabled by someone else, on someone else's schedule, without your tuning notes attached.

## Persistence coverage ranked by intrusion reality, not by reference lists

The persistence rules here are ranked by how often a location appears in real incident chains versus how often it appears in reference enumerations, and the two rankings diverge sharply:

| Persistence location | Reference-list frequency | Intrusion-chain frequency | Detection notes |
|---|---|---|---|
| Run/RunOnce keys (`HKCU\...\Run`) | very high | medium | noisy on developer estates |
| Scheduled tasks with odd triggers | medium | high | 4698 + creator/trigger analytics |
| WMI event subscriptions | medium | high | Sysmon EID 19/20/21, near-zero legit noise |
| Service ImagePath unquoted + spaces | high | medium-high | EID 7045 + path parse |
| New local admin group membership | low | high | 4732, instant signal, trivial rule |
| DLL search-order hijack staging | low | medium | needs Sysmon EID 7 image-load context |

The classic autorun keys dominate reference lists, while the techniques that actually recur are the boring ones -- tasks with odd triggers, WMI subscriptions, service image paths. Ranking by field frequency is a forcing function against reference-list bias, and it also dictates maintenance priority: high-frequency locations are the ones whose noise profiles shift when the estate shifts -- a new deployment mechanism, a new admin tool -- and they are the rules most likely to be quietly wrong after any change window. Low-frequency rules decay slowly and can wait for annual review; high-frequency rules need eyes after every change. A flat rule collection hides that prioritization entirely.

## What a deployable rule package owes its SOC

Each rule in this collection ships as rule + tuning note + expected-volume estimate + test command (`Invoke-AtomicTest`-style execution or an explicit event-generator one-liner) + the evidence check that proves the pipeline is delivering the fields the rule reads. That last item is the one that makes the difference between a rule and a detection: run the generator, confirm the event lands with the right fields, confirm the rule fires, then -- and only then -- is the rule live. The package format is deliberately boring because boring survives; clever rules die in their first week.

A rule is not finished when it detects the technique. It is finished when its noise profile is written down, its exclusions are argued for, and it can survive a year of your estate without someone quietly turning it off.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
