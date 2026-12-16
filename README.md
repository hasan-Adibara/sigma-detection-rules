# A Sigma rule without a documented noise profile is a future disabled rule, and the lifecycle is predictable enough to call the week

The lifecycle plays out the same way every time: the rule fires fifty times a day, the shift lead mutes it, a junior analyst deletes it in a cleanup pass, and nobody notices until the technique it watched ships in the next real intrusion. Sigma itself is only a language -- YAML with a defined field schema and a backend translation pipeline -- and the gap between reference rule sets (thousands of rules, lab-clean) and deployable ones (dozens of rules, estate-proven) is filled almost entirely by noise documentation that nobody writes down.

This collection exists for that gap. The rules here ship with the three things production rules need and public ones never carry: observed noise sources, safe exclusions, and -- the category that gets people hurt -- exclusions that look safe but are not.

## The mute spiral: a model for how rules die

Before the mechanics, the model that explains the opening lifecycle: call it the mute spiral. A noisy rule does not get deleted on day one -- it decays through predictable stages, each one a small, locally-reasonable act. Stage one: the rule fires more than the shift can triage, so analysts start right-clicking to suppress individual alerts. Stage two: someone adds a global suppression for the noisiest source, and the rule's effective coverage quietly narrows. Stage three: the rule's alerts become so associated with known-benign context that the shift lead sets it to low severity, which moves it into a queue nobody reads. The spiral's engine is an arithmetic mismatch nobody prices: a rule that fires 50 times a day consumes, at five minutes of triage per alert, over four hours of analyst time per day -- roughly half a full-time analyst -- and no detection team can sustain that for any rule whose true-positive rate is near zero. The spiral also explains why the deletion in stage four is so hard to notice: each earlier stage degraded the rule's visibility gradually, so there is no single moment where coverage was lost, and the rule's own silence is the evidence used to justify its removal. The countermeasures are all pre-commitments that break the spiral at stage one: noise profiles written at deploy time, alert budgets per rule, and suppression actions that require a written justification attached to the rule rather than a click in the console. Every section below is one of those pre-commitments made concrete.

## The rule format is a contract; most rules break it silently

A Sigma rule states its logsource, its detection logic, and its field names. When any of the three is wrong for your environment, the rule produces zero matches and zero errors forever, which looks exactly like a quiet network. Here is a rule from this collection with the production-grade shape, including the tuning notes that make it deployable:

```yaml
title: Kerberoasting Activity via RC4 Service Ticket Requests
id: 502fecb4-4d7e-4a3e-91d4-b4a3d7f2e1c0
status: stable
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4769
        TicketEncryptionType: '0x17'
    filter_admin:
        ServiceName|startswith: 'krbtgt'
        TicketEncryptionType: '0x17'
    filter_legacy:
        ServiceName|endswith: '$'
    condition: selection and not 1 of filter_*
falsepositives:
    - legacy RC4 service accounts; enumerate before deploying
    - break-glass accounts with DES/RC4-only etypes
level: medium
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

If that query returns the estate's legitimate RC4 service-account population, the rule's filter list gets built from it in the same session -- tuning against measured noise instead of assumed noise is the difference between a rule that deploys and a rule that dies in week one. Run the noise arithmetic at deploy time too, because the expected firing rate decides the rule's whole future: a 10,000-user domain with 300 legacy RC4 service accounts generates a background of a few RC4 TGS requests per minute under normal operations, which is thousands per day -- so a rule matching etype alone must fire on volume-per-source (an analytic with an expected rate near zero) or it enters the mute spiral on day one with no chance of surviving the week.

## Exclusions are policy decisions about what you will not see

The most dangerous line in any Sigma rule is a filter added to kill noise. The classic mistake: exclude a parent process to silence daily firings, and silently blind the rule to the technique being delivered through exactly that parent. Excluding `explorer.exe` as a parent for script-host spawns kills the noise of admin one-liners -- and also kills the signature of every delivery chain that runs the payload under the user's shell, which is where most of them run. How would you ever notice? Nothing errors. The rule just stops seeing one class of attack, and nobody removed it.

The discipline here is that every exclusion carries a written justification in three parts: what it excludes, what the exclusion could hide, and why that residual risk is accepted. An undocumented exclusion is not a tuning choice; it is a blind spot with plausible deniability. Rules also decay as the estate changes -- infrastructure shifts, applications change their process trees, agents upgrade -- so tuning notes are living documents on the same review cadence as the rules they describe. A stale noise profile is worse than none: it carries the authority of documentation with the accuracy of rumor.

## Logsource correctness is the silent killer

The most common defect in a Sigma rule is not logic -- it is logsource mapping. A rule written against the wrong channel or the wrong category produces zero matches and zero errors, and looks like a quiet environment forever. The failure chains are unglamorous: a channel name that differs between the local `Security` and the forwarded sourcetype, a backend translator that drops a field modifier (`|startswith`, `|endswith`, `|re`) the target query language does not support, a field extraction that never ran because onboarding predates the rule.A deployment story: a client onboarded forty rules from a public collection in a week and reported excellent quietness -- the conversion layer had mapped every `process_creation` category to a sourcetype whose events arrived without `CommandLine` extracted, so every rule was syntactically perfect and structurally dead. Detection is a chain -- log generation, collection, parsing, translation, rule -- and a defect at any link is indistinguishable from a quiet network. Nobody audits a rule that never fires; that is precisely why the ones that never fire need auditing most.

## Where decisions happen: forks in the tuning room

Fork one, the day the rule fires too much: tune the rule now or suppress the source now? The tempting option is suppression -- one click, the queue clears, everyone gets back to work. Wrong turn, for the reason the mute spiral gives: suppression is tuning performed without documentation, and it narrows coverage in a direction nobody records. The professional version is the same five minutes with a written artifact: the suppression becomes a filter with a justification, the noise source gets named in the tuning note, and the rule's effective scope is still knowable in a year. Fork two, the false-positive fork: an exclusion that removes 90 percent of the noise is tempting, and wrong when the excluded class is also the technique's favorite delivery context. Fork three, the coverage fork that CISOs create: the request arrives to "enable the full Sigma collection" -- hundreds of rules, imported in an afternoon. The tempting option is to import and report the number. Wrong turn, twice: unvalidated rules enter the mute spiral immediately, and the coverage claim built on the import count is paper coverage of the worst kind. The right sequence is a pilot batch -- ten rules, each with an evidence check and an expected-volume estimate, run for a month -- and then scale at the rate the tuning discipline can sustain. The throughput math is the honest constraint: a team that can properly validate and tune five rules a week can sustain 250 production rules a year, and a collection twenty times that size is not coverage, it is an unmaintained codebase with an alerting habit.

## PowerShell detection earns its noise budget selectively

PowerShell detection has a bad reputation because early rules fired on everything, and the correction went too far -- many teams downscore the entire channel and lose the patterns with real signal. The rules here target scriptblock patterns (4104) with demonstrated intrusion value -- encoded payload scaffolds, `DownloadString`/`DownloadFile` patterns paired with script-host parents, AMSI tampering strings -- and deliberately skip the downscored noise, with the tuning notes saying which is which. Detection engineering is portfolio management under a finite alert budget. Price the budget explicitly, because it is smaller than everyone assumes: an analyst meaningfully triages perhaps 15 to 30 alerts in a shift, which is a budget of 60 to 120 alerts a day for the whole team -- every rule deployed competes for that budget, and a rule whose expected noise is 40 alerts a day has effectively spent a third of the SOC on itself.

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

The classic autorun keys dominate reference lists, while the techniques that actually recur are the boring ones -- tasks with odd triggers, WMI subscriptions, service image paths. Ranking by field frequency is a forcing function against reference-list bias, and it dictates maintenance priority: high-frequency locations are the ones whose noise profiles shift when the estate shifts, and they are the rules most likely to be quietly wrong after any change window. Low-frequency rules decay slowly and can wait for annual review.

## Failure modes: how rules and their pipelines fail

Each link in the rule's life has a signature failure, and the wrong recovery cements the damage. The rule never fires, ever: the evidence check comes first -- run the event generator, confirm the event lands on the endpoint, then in the SIEM, then confirm the fields extract; the wrong recovery is assuming the technique is rare, because "rare" and "broken" are indistinguishable in the alert queue. The rule fires on everything: the wrong recovery is muting (stage one of the spiral); the right one is the measured-noise query -- pull the rule's match distribution by source and field for a week, and tune against the actual distribution rather than the first annoying alert. A rule fires correctly and then stops: environment drift -- a channel renamed, a field dropped by a parser update -- and the wrong recovery is re-enabling and moving on; the right one is an evidence re-check, because the rule's silence is data about the pipeline. An exclusion is added and the noise disappears along with a real detection two months later: nobody connected the two events, which is why every filter ships with the three-part justification and a review date. And the meta-failure that ends programs: the collection grows to hundreds of rules, nobody knows which are live, and the annual review turns into an archive purge that deletes working rules alongside dead ones. The recovery is inventory hygiene: every rule carries its status (deployed, pilot, disabled-with-reason), its last evidence-check date, and its owner, because a detection program that cannot answer "which rules are actually watching us right now" does not have a coverage problem -- it has a bookkeeping problem that presents as one.

## What a deployable rule package owes its SOC

Each rule in this collection ships as rule + tuning note + expected-volume estimate + test command (`Invoke-AtomicTest`-style execution or an explicit event-generator one-liner) + the evidence check that proves the pipeline is delivering the fields the rule reads. That last item is the one that makes the difference between a rule and a detection: run the generator, confirm the event lands with the right fields, confirm the rule fires, then -- and only then -- is the rule live. The package format is deliberately boring because boring survives.

A rule is not finished when it detects the technique. It is finished when its noise profile is written down, its exclusions are argued for, and it can survive a year of your estate without someone quietly turning it off.

## Steel-manning the defense: the strongest defense is behavior-volume analytics over signature rules -- and it costs the one thing signatures never charge

Behavior-volume analytics -- baselines over authentication patterns, process trees, network flows -- catches what signatures cannot: the tool with new strings, the technique with a new implementation. The charge is data and attention: baselines need clean telemetry history, and every analytic needs an analyst to tune it, while a signature deploys in minutes and is forgotten. Is the charge worth paying? The ledger says yes where it matters: the techniques that dominate real intrusions -- credential access, lateral movement -- are behavior-shaped, not string-shaped, and one well-tuned volume analytic outvalues a hundred string rules. The dialectic's honest edge: volume analytics fail open when telemetry fails, and telemetry failure is silent -- a broken log source looks exactly like a quiet estate. Can an estate afford both layers? It cannot afford the alternative, which is coverage that exists only in the spreadsheet.

## A full walk-through: one rule from authoring to verified firing

Follow the rule and the discipline at each step. (1) Authoring -- the rule is written against the measured estate: the field-check query runs first against production-shaped logs, returns the legitimate population, and the filter list is built from that output rather than guessed. (2) Review -- a second reviewer answers the contract questions: does the logsource resolve to a real source, do the field names exist, does the condition's logic match the title's claim; a rule that fails review never reaches the main branch. (4) Tuning -- staging exclusions become policy decisions with reason strings and owners, and every exclusion is a statement about what the estate will no longer see. (5) Deployment -- the rule ships with its evidence package: query, baseline numbers, exclusions, owner, review date. (6) Verification -- an authorized purple test fires the technique; the rule detects under staging-like conditions and the validation date enters the ledger. (7) Life -- the health check runs monthly: still firing on schedule, source still flowing, exclusions still current; a rule that fails the check is fixed or retired, because an undead rule claims coverage it cannot deliver. Seven steps, and the one most teams skip is (3) -- the step that turns authoring opinions into measurements.

## Actor tiers on the same weakness

A script kiddie runs public tooling at defaults and trips every signature layer; their detection is the cheap part of the estate working as designed, and their fingerprints expire with their tools. An organized intrusion set rotates implementations -- new strings, native binaries, altered timing -- and defeats the signature layer while remaining visible to behavior-volume analytics; the analytics exist for exactly this tier. A state-tier adversary assumes your analytics exist and paces operations to stay inside baselines; the counter is not a cleverer analytic but the health discipline that keeps baselines honest, plus hunting autonomy that occasionally looks below threshold. The tier structure prices the investment: signatures for the first tier, analytics for the second, discipline for the third, in ascending order of cost and descending order of frequency.

## Detection artifact: the rule-health audit

```text
# detection_artifact: rule-health audit (a rule about rules)
# intent: keep the detection estate's coverage claims verifiable
DATA:      rule inventory (repo) joined to SIEM firing history per rule
CHECK-A:   enabled rule with zero firings in 90d and no documented
           low-frequency rationale -> P3, review or retire
CHECK-B:   rule whose logsource no longer produces events -> P2; the
           coverage it claims does not exist right now
CHECK-C:   rule with exclusion list unchanged >180d -> P3, re-validate
           every exclusion against the current estate
CHECK-D:   rules with no owner and no review date -> P3, assign or retire
OUTPUT:    monthly one-pager: healthy / stale / undead counts, trended
GATE:      the report goes to the detection guild, not a manager's inbox;
           the audience is the people who can actually fix the rules
```

CHECK-B is the quiet killer: a broken log source means every rule on it is decorative, and nothing else in the pipeline notices.

## What I would hunt next

Two threads. First: exclusion debt measurement -- total exclusions per rule and per estate, trended over time, would quantify how much visibility has been traded away; most estates cannot answer what fraction of their events are excluded somewhere, and the answer would recalibrate the entire noise debate. Both are one-investigation projects with permanent returns.

## Proof of concept

`v5-poc/sigma-detection-rules-poc.py` validates a rule against the contract that decides deploy-or-die: required keys, a logsource that resolves, every selection referenced by the condition, backend-supported field modifiers, and a noise profile (tuning note or falsepositives). It carries a deliberately small built-in YAML-subset parser, so it runs anywhere Python runs and fails loudly rather than parsing wrong and passing. On the embedded fixtures:

```
$ python sigma-detection-rules-poc.py --selftest
BROKEN no-logsource   -> missing required key: logsource
BROKEN dead-selection -> selection 'ignored' never referenced in condition
BROKEN bad-modifier   -> unsupported modifier 'fuzzy' on 'CommandLine|fuzzy'
GOOD   kerberoast     -> PASS (contract satisfied)

selftest OK: good rule passes, three broken rules fail on the exact contract line
```

Each failure is one contract line, which is the point: a rule that fails here fails silently in a SIEM forever, and the validator makes the failure loud before deployment instead. Passing this check is still not deployment -- the evidence check against a live log source stays mandatory.

## The lab

`v5-lab/sigma-detection-rules-lab.yml` runs the validator in a no-network container over a rules directory. Drop rules next to the compose file, run the validate service, and any rule that cannot state its logsource or justify its noise profile fails before it can look like coverage.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

## The next level

### Where the method runs out
Writing rules that fire in your lab is entry-level; the senior surface is *rule survival in production* — false-positive economics, version drift, and the rule that silently stopped matching because a product update renamed a field. At scale you are managing rules as code: CI-linted, version-controlled, with test events that pin each rule to the behavior it is supposed to catch, because an untested rule is a guess with a YAML extension.

### Past the playbook
Two capabilities past authorship: tuning against the client's own baseline (a rule's value is its signal-to-noise in *their* environment, and the tuning data comes from their logs, not the Sigma community's), and behavior-space design — writing rules that catch the technique's invariant rather than one tool's fingerprint, so the rule survives the adversary switching from Rubeus to Kekeo. The advanced validation is adversarial: run the emulation, confirm the rule fires, then run the evasion and see whether it still does.

### Related notes
The evasion check is `detection-evasion-research`; the validation loop is `purple-team-exercises`; the hunt-side queries that catch what signatures cannot is `threat-hunting-queries`.
