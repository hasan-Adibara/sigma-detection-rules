# Sigma Detection Rules

Sigma rules I have written and tuned across real engagements, each with its
false-positive profile and tuning notes attached. The collection exists
because a rule without a documented noise profile is a future disabled rule,
and because the gap between reference rule collections and deployable ones is
where most SOC detection work actually happens.

## Rule categories

Windows process auditing covers the suspicious parent and child pairs that
survive baseline review, with the exclusions written from observed noise
rather than guessed. PowerShell rules target scriptblock patterns with real
signal, deliberately avoiding the downscored noise that gave PowerShell
detection a bad reputation; the tuning notes explain which patterns are worth
the alert budget and which are not. Authentication anomaly rules cover
spraying, roasting, and relay patterns, each with the baseline exclusions that
make them deployable in an environment with legacy service accounts, because a
rule that cannot survive the first week of an estate's real traffic is not a
rule, it is a wish. Persistence rules cover the registry and filesystem writes
worth alerting on, ranked by how often the location appears in real chains
versus how often it appears in reference lists.

## Tuning philosophy

A rule that fires fifty times a day is disabled within a week, and a disabled
rule is worse than no rule because it teaches the team that detection
engineering does not work. Every rule here therefore documents three things:
the noise sources observed in real environments, the exclusion conditions that
are safe and the ones that look safe but are not, and the threshold or
aggregation that makes the rule survivable. The unsafe-exclusion documentation
matters most; the classic mistake is excluding a parent process to kill noise
and silently blinding the rule to the technique being delivered through
exactly that parent.

## Rule quality bar

Correct logsource mapping, verified against real index and channel names
rather than the spec's assumption, because a rule that never matches is
invisible in every metric except coverage. Level assigned by observed
signal-to-noise rather than by the severity of the hypothetical attack, which
is the discipline that keeps critical-looking rules from exhausting the alert
queue. References to the technique and to the evidence that motivated the
rule, so future maintainers can tell a tuned rule from a copied one. Status
fields used honestly: experimental rules stay experimental until they have
survived a real environment for a defined period.

## Testing

Every rule ships with a test event, and the collection is validated against
the Sigma specification and against a real SIEM ingestion before commit. The
test event is not decoration: it is what makes the rule reviewable, because a
reviewer can replay the event and see the match without reconstructing the
attack. Rules that cannot ship a test event get rewritten until they can, and
that constraint has caught more logic errors than any review pass.

## Contributions

PRs are welcome at the same bar: rule, test event, and observed noise profile.
A rule without a noise profile is rejected not because the logic is wrong but
because the collection's value is deployability, and deployability is exactly
what the noise profile documents.

## Scope and authorization

Rules are written from authorized engagements and lab baselines, with no
client-identifying data in any rule or test event. Deploy them against
telemetry you are authorized to collect and alert on, and treat the tuning
notes as starting points: your estate's noise profile is the authority, and
the rules expect to be tuned to it.
