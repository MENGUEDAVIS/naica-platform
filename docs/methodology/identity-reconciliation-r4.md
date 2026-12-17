# Identity reconciliation R4.1

## Existing evidence and gap

`assurance/identity.py` parses an AssetIdentity with independent chassis serial, exact PID, member/component identities and provenance. An inventory hostname remains a label supplied by the caller, not proof that the device reported that name. `conflicts.check_identity` compares successive identity observations and declared model for one asset. Neither function provided a cross-asset reconciliation classification. Hostname, IP and hardware serial can change or be reused; component and stack-member serials must not silently identify the whole managed asset.

## Implemented review policy

`naica.assurance.identity_reconciliation` is pure and opt-in. It does not query databases or the network, modify input records, persist decisions, merge records or delete assets. `canonical_identity(asset, identity=None)` adapts inventory and the existing AssetIdentity; `reconcile_pair(left, right)` classifies canonical records and returns evidence, rule/version and prohibited automatic actions.

| Classification | Rule | Outcome |
|---|---|---|
| identity_conflict | A shared hostname, serial, base MAC, management IP or inventory identity links records, but serial, PID, vendor or MAC disagrees, or the adapter found contradictory inventory/identity values | Human review, no merge |
| confirmed_duplicate | Both current observed chassis serial and explicitly scoped base/management MAC agree, have source and observation timestamp, with no conflicting hardware/vendor, site or inventory identity | Confirmed under internal policy, still no merge/delete |
| duplicate_candidate | At least one linking identity agrees, including hostname alone; confirmation requirements unmet | Human review; may represent rename, replacement, shared management address or movement |
| distinct_asset | No shared linking evidence | Certainty UNKNOWN unless both current observed serial and base MAC differ; never proof from absence |

This is versioned **internal_governance_policy**, not a vendor or RFC guarantee. Serial plus base MAC is deliberately conservative; copied inventory, hardware replacement, virtual chassis, HA and spoofing still require operational review. The module does not rank roles or infer business criticality. Shared site, role or PID alone never implies duplicate.

## Inputs and provenance

Fields: hostname, explicitly observed hostname, management_ip (inventory `ip` alias), serial, PID, explicitly scoped base/management MAC, vendor, site, role, inventory_identity. Database row IDs identify records only. Existing `chassis_serial` and `product.exact_pid` facts retain observed/declared/inferred/unknown origin; inventory disagreement is preserved. Stack/component serials are excluded. A raw inventory value is DECLARED; high confidence never upgrades INFERRED to OBSERVED. Unknown freshness stays UNKNOWN and prevents confirmation. Callers must determine freshness from a controlled clock and source-specific policy before supplying CURRENT; the module does not invent a universal age threshold.

Hostnames are case-folded with a terminal dot removed; FQDNs are never shortened. IPs use standard IP normalization, without DNS. MAC format separators are normalized; invalid, zero, multicast and broadcast values are rejected. Placeholder identity values are absent. Serial and PID punctuation are retained; only case/whitespace normalization applies.

## Verification and boundaries

Synthetic unit tests exercise all four classes, collisions, changing hostname, declared versus observed evidence, invalid/unknown values, IPv6 normalization, immutable inputs and absent automatic actions. No live validation performed. No existing inventory is reconciled automatically and no historical duplicates are deleted. Integration into an admin review workflow, provider-specific chassis MAC extraction, explicit stack/HA scope, observation freshness calculation, approved replacement history and scalable candidate blocking remain future work. Pairwise classification must not be naively applied O(n²) to an entire fleet.


Legacy `confirmed` alone maps to UNKNOWN because it may describe external or curated evidence. Only the existing AssetIdentity adapter recognizes the exact device-parser contract: chassis serial with `source=show_inventory` or `show_version`, and exact PID with `source=show_inventory`, in legacy `state=confirmed`. Explicit provenance always takes precedence, including EXTERNAL even when a source label resembles a device command. Generic inventory facts do not receive that adapter exception. High confidence never changes this rule.
