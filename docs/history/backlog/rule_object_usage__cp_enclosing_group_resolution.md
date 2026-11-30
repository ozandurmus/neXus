# Rule object usage: Check Point group members judged one by one (group with exclusion, nested groups, members missing from the snapshot)

status: in_progress · target: RULE_OBJECT_USAGE_CONTRACT

G1271: per-member judgement shipped in the lane. Group with exclusion = include minus except (mapper stores include/except refs; older stored snapshots lack them and report 'group with exclusion operands not in snapshot' until the policy is collected again). Members missing from the snapshot say 'member object not in snapshot'. Open: lookup/hygiene engines still treat group-with-exclusion as unresolved; updatable-object, dns-domain, security-zone, dynamic-object and access-role members stay UNKNOWN per member.
