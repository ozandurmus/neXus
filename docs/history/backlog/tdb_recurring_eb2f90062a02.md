# TDB-P1: ui2-service request handler runs out of Java heap; the request is not yet attributed (leading candidate: unguarded policy catalog reads that parse stored firewall configurations)

status: planned · target: 

2026-12-29 backlog truth audit: PARTLY. Missing: Rule counts and metadata still hold the full parsed policy; heavy requests are unbounded; cause unproven. On main: HeapExhaustedAdvice; single-flight parse in LocalFirewallPolicyService. See docs/reference/BACKLOG_TRUTH_AUDIT_2026_12_29.md.
