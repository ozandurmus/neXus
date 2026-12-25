-- barrier-release: V447 only widens two CHECK constraints by the word eigrp (device_route.protocol of V13 and
-- switch_route_detail.source of V442); no column, grant or application SQL of an older image changes, so an older image
-- keeps working on this schema.
-- V447 -- Cisco switch: routes learned by EIGRP say so. No new command, gate row or schedule. Stored rows are unchanged:
-- a route read earlier says eigrp from the next read on.
ALTER TABLE device_route DROP CONSTRAINT device_route_protocol_check;
ALTER TABLE device_route ADD CONSTRAINT device_route_protocol_check
    CHECK (protocol IN ('static', 'connected', 'default', 'ospf', 'bgp', 'rip', 'host', 'kernel', 'eigrp', 'unknown'));

ALTER TABLE switch_route_detail DROP CONSTRAINT switch_route_detail_source_check;
ALTER TABLE switch_route_detail ADD CONSTRAINT switch_route_detail_source_check
    CHECK (source IN ('direct', 'local', 'static', 'hsrp', 'ospf', 'bgp', 'eigrp'));
