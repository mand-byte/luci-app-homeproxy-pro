/*
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * The custom-mode bootstrap guard in generator/outbound.uc, driven through
 * build_outbounds() with a hand-built domain model.
 *
 * What it guards: a node whose own host name is looked up through a DNS server
 * that is only reachable once that node is connected.  sing-box accepts such a
 * configuration and then answers every dial with "DNS query loopback in
 * transport", so neither the node nor the DNS comes up again after a restart.
 *
 * Both directions matter equally.  Every "kept" case below is a working setup
 * the guard must not touch.
 *
 * The second half drives pick_wan_dns(), which decides where default-dns - the
 * server the guard falls back to - sends its queries.
 *
 * Run by tests/ucode/run.sh from a staging directory that holds homeproxy.uc,
 * config/, parser/ and generator/.
 */

'use strict';

import { build_outbounds } from 'generator/outbound.uc';
import { pick_wan_dns } from 'generator/context.uc';

let checks = 0, failures = 0;

function node(id, address, type_name, protocol_options) {
	return {
		id, name: 'label-' + id, type: type_name || 'shadowsocks', address, port: '8388',
		common: {}, credentials: { method: 'aes-128-gcm', password: 'pw' },
		tls: { reality: {} }, transport: {}, multiplex: {}, protocol_options: protocol_options || {}
	};
}

const NODES = [
	node('jp', 'JP.example.net'),
	node('us', 'us.example.net'),
	node('sg', '203.0.113.9'),
	node('v6', '2001:db8::9'),
	node('wg', 'wg.example.net', 'wireguard'),
	node('dir', null, 'direct'),
	node('s4', '203.0.113.4', 'socks', { version: '4' }),
	node('s5', '203.0.113.5', 'socks', { version: '5' })
];

function rn(name, node_id, extra) {
	return { name, enabled: true, label: name, node: node_id, ...(extra || {}) };
}

function dns(name, outbound, extra) {
	return { name, enabled: true, label: name, type: 'https', server: '8.8.8.8', outbound, ...(extra || {}) };
}

/* -> { node id: resolver server | null } for every node that was built */
function resolvers(opts) {
	const dm = {
		nodes: NODES,
		dns: { servers: opts.servers || [], rules: opts.rules || [] },
		routing: { nodes: opts.nodes }
	};
	const ctx = {
		routing_mode: 'custom', self_mark: '100', default_outbound: opts.nodes[0].name,
		default_outbound_dns: opts.resolver || 'default-dns', dns_default_server: opts.final || 'default-dns'
	};
	const config = { outbounds: [], endpoints: [] };
	build_outbounds(config, dm, ctx, {});

	const out = {};
	for (let ob in [ ...config.outbounds, ...config.endpoints ])
		if (ob.type !== 'urltest')
			out[replace(ob.tag, /^cfg-|-out$/g, '')] = ob.domain_resolver?.server || null;
	return out;
}

function expect(name, opts, want) {
	const got = sprintf('%.J', resolvers(opts));
	checks++;
	if (got !== sprintf('%.J', want)) {
		failures++;
		printf('FAIL %s: got %s, want %.J\n', name, got, want);
	}
}

const AUTO = rn('rauto', 'urltest', { urltest_nodes: ['jp', 'us'] });
const FIXED = 'default-dns';

/* --- locked: the node has to be moved to default-dns ------------------- */

expect('default resolver behind the node itself', {
	nodes: [ rn('rjp', 'jp') ], servers: [ dns('over', 'rjp') ], resolver: 'over'
}, { jp: FIXED });

expect('default resolver behind a urltest group of the nodes', {
	nodes: [ AUTO, rn('rsg', 'sg') ], servers: [ dns('over', 'rauto') ], resolver: 'over'
}, { sg: null, jp: FIXED, us: FIXED });

expect('per-node resolver behind the node itself', {
	nodes: [ rn('rjp', 'jp', { domain_resolver: 'over' }) ], servers: [ dns('over', 'rjp') ]
}, { jp: FIXED });

expect('two nodes that look each other up', {
	nodes: [ rn('rjp', 'jp', { domain_resolver: 'viaus' }), rn('rus', 'us', { domain_resolver: 'viajp' }) ],
	servers: [ dns('viaus', 'rus'), dns('viajp', 'rjp') ]
}, { jp: FIXED, us: FIXED });

expect('direct DNS server whose own host name needs the node', {
	nodes: [ rn('rjp', 'jp') ], resolver: 'doh',
	servers: [ dns('doh', 'direct-out', { server: 'doh.example.org', address_resolver: 'over' }), dns('over', 'rjp') ]
}, { jp: FIXED });

expect('kept: a DoH host name pinned to its addresses needs no lookup', {
	nodes: [ rn('rjp', 'jp') ], resolver: 'pub',
	servers: [ dns('pub', 'direct-out', { server: 'dns.alidns.com', address_resolver: 'over' }), dns('over', 'rjp') ]
}, { jp: null });

expect('DNS servers that look each other up do not hang the walk', {
	nodes: [ rn('rjp', 'jp') ], resolver: 'a',
	servers: [ dns('a', 'direct-out', { server: 'a.example.org', address_resolver: 'b' }),
		dns('b', 'direct-out', { server: 'b.example.org', address_resolver: 'a' }) ]
}, { jp: null });

expect('DNS server behind a node that is itself chained through this one', {
	nodes: [ rn('rjp', 'jp'), rn('rsg', 'sg', { outbound: 'rjp' }) ],
	servers: [ dns('over', 'rsg') ], resolver: 'over'
}, { jp: FIXED, sg: null });

expect('WireGuard looks its peer up itself', {
	nodes: [ rn('rwg', 'wg') ], servers: [ dns('over', 'rwg') ], resolver: 'over'
}, { wg: FIXED });

/* Behind another outbound the far end resolves the name, unless that outbound
 * needs an address: then the lookup happens here after all. */
expect('node behind a direct outbound', {
	nodes: [ rn('rjp', 'jp', { outbound: 'rdir' }), rn('rdir', 'dir') ], servers: [ dns('over', 'rjp') ], resolver: 'over'
}, { jp: FIXED, dir: null });

expect('node behind a direct outbound with a resolver of its own', {
	nodes: [ rn('rjp', 'jp', { outbound: 'rdir' }), rn('rdir', 'dir', { domain_resolver: 'over' }) ], servers: [ dns('over', 'rjp') ]
}, { jp: FIXED, dir: 'cfg-over-dns' });

expect('node behind WireGuard, which asks the default DNS server', {
	nodes: [ rn('rjp', 'jp', { outbound: 'rwg' }), rn('rwg', 'wg') ], servers: [ dns('over', 'rjp') ], final: 'over'
}, { jp: FIXED, wg: null });

expect('node behind SOCKS4, which asks the DNS rules', {
	nodes: [ rn('rjp', 'jp', { outbound: 'rs4' }), rn('rs4', 's4') ], servers: [ dns('over', 'rjp') ],
	rules: [ { enabled: true, action: 'route', server: 'over' } ]
}, { jp: FIXED, s4: null });

expect('DNS server with a host name and no resolver of its own', {
	nodes: [ rn('rjp', 'jp', { domain_resolver: 'doh' }) ], resolver: 'over',
	servers: [ dns('doh', 'direct-out', { server: 'doh.example.org' }), dns('over', 'rjp') ]
}, { jp: FIXED });

expect('a group whose member with a literal address may go down', {
	nodes: [ rn('rauto', 'urltest', { urltest_nodes: ['sg', 'jp'] }) ], servers: [ dns('over', 'rauto') ], resolver: 'over'
}, { sg: null, jp: FIXED });

/* --- kept: working choices the guard must leave alone ------------------ */

expect('kept: default-dns', {
	nodes: [ AUTO ], servers: [ dns('over', 'rauto') ], final: 'over'
}, { jp: null, us: null });

expect('kept: DNS server that is dialled directly', {
	nodes: [ rn('rjp', 'jp', { domain_resolver: 'ali' }) ],
	servers: [ dns('ali', 'direct-out', { server: '223.5.5.5' }), dns('over', 'rjp') ], resolver: 'ali', final: 'over'
}, { jp: 'cfg-ali-dns' });

expect('kept: DNS server behind a node with a literal address', {
	nodes: [ rn('rjp', 'jp', { domain_resolver: 'over' }), rn('rsg', 'sg') ], servers: [ dns('over', 'rsg') ], resolver: 'over'
}, { jp: 'cfg-over-dns', sg: null });

expect('kept: the literal address may be IPv6', {
	nodes: [ rn('rjp', 'jp'), rn('rv6', 'v6') ], servers: [ dns('over', 'rv6') ], resolver: 'over'
}, { jp: null, v6: null });

expect('kept: another node resolved through the one that was fixed', {
	nodes: [ rn('rjp', 'jp'), rn('rus', 'us') ], servers: [ dns('over', 'rjp') ], resolver: 'over'
}, { jp: FIXED, us: null });

expect('kept: a node chained behind another outbound resolves remotely', {
	nodes: [ rn('rjp', 'jp', { outbound: 'rsg' }), rn('rsg', 'sg') ], servers: [ dns('over', 'rjp') ], resolver: 'over'
}, { jp: null, sg: null });

expect('kept: SOCKS5 passes the name on', {
	nodes: [ rn('rjp', 'jp', { outbound: 'rs5' }), rn('rs5', 's5') ], servers: [ dns('over', 'rjp') ], resolver: 'over', final: 'over'
}, { jp: null, s5: null });

expect('kept: a direct outbound that asks a direct DNS server', {
	nodes: [ rn('rjp', 'jp', { outbound: 'rdir' }), rn('rdir', 'dir', { domain_resolver: 'ali' }) ],
	servers: [ dns('ali', 'direct-out'), dns('over', 'rjp') ], resolver: 'over'
}, { jp: null, dir: 'cfg-ali-dns' });

/* Two large groups, the DNS server behind the first.  Following every order in
 * which the members can be visited would not end within a lifetime; run.sh
 * gives this file a time limit. */
const MANY = 60, first = [], second = [], want_first = {}, want_second = {};
for (let i = 0; i < MANY; i++) {
	push(first, 'a' + i);
	push(second, 'b' + i);
	push(NODES, node('a' + i, 'a' + i + '.example.net'), node('b' + i, 'b' + i + '.example.net'));
	want_first['a' + i] = FIXED;
	want_second['b' + i] = null;
}
expect('large groups: only the one that carries the DNS server moves', {
	nodes: [ rn('rfirst', 'urltest', { urltest_nodes: first }), rn('rsecond', 'urltest', { urltest_nodes: second }) ],
	servers: [ dns('over', 'rfirst') ], resolver: 'over'
}, { ...want_first, ...want_second });

/* --- where default-dns sends its queries ------------------------------- */

const V4 = { target: '0.0.0.0', mask: 0 }, V6 = { target: '::', mask: 0 };

function iface(name, servers, extra) {
	return { interface: name, up: true, metric: 0, route: [], 'dns-server': servers, ...(extra || {}) };
}

const LAN = iface('lan', [], { 'ipv4-address': [ { address: '192.168.1.1', mask: 24 } ] });

function expect_dns(name, interfaces, want) {
	const got = pick_wan_dns(interfaces);
	checks++;
	if (got !== want) {
		failures++;
		printf('FAIL wan dns, %s: got %s, want %s\n', name, got, want);
	}
}

expect_dns('no ubus', null, null);
expect_dns('wan', [ LAN, iface('wan', ['202.96.128.86', '202.96.128.166'], { route: [ V4 ] }) ], '202.96.128.86');
expect_dns('wan goes before another uplink', [
	iface('vpn', ['10.2.0.1'], { route: [ V4 ] }), iface('wan', ['202.96.128.86'], { metric: 10, route: [ V4 ] })
], '202.96.128.86');
expect_dns('nothing stands in for a wan without a server', [
	iface('wan', [], { route: [ V4 ] }), iface('vpn', ['10.2.0.1'], { route: [ V4 ] }), iface('wan6', ['240e::1'], { route: [ V6 ] })
], null);
expect_dns('nor for a wan that is down', [ iface('wan', ['202.96.128.86'], { up: false }), iface('lte', ['9.9.9.9'], { route: [ V4 ] }) ], null);
expect_dns('a WireGuard tunnel is no uplink', [
	iface('vpn', ['10.2.0.1'], { proto: 'wireguard', route: [ V4 ] }), iface('telecom', ['202.96.128.86'], { metric: 10, route: [ V4 ] })
], '202.96.128.86');
expect_dns('an uplink with another name', [ LAN, iface('telecom', ['202.96.128.86'], { route: [ V4 ] }) ], '202.96.128.86');
expect_dns('the lowest metric', [
	iface('backup', ['1.1.1.1'], { metric: 20, route: [ V4 ] }), iface('main', ['2.2.2.2'], { metric: 10, route: [ V4 ] })
], '2.2.2.2');
expect_dns('IPv4 uplink before the IPv6 one', [
	iface('telecom6', ['240e::1'], { route: [ V6 ] }), iface('telecom', ['202.96.128.86'], { metric: 5, route: [ V4 ] })
], '202.96.128.86');
expect_dns('an uplink that is down', [ iface('telecom', ['202.96.128.86'], { up: false, route: [ V4 ] }), iface('lte', ['9.9.9.9'], { metric: 5, route: [ V4 ] }) ], '9.9.9.9');
expect_dns('an interface without a default route is no uplink', [ iface('guest', ['9.9.9.9']) ], null);
expect_dns('the router itself would only ask sing-box again', [
	LAN, iface('wan', ['127.0.0.1', '::1', '192.168.1.1', 'fe80::1', '202.96.128.86'], { route: [ V4 ] })
], '202.96.128.86');
expect_dns('nothing but the router itself', [ LAN, iface('wan', ['192.168.1.1'], { route: [ V4 ] }) ], null);

printf('%d checks, %d failures\n', checks, failures);
exit(failures ? 1 : 0);
