// The address helpers against Node's own implementations, which src/core can't
// import (it does no I/O, and net is an I/O module), on generated addresses.
// Trusted networks and the /64 an IPv6 attacker is counted by depend on them.

import assert from 'node:assert/strict';
import { BlockList, isIP } from 'node:net';
import { test } from 'node:test';
import fc from 'fast-check';
import { isPrivate, networkMatcher, parseCidr, parseIp, prefixOf } from '../src/core/net.js';

const RUNS = Number(process.env.PROPERTY_RUNS ?? 2000);
/** @type {(...args: any[]) => any} */
const check = (...args) => fc.assert(/** @type {any} */ (fc.property)(...args), { numRuns: RUNS });

// IPv6 with many zero groups, where writing it short has the most cases.
const sparse = fc.array(fc.constantFrom('0', '0', '0', '1', 'ff', '2001', 'ffff'), { minLength: 8, maxLength: 8 }).map((groups) => groups.join(':'));
const v6 = fc.oneof(sparse, fc.ipV6()).filter((ip) => parseIp(ip)?.version === 6);
const almost = fc.oneof(
  fc.ipV4(), fc.ipV6(), sparse,
  fc.array(fc.constantFrom('0', '1', '255', '256', '1000', 'ffff', 'fffff', 'g', ':', '::', '.', ' ', '-1', '%eth0', '1.2.3.4', '::ffff:'), { maxLength: 10 }).map((parts) => parts.join('')),
  fc.array(fc.constantFrom('0', '01', '9', '99', '255', '256', '300', '1234', ''), { minLength: 3, maxLength: 5 }).map((parts) => parts.join('.')),
);
const canonical = (/** @type {string} */ ip) => new URL(`http://[${ip}]`).hostname.slice(1, -1);

test('an address is one exactly when Node says so', () => {
  check(almost, (text) => {
    // Node also takes a zone ("fe80::1%eth0"), which no rule could compare.
    const expected = text.includes('%') ? 0 : isIP(text);
    const ip = parseIp(text);
    if (expected === 0) return assert.equal(ip, null, text);
    // IPv4 written as IPv6 counts as the IPv4 address it is.
    const mapped = expected === 6 && canonical(text).startsWith('::ffff:') && canonical(text).split(':').length === 5;
    assert.equal(ip?.version, mapped ? 4 : expected, text);
    assert.equal(ip?.bytes.length, ip?.version === 4 ? 4 : 16);
  });
});

test('a network contains exactly the addresses Node says it does', () => {
  const bytes = fc.array(fc.constantFrom(0, 1, 127, 128, 255), { minLength: 4, maxLength: 4 }).map((b) => b.join('.'));
  const pair = fc.oneof(
    fc.tuple(bytes, bytes, fc.integer({ min: 0, max: 32 }), fc.constant('ipv4')),
    fc.tuple(v6, v6, fc.integer({ min: 0, max: 128 }), fc.constant('ipv6')),
  );
  check(pair, fc.boolean(), ([network, other, bits, type], isSame) => {
    const ip = isSame ? network : other;
    const list = new BlockList();
    list.addSubnet(network, bits, type);
    const cidr = parseCidr(`${network}/${bits}`);
    assert.ok(cidr);
    assert.equal(networkMatcher([cidr])(ip), list.check(ip, type), `${ip} in ${network}/${bits}`);
  });
  const both = networkMatcher(['0.0.0.0/0'].flatMap((c) => parseCidr(c) ?? []));
  assert.deepEqual([both('192.0.2.1'), both('2001:db8::1')], [true, false], 'an IPv4 network holds no IPv6 address');
  assert.equal(networkMatcher([])('192.0.2.1'), false);
});

test('a network is written the standard short way, with the rest of the address zero', () => {
  check(v6, fc.integer({ min: 1, max: 127 }), (ip, bits) => {
    const text = prefixOf(ip, 24, bits);
    const [address, length] = text.split('/');
    assert.equal(length, String(bits));
    assert.equal(address, canonical(address), 'as the URL standard writes it');
    const cidr = parseCidr(text);
    assert.ok(cidr && networkMatcher([cidr])(ip), `${ip} is in its own network ${text}`);
    assert.equal(prefixOf(address, 24, bits), text, 'the network of its first address is itself');
  });
  assert.equal(prefixOf('192.0.2.1', 32, 64), '192.0.2.1');
});

test('networks that are not one are refused', () => {
  for (const bad of ['10.0.0.0/33', '10.0.0.0/8/8', '/8', 'x/8', '10.0.0.0/', '10.0.0.0/-1', '10.0.0.0/08x', '010.0.0.0/8', '1.2.3.4::/64', '2001:db8::/129', '']) assert.equal(parseCidr(bad), null, bad);
});

test('private networks are the ones nobody can reach across the internet', () => {
  assert.deepEqual(['10.0.0.1', '172.16.0.1', '172.31.255.255', '192.168.1.1', 'fd00::1'].map(isPrivate), Array(5).fill(true));
  assert.deepEqual(['11.0.0.1', '172.15.0.1', '172.32.0.1', '192.169.0.1', '2001:db8::1', 'x'].map(isPrivate), Array(6).fill(false));
});
