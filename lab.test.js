'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const lab = path.join(__dirname, 'lab.js');
function run(mode, data) { const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'blue-range-')); const file = path.join(dir, 'fixture.json'); try { fs.writeFileSync(file, JSON.stringify(data)); return spawnSync(process.execPath, [lab, mode, file], { encoding: 'utf8' }); } finally { fs.rmSync(dir, { recursive: true, force: true }); } }
function output(mode, data) { const r = run(mode, data); assert.equal(r.status, 0, r.stderr); return JSON.parse(r.stdout); }
const event = (id, seconds, user = 'u', host = 'h', action = 'login_failure') => ({ id, time: new Date(Date.UTC(2026, 0, 1) + seconds * 1000).toISOString(), host, user, action });
const failures = [0, 60, 120, 180, 240].map((s, i) => event('f' + i, s));
const rule = (id, src, action) => ({ id, src, dst: '0.0.0.0/0', protocol: 'any', port: 'any', action });
const flow = src => ({ src, dst: '203.0.113.1', protocol: 'tcp', port: 80 });
test('SOC sample produces two expected cases', () => { const data = JSON.parse(fs.readFileSync(path.join(__dirname, 'soc-events.json'), 'utf8')); const cases = output('soc', data); assert.deepEqual(cases.map(c => c.rule), ['repeated-failures', 'success-after-failures']); assert.equal(cases[1].failureCount, 5); assert.deepEqual(cases[1].evidence, ['e1', 'e2', 'e3', 'e4', 'e5', 'e6']); });
test('SOC includes the ten-minute boundary', () => { const cases = output('soc', [...failures, event('s', 600, 'u', 'h', 'login_success')]); assert.deepEqual(cases.map(c => c.rule), ['repeated-failures', 'success-after-failures']); assert.equal(cases[1].failureCount, 5); });
test('SOC excludes an expired failure', () => { const cases = output('soc', [...failures, event('s', 600.001, 'u', 'h', 'login_success')]); assert.deepEqual(cases.map(c => c.rule), ['repeated-failures']); });
test('SOC separates users and hosts', () => { const cases = output('soc', [...failures.slice(0, 4), event('other-user', 250, 'v'), event('other-host', 260, 'u', 'other'), event('s', 270, 'u', 'h', 'login_success')]); assert.deepEqual(cases, []); });
test('network sample passes its three tests', () => { const data = JSON.parse(fs.readFileSync(path.join(__dirname, 'network.json'), 'utf8')); const report = output('network', data); assert.equal(report.tests.length, 3); assert.ok(report.tests.every(t => t.pass)); assert.deepEqual(report.summary, { total: 3, denied: 2 }); });
test('network respects first-match and CIDR edges', () => { const report = output('network', { rules: [rule('block-first', '10.0.0.0/32', 'deny'), rule('allow-net', '10.0.0.0/24', 'allow')], tests: [], flows: [flow('10.0.0.0'), flow('10.0.0.255'), flow('10.0.1.0')] }); assert.deepEqual(report.flows.map(f => [f.verdict.action, f.verdict.rule]), [['deny', 'block-first'], ['allow', 'allow-net'], ['deny', 'default']]); });
test('invalid CIDR fails', () => { const r = run('network', { rules: [rule('bad', '10.0.0.0/33', 'allow')], tests: [], flows: [flow('10.0.0.1')] }); assert.notEqual(r.status, 0); assert.match(r.stderr, /Invalid CIDR/); });
test('invalid SOC timestamp fails', () => { const r = run('soc', [{ id: 'bad', time: 'not-a-time', host: 'h', user: 'u', action: 'login_failure' }]); assert.notEqual(r.status, 0); assert.match(r.stderr, /Invalid SOC event/); });