'use strict';
// Offline SOC and policy analysis: no network access or firewall changes.
const fs = require('node:fs');

function ipv4(value) {
    const parts = String(value).split('.');
    if (parts.length !== 4 || parts.some(p => !/^\d{1,3}$/.test(p) || Number(p) > 255)) throw new Error(`Invalid IPv4: ${value}`);
    return parts.reduce((n, p) => (n * 256 + Number(p)) >>> 0, 0);
}

function inCidr(address, cidr) {
    const pieces = String(cidr).split('/');
    if (pieces.length !== 2 || !/^\d{1,2}$/.test(pieces[1]) || Number(pieces[1]) > 32) throw new Error(`Invalid CIDR: ${cidr}`);
    const prefix = Number(pieces[1]);
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    return (ipv4(address) & mask) === (ipv4(pieces[0]) & mask);
}

function readJson(path) { return JSON.parse(fs.readFileSync(path, 'utf8')); }
function matches(rule, flow) {
    return inCidR(flow.src, rule.src) && inCidR(flow.dst, rule.dst) &&
        (rule.protocol === 'any' || rule.protocol === flow.protocol) &&
        (rule.port === 'any' || Number(rule.port) === Number(flow.port));
}

function verdict(rules, flow) {
    const rule = rules.find(r => matches(r, flow));
    return rule ? { action: rule.action, rule: rule.id } : { action: 'deny', rule: 'default' };
}

function network(data) {
    const tests = data.tests.map(t => ({ name: t.name, expected: t.expected, actual: verdict(data.rules, t.flow), pass: verdict(data.rules, t.flow).action === t.expected }));
    const flows = data.flows.map(flow => ({ ...flow, verdict: verdict(data.rules, flow) }));
    return { tests, flows, summary: { total: flows.length, denied: flows.filter(f => f.verdict.action === 'deny').length } };
}

function caseFor(events, event) {
    const time = Date.parse(event.time);
    const failures = events.filter(f => f.action === 'login_failure' && f.host === event.host && f.user === event.user &&
        Date.parse(f.time) <= time && time - Date.parse(f.time) <= 600000);
    return {
        rule: event.action === 'login_success' ? 'success-after-failures' : 'repeated-failures',
        host: event.host, user: event.user, time: event.time, failureCount: failures.length,
        evidence: failures.map(f => f.id).concat(event.action === 'login_success' ? [event.id] : []),
        status: 'open', nextStep: 'Validate the activity and review host context before responding.'
    };
}

function soc(events) {
    if (!Array.isArray(events) || events.some(e => !e.id || !e.host || !e.user || !Number.isFinite(Date.parse(e.time)))) throw new Error('Invalid SOC event');
    return events.filter(e => ['login_failure', 'login_success'].includes(e.action)).map(e => caseFor(events, e)).filter(c => c.rule === 'repeated-failures' ? c.failureCount === 5 : c.failureCount >= 5);
}

const [mode, path] = process.argv.slice(2);
if (!path || !['soc', 'network'].includes(mode)) throw new Error('Usage: node lab.js soc|network input.json');
console.log(JSON.stringify(mode === 'soc' ? soc(readJson(path)) : network(readJson(path)), null, 2));