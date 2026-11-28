// Run by tests/test_clusters_page.py with node: argv[2] = static dir. Pure functions only (no DOM).
'use strict';
const assert = require('assert');
const path = require('path');
const C = require(path.join(process.argv[2], 'clusters.js'));
let checks = 0;
const test = (name, fn) => { try { fn(); } catch (e) { e.message = `${name}: ${e.message}`; throw e; } checks += 1; };

test('the headline says how many and who leads, and says so when no conductor was reported', () => {
  assert.strictEqual(C.headline({ size: 3, conductor_ip: '10.0.0.1', vc_ip: null }), '3 access points, conductor 10.0.0.1');
  assert.strictEqual(C.headline({ size: 1, conductor_ip: '10.0.0.1', vc_ip: '10.0.0.9' }), '1 access point, conductor 10.0.0.1, cluster IP 10.0.0.9');
  assert.strictEqual(C.headline({ size: 1, conductor_ip: null, vc_ip: null }), '1 access point (standalone: no conductor address reported)');
});

test('a warning outranks notes, and no findings is its own state', () => {
  assert.strictEqual(C.worst([]), 'ok');
  assert.strictEqual(C.worst([{ severity: 'info' }]), 'info');
  assert.strictEqual(C.worst([{ severity: 'info' }, { severity: 'warning' }]), 'warning');
});

console.log(`clusters: ${checks} checks passed`);
