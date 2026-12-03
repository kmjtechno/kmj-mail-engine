'use strict';
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { test } = require('node:test');
const { resolve } = require('node:path');
const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
const repo = 'kmjtechno/kmj-mail-engine';
function script(file) {
  const yaml = readFileSync(resolve(__dirname, '../.github/workflows', file), 'utf8');
  const lines = yaml.split('          script: |\n')[1];
  assert.ok(lines, 'expected embedded policy script');
  return new AsyncFunction('github', 'context', 'core', 'Buffer',
    lines.split('\n').map(line => line.slice(12)).join('\n'));
}
const gate = script('kmj-author-policy-check.yml');
const reconcile = script('auto-close-prs.yml');
function fixture(kind) {
  const closed = [], failed = [], comments = [], refs = [];
  const author = kind === 'allowed' ? 'mdecimus' : kind === 'bot' || kind === 'fakebot' ? 'example[bot]' : 'external';
  const pr = {number: 42, state: 'open', user: {login: author, type: kind === 'bot' ? 'Bot' : 'User'},
    base: {repo: {full_name: repo}, sha: 'trusted-base'}};
  const listEvents = async () => {}, list = async () => {};
  const github = {rest: {
    repos: {
      getContent: async ({ref}) => {
        refs.push(ref);
        return {data: {type: 'file', encoding: 'base64', content: Buffer.from(kind === 'empty_policy' ? '# empty' : '# trusted\nmdecimus\n').toString('base64')}};
      },
      getCollaboratorPermissionLevel: async ({username}) => {
        if (kind === 'lookup_failure') throw {status: 503};
        return {data: {permission: kind === 'collaborator' || username === 'maintainer' ? 'write' : 'none'}};
      }
    },
    issues: {listEvents, createComment: async p => comments.push(p)},
    pulls: {list, get: async () => ({data: kind === 'changed' ? {...pr, user: {login: 'mdecimus', type: 'User'}} : pr}),
      update: async p => closed.push(p)}
  }, paginate: async f => f === list ? [pr] : kind === 'reopened' ? [{event: 'reopened', actor: {login: 'maintainer'}}] : []};
  const context = {repo: {owner: 'kmjtechno', repo: 'kmj-mail-engine'}, sha: 'trusted-main',
    ref: kind === 'foreign_branch' ? 'refs/heads/feature' : 'refs/heads/main',
    eventName: ['fork_wake','wrong_event'].includes(kind) ? 'workflow_run' : 'schedule',
    payload: {repository: {full_name: repo, default_branch: 'main'}, pull_request: pr,
      workflow_run: {event: kind === 'wrong_event' ? 'push' : 'pull_request', name: 'KMJ author policy check'}}};
  const core = {setFailed: s => failed.push(s), info: () => {}};
  return {github, context, core, closed, failed, comments, refs};
}
for (const kind of ['allowed','collaborator','bot','reopened','denied','fakebot','lookup_failure','empty_policy']) {
  test('read-only gate: ' + kind, async () => {
    const f = fixture(kind);
    const run = () => gate(f.github, f.context, f.core, Buffer);
    if (['lookup_failure','empty_policy'].includes(kind)) await assert.rejects(run);
    else await run();
    assert.equal(f.failed.length, ['denied','fakebot'].includes(kind) ? 1 : 0);
    assert.deepEqual(f.closed, []);
    assert.deepEqual(f.comments, []);
    assert.deepEqual(f.refs, ['trusted-base']);
  });
}
for (const kind of ['allowed','collaborator','bot','reopened','denied','fakebot','lookup_failure','empty_policy','foreign_branch','fork_wake','wrong_event','changed']) {
  test('trusted reconciler: ' + kind, async () => {
    const f = fixture(kind);
    const run = () => reconcile(f.github, f.context, f.core, Buffer);
    if (['lookup_failure','empty_policy','foreign_branch','wrong_event'].includes(kind)) await assert.rejects(run);
    else await run();
    const count = ['denied','fakebot','fork_wake'].includes(kind) ? 1 : 0;
    assert.equal(f.closed.length, count);
    assert.equal(f.comments.length, count);
    if (count) assert.equal(f.closed[0].state, 'closed');
    assert.deepEqual(f.refs, ['foreign_branch','wrong_event'].includes(kind) ? [] : ['trusted-main']);
  });
}
