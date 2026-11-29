import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { releaseNotesRef, assertApprovedReleaseNotes } from './release-notes-policy.mjs';
const commit = 'a'.repeat(40), notes = '# Release\n\nReviewed notes.\n';
const approval = { notesSha256: createHash('sha256').update(notes).digest('hex') };
test('digest-approved notes use promotion metadata for every component without rebuilding', () => {
  for (const kind of ['launcher', 'backend', 'runtime']) {
    assert.equal(releaseNotesRef(kind, commit, approval), 'HEAD');
    assert.doesNotThrow(() => assertApprovedReleaseNotes(notes, approval));
  }
});
test('older approvals retain their original notes source', () => {
  for (const kind of ['launcher', 'backend']) assert.equal(releaseNotesRef(kind, commit, {}), commit);
  assert.equal(releaseNotesRef('runtime', commit, {}), 'HEAD');
  assert.doesNotThrow(() => assertApprovedReleaseNotes(notes, {}));
});
test('edited, empty or malformed approved text fails closed', () => {
  assert.throws(() => assertApprovedReleaseNotes(`${notes}Extra text.`, approval));
  for (const value of ['', '   ', undefined]) assert.throws(() => assertApprovedReleaseNotes(value, approval));
  for (const digest of [null, false, 1, '', 'g'.repeat(64), 'a'.repeat(63)]) {
    assert.throws(() => releaseNotesRef('launcher', commit, { notesSha256: digest }));
    assert.throws(() => assertApprovedReleaseNotes(notes, { notesSha256: digest }));
  }
});
test('invalid component or candidate selection is rejected', () => {
  assert.throws(() => releaseNotesRef('other', commit, approval));
  assert.throws(() => releaseNotesRef('launcher', 'main', approval));
});
test('promotion uses validated channel and title without switching asset bytes', () => {
  const source = fs.readFileSync(new URL('./promote-candidate.mjs', import.meta.url), 'utf8');
  assert.ok(source.includes('const { tag, title: releaseTitle, nexus } = backendDistribution(config);'));
  assert.ok(source.includes('`repos/${repo}/immutable-releases`'));
  assert.ok(source.includes("'--latest=false'"));
  assert.match(source, /path\.join\(directory, 'candidate\.json'\)/);
  assert.match(source, /'--target', run\.head_sha/);
  assert.match(source, /manifest\.files\.map\(file => path\.join\(directory, file\.name\)\)/);
});
