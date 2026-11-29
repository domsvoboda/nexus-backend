// Manual promotion only: download and verify tested bytes, never rebuild.
import fs from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import os from 'node:os';
import { verifyManifest } from './artifact-manifest.mjs';
import { backendDistribution, validateBuildConfig } from '../source-contract.mjs';
import { validateBackendCandidate } from './backend-provenance.mjs';
import { releaseNotesRef, assertApprovedReleaseNotes } from './release-notes-policy.mjs';
const kind = process.env.CANDIDATE_KIND, runId = process.env.CANDIDATE_RUN;
const repo = process.env.GITHUB_REPOSITORY;
if (process.env.GITHUB_REF !== 'refs/heads/main' || process.env.APPROVE_RELEASE !== 'true') throw Error('Explicit main-branch release authorization required');
if (kind !== 'backend' || !/^\d+$/.test(runId ?? '') || repo !== 'domsvoboda/nexus-backend') throw Error('Invalid promotion selection');
const command = (tool, args) => execFileSync(tool, args, { encoding: 'utf8', maxBuffer: 4 * 1024 * 1024 });
const run = JSON.parse(command('gh', ['api', `repos/${repo}/actions/runs/${runId}`]));
const workflow = JSON.parse(command('gh', ['api', `repos/${repo}/actions/workflows/${run.workflow_id}`]));
if (String(run.id) !== runId || run.conclusion !== 'success' || run.head_branch !== 'main' || !['push', 'workflow_dispatch'].includes(run.event) ||
    run.head_repository?.full_name !== repo || workflow.path !== '.github/workflows/backend.yml' ||
    !/^[a-f0-9]{40}$/.test(run.head_sha ?? '')) throw Error('Not a successful main candidate build');
command('git', ['merge-base', '--is-ancestor', run.head_sha, 'HEAD']);
const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'nexus-promotion-'));
try {
  command('gh', ['run', 'download', runId, '--repo', repo, '--name', 'nexus-backend', '--dir', directory]);
  const manifest = await verifyManifest(directory, { kind, repository: repo, commit: run.head_sha, runId, ref: 'refs/heads/main' });
  const candidatePath = path.join(directory, 'candidate.json');
  const hash = createHash('sha256').update(await fs.readFile(candidatePath)).digest('hex');
  const approvals = JSON.parse(command('git', ['show', 'HEAD:.github/release-validation.json']));
  const approval = approvals.schema === 1 && approvals.approvals?.find(item => item.kind === kind && item.runId === runId &&
    item.commit === run.head_sha && item.manifestSha256 === hash && item.approved === true && item.approvedBy === process.env.GITHUB_ACTOR &&
    typeof item.evidence === 'string' && item.evidence.trim().length > 0);
  if (!approval) throw Error('No recorded human validation for this exact artifact');
  const configBytes = command('git', ['show', `${run.head_sha}:build-config.json`]);
  const config = validateBuildConfig(JSON.parse(configBytes));
  const recipeHash = createHash('sha256').update(configBytes).digest('hex');
  await validateBackendCandidate(directory, manifest, config, run.head_sha, recipeHash);
  const { tag, title: releaseTitle, nexus } = backendDistribution(config);
  if (nexus && (run.event !== 'workflow_dispatch' || approval.repository !== repo ||
      !/^[a-f0-9]{64}$/.test(approval.notesSha256 ?? '') || approval.approvedBy !== process.env.GITHUB_TRIGGERING_ACTOR))
    throw Error('Nexus releases require the approved maintainer, exact notes and a manually dispatched main build');
  const requireImmutability = () => {
    if (JSON.parse(command('gh', ['api', `repos/${repo}/immutable-releases`])).enabled !== true)
      throw Error('Enable immutable releases before publishing to the Nexus channel');
  };
  if (nexus) requireImmutability();
  const notesPath = `.github/release-notes/backend-${config.version}.md`;
  const notes = command('git', ['show', `${releaseNotesRef(kind, run.head_sha, approval)}:${notesPath}`]);
  assertApprovedReleaseNotes(notes, approval);
  // One new release per tag. Never edit an existing release or replace assets.
  const existing = JSON.parse(command('gh', ['api', '--paginate', '--slurp', `repos/${repo}/releases?per_page=100`]));
  if (existing.flat().some(item => item.tag_name === tag)) throw Error('Release already exists');
  const tags = JSON.parse(command('gh', ['api', '--paginate', '--slurp', `repos/${repo}/tags?per_page=100`]));
  if (tags.flat().some(item => item.name === tag)) throw Error('Tag already exists');
  command('gh', ['release', 'create', tag, '--repo', repo, '--target', run.head_sha,
    ...manifest.files.map(file => path.join(directory, file.name)), candidatePath,
    '--latest=false', ...(nexus ? ['--draft'] : []), '--title', releaseTitle, '--notes', notes]);
  if (nexus) {
    const expected = new Map([...manifest.files, { name: 'candidate.json', sha256: hash }]
      .map(file => [file.name, `sha256:${file.sha256}`]));
    const assertReleaseAssets = (release, draft) => {
      if (release.tag_name !== tag || release.target_commitish !== run.head_sha || release.name !== releaseTitle || release.body !== notes ||
          release.draft !== draft || release.prerelease !== false || (!draft && release.immutable !== true) ||
          !Array.isArray(release.assets) || release.assets.length !== expected.size ||
          new Set(release.assets.map(asset => asset.name)).size !== expected.size ||
          release.assets.some(asset => !expected.has(asset.name) || expected.get(asset.name) !== asset.digest))
        throw Error('GitHub release does not match approved Nexus assets or release state');
    };
    const releases = JSON.parse(command('gh', ['api', '--paginate', '--slurp', `repos/${repo}/releases?per_page=100`])).flat();
    const draft = releases.filter(release => release.tag_name === tag);
    if (draft.length !== 1 || !Number.isSafeInteger(draft[0].id)) throw Error('Cannot identify the uploaded Nexus release draft');
    assertReleaseAssets(draft[0], true);
    requireImmutability();
    command('gh', ['release', 'edit', tag, '--repo', repo, '--draft=false', '--latest=false']);
    assertReleaseAssets(JSON.parse(command('gh', ['api', `repos/${repo}/releases/${draft[0].id}`])), false);
  }
  console.log(`Promoted approved ${kind} candidate ${runId} as ${tag}; no rebuild performed.`);
} finally { await fs.rm(directory, { recursive: true, force: true }); }
