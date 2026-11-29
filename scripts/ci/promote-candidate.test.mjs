import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { readBuildConfig, backendDistribution } from '../source-contract.mjs';
import { writeManifest } from './artifact-manifest.mjs';

const root = new URL('../../', import.meta.url);
const script = fileURLToPath(new URL('./promote-candidate.mjs', import.meta.url));
const config = readBuildConfig(root);
const dist = backendDistribution(config);
const digest = (bytes, algo = 'sha256') => createHash(algo).update(bytes).digest('hex');
const commit = 'a'.repeat(40), runId = '123', actor = 'fixture-maintainer', ref = 'refs/heads/main';
const notes = `# ${dist.title}\n\nSynthetic release notes.\n`;
const stub = `#!${process.execPath}
const fs=require('node:fs'), path=require('node:path'), assert=require('node:assert/strict');
const fixture=JSON.parse(fs.readFileSync('fixture.json'));
const args=process.argv.slice(2), [cmd, sub, tag]=args;
const say=x=>console.log(JSON.stringify(x));
const stage=()=>fs.existsSync('stage')?fs.readFileSync('stage','utf8'):'';
const call=args.join(' ');
if (path.basename(process.argv[1])==='git') {
  if (call==='merge-base --is-ancestor '+fixture.commit+' HEAD') process.exit(0);
  if (call==='show '+fixture.commit+':build-config.json') process.stdout.write(fixture.configBytes);
  else if (call==='show HEAD:.github/release-notes/backend-'+fixture.version+'.md') process.stdout.write(fixture.notes);
  else if (call==='show HEAD:.github/release-validation.json') process.stdout.write(fs.readFileSync('.github/release-validation.json','utf8'));
  else throw Error('unexpected git command: '+call);
} else if (cmd==='run' && sub==='download') {
  assert.equal(tag,fixture.runId);
  for (const name of fs.readdirSync('candidate')) fs.copyFileSync(path.join('candidate',name),path.join(args.at(-1),name));
} else if (cmd==='api') {
  const endpoint=args.at(-1);
  if (endpoint.endsWith('/actions/runs/'+fixture.runId)) say({id:+fixture.runId,conclusion:'success',head_branch:'main',head_sha:fixture.commit,event:fixture.runEvent,workflow_id:87,head_repository:{full_name:fixture.repo}});
  else if (endpoint.endsWith('/actions/workflows/87')) say({path:'.github/workflows/backend.yml'});
  else if (endpoint.endsWith('/immutable-releases')) say({enabled:fixture.immutable});
  else if (endpoint.endsWith('/tags?per_page=100')) say([[]]);
  else if (endpoint.endsWith('/releases?per_page=100')) say([stage()==='draft'?[fixture.draft]:[]]);
  else if (endpoint.endsWith('/releases/88') && stage()==='published') say({...fixture.draft,draft:false,immutable:fixture.publishedImmutable});
  else throw Error('unexpected fixture API: '+endpoint);
} else if (cmd==='release' && sub==='create') {
  assert.equal(tag,fixture.draft.tag_name);
  assert.equal(args[args.indexOf('--target')+1],fixture.commit);
  assert.equal(args[args.indexOf('--title')+1],fixture.draft.name);
  assert.equal(args[args.indexOf('--notes')+1],fixture.notes);
  assert.ok(args.includes('--draft')&&args.includes('--latest=false'));
  assert.deepEqual(args.slice(args.indexOf('--target')+2,args.indexOf('--latest=false')).map(name=>path.basename(name)).sort(),fixture.draft.assets.map(asset=>asset.name).sort());
  fs.writeFileSync('stage','draft');
} else if (cmd==='release' && sub==='edit') {
  assert.equal(stage(),'draft');
  assert.equal(tag,fixture.draft.tag_name);
  assert.ok(args.includes('--draft=false')&&args.includes('--latest=false'));
  fs.writeFileSync('stage','published');
} else throw Error('unexpected fixture command: '+call);
`;

async function fixture(options, exercise) {
  const home = await fs.mkdtemp(path.join(os.tmpdir(), 'nexus-promotion-test-'));
  try {
    for (const dir of ['bin','candidate','.github']) await fs.mkdir(path.join(home,dir));
    for (const command of ['git','gh']) await fs.writeFile(path.join(home,'bin',command),stub,{mode:0o700});
    const configBytes = await fs.readFile(new URL('build-config.json',root),'utf8');
    const archive = `${dist.packagePrefix}-${config.version}-linux-x86_64.tar.xz`;
    const binary = 'synthetic archive fixture';
    const metadata = { schema:2,sourceRepository:config.repository,version:config.version,commit,recipeSha256:digest(configBytes),
      compatibility:config.compatibility,authUi:dist.authUi,...dist.accountFields,platform:'linux',arch:'x64',glibc:'glibc 2.35',
      archive,archiveSha512:digest(binary,'sha512'),files:Object.fromEntries(['xodus-cli','xodus-service','LICENSE'].map(name=>[name,digest(name)])) };
    const candidate = path.join(home,'candidate');
    await fs.writeFile(path.join(candidate,archive),binary);
    await fs.writeFile(path.join(candidate,archive.replace('.tar.xz','-source.tar.xz')),'synthetic source');
    await fs.writeFile(path.join(candidate,archive.replace('.tar.xz','.manifest.json')),JSON.stringify(metadata));
    const manifest = await writeManifest('backend',candidate,{ repository:config.repository,commit,runId,ref });
    const manifestSha256 = digest(await fs.readFile(path.join(candidate,'candidate.json')));
    const assets = [...manifest.files,{name:'candidate.json',sha256:manifestSha256}].map(file=>({name:file.name,digest:`sha256:${file.sha256}`}));
    if (options.assetTamper) assets[0].digest = `sha256:${digest('different bytes')}`;
    const draft = { id:88,tag_name:dist.tag,target_commitish:commit,name:dist.title,body:notes,draft:true,prerelease:false,assets };
    await fs.writeFile(path.join(home,'fixture.json'),JSON.stringify({commit,runId,runEvent:options.runEvent ?? 'workflow_dispatch',
      repo:config.repository,version:config.version,notes,configBytes,draft,immutable:options.immutable ?? true,
      publishedImmutable:options.publishedImmutable ?? true}));
    await fs.writeFile(path.join(home,'.github','release-validation.json'),JSON.stringify({schema:1,approvals:[{kind:'backend',
      repository:config.repository,runId,commit,manifestSha256:options.approvalDigest ?? manifestSha256,approved:true,
      approvedBy:actor,notesSha256:digest(notes),evidence:'Synthetic approval fixture only.'}]}));
    const result = spawnSync(process.execPath,[script],{cwd:home,encoding:'utf8',env:{PATH:path.join(home,'bin'),HOME:home,TMPDIR:home,
      GITHUB_REPOSITORY:config.repository,GITHUB_REF:ref,GITHUB_ACTOR:actor,GITHUB_TRIGGERING_ACTOR:options.triggeringActor ?? actor,
      CANDIDATE_KIND:'backend',CANDIDATE_RUN:runId,APPROVE_RELEASE:'true'}});
    const stage = await fs.readFile(path.join(home,'stage'),'utf8').catch(error=>{ if(error.code==='ENOENT')return ''; throw error; });
    exercise(result,stage);
  } finally { await fs.rm(home,{recursive:true,force:true}); }
}

test('native promotion uses only the approved main candidate and publishes a verified draft without setting Latest',async()=>{
  await fixture({},(result,stage)=>{
    assert.equal(result.status,0,result.stderr);
    assert.equal(stage,'published');
    assert.match(result.stdout,/no rebuild performed/);
  });
});

test('native promotion refuses mismatched approvals, actors, build events, mutable settings and changed draft bytes',async()=>{
  for (const [options,expectedStage,error] of [
    [{approvalDigest:digest('unapproved')},'',/No recorded human validation/],
    [{triggeringActor:'another-user'},'',/approved maintainer/],
    [{runEvent:'push'},'',/manually dispatched main build/],
    [{immutable:false},'',/Enable immutable releases/],
    [{assetTamper:true},'draft',/does not match approved Nexus assets/],
    [{publishedImmutable:false},'published',/does not match approved Nexus assets/],
  ]) await fixture(options,(result,stage)=>{
    assert.notEqual(result.status,0,result.stderr);
    assert.match(result.stderr,error);
    assert.equal(stage,expectedStage);
  });
});
