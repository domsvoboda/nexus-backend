// Focused regression for the auditable backend source-check plan. It only
// builds and inspects plans; it never runs cargo, a compiler or the native
// regression, and it never starts the service or a real account.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {
  MODES,CONTRACT_DIRECTORY,NATIVE_REGRESSION,assertContractPath,
  enumerateContractTests,buildPlan,assertNoCompilation,planSummary,
} from './source-check-plan.mjs';

const repository=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'../..');
const modulePath=path.join(repository,CONTRACT_DIRECTORY,'source-check-plan.mjs');
const workflowPath=path.join(repository,'.github','workflows','checks.yml');

async function independentContractFiles(){
  const files=[];
  for(const entry of await fs.readdir(path.join(repository,...CONTRACT_DIRECTORY.split('/')),{withFileTypes:true})){
    if(entry.isFile()&&entry.name.endsWith('.test.mjs'))files.push(CONTRACT_DIRECTORY+'/'+entry.name);
  }
  return files.sort();
}

test('the default full plan selects every noncompiling contract test and the native regression',async()=>{
  const expected=await independentContractFiles();
  const plan=await buildPlan({mode:'full'});
  assert.equal(plan.mode,'full');
  assert.deepEqual([...plan.contracts],expected);
  assert.equal(plan.nativeRegression,NATIVE_REGRESSION);
  assert.deepEqual([...plan.skippedNative],[]);
  assert.deepEqual([...await enumerateContractTests()],expected);
  for(const file of plan.contracts)await fs.access(path.join(repository,...file.split('/')));
  await assertNoCompilation(plan.contracts);
  const summary=planSummary(plan).join('\n');
  assert.match(summary,/Source-check mode: full/);
  assert.match(summary,/Native regression selected for the following step: scripts\/test-backend\.mjs/);
  assert.ok(!summary.includes('NOT run'));
});

test('explicit source-only mode runs the same contracts and skips only the native cargo regression',async()=>{
  const expected=await independentContractFiles();
  const plan=await buildPlan({mode:'source-only'});
  assert.equal(plan.mode,'source-only');
  assert.deepEqual([...plan.contracts],expected);
  assert.deepEqual([...plan.skippedNative],[NATIVE_REGRESSION]);
  const summary=planSummary(plan).join('\n');
  assert.match(summary,/Source-check mode: source-only/);
  assert.match(summary,/Native regression NOT run and NOT passed: scripts\/test-backend\.mjs/);
  assert.match(summary,/no account-free cargo regression tests/);
  assert.match(summary,/Native regression coverage remains unverified/);
  assert.ok(!summary.includes('Native regression selected'));
});

test('source-only refuses unreviewed compiling contract invocations',async()=>{
  await assertNoCompilation(await enumerateContractTests());
  const root=await fs.mkdtemp(path.join(os.tmpdir(),'backend-source-check-compiler-'));
  try{
    await fs.mkdir(path.join(root,...CONTRACT_DIRECTORY.split('/')),{recursive:true});
    const fixture=path.join(root,...CONTRACT_DIRECTORY.split('/'),'future.test.mjs');
    const invocation=(tool)=>['execFile','Sync'].join('')+'('+JSON.stringify(tool)+', []);\n';
    await fs.writeFile(fixture,invocation('cargo'));
    await assert.rejects(assertNoCompilation([CONTRACT_DIRECTORY+'/future.test.mjs'],root),/compiling invocations/);
    // A plain mention in an assertion is not an invocation.
    await fs.writeFile(fixture,'assert.match(text, /cargo/);\n');
    await assertNoCompilation([CONTRACT_DIRECTORY+'/future.test.mjs'],root);
    // A noncompiling helper invocation is allowed.
    await fs.writeFile(fixture,invocation('tar'));
    await assertNoCompilation([CONTRACT_DIRECTORY+'/future.test.mjs'],root);
  }finally{await fs.rm(root,{recursive:true,force:true});}
});

test('unknown modes and unsafe contract paths are rejected before running tests',async()=>{
  for(const mode of ['FULL','source-only ','full; echo pwned','source_only','all','',null,undefined])
    await assert.rejects(buildPlan({mode}),/Unsupported source-check mode/);
  for(const mode of ['FULL','full; echo pwned','source_only','']){
    const result=spawnSync(process.execPath,[modulePath,'--run-contracts',mode],{cwd:repository,encoding:'utf8'});
    assert.notEqual(result.status,0,mode);
    assert.match(result.stderr,/Unsupported source-check mode/,mode);
    assert.ok(!result.stdout.includes('Source-check mode: full'),'a rejected mode must not start the full plan');
  }
  const usage=spawnSync(process.execPath,[modulePath],{cwd:repository,encoding:'utf8'});
  assert.notEqual(usage.status,0);
  assert.match(usage.stderr,/Usage: source-check-plan\.mjs/);
  const files=await independentContractFiles();
  for(const file of [
    '../scripts/source-contract.mjs',
    '/scripts/ci/other.test.mjs',
    'scripts/ci/../ci/other.test.mjs',
    'scripts\\ci\\other.test.mjs',
    'scripts/ci/other.mjs',
    'scripts/ci/sub/other.test.mjs',
    ' scripts/ci/other.test.mjs',
  ])await assert.rejects(buildPlan({mode:'full',files:[...files,file]}),
    /Unsafe source contract path|outside scripts\/ci/,file);
  for(const file of await independentContractFiles())assert.equal(assertContractPath(file),file);
});

test('ordinary CI always runs source and account-free native checks, never packages',async()=>{
  const workflow=await fs.readFile(workflowPath,'utf8');
  assert.deepEqual([...MODES],['full','source-only']);
  assert.match(workflow,/pull_request:\n    branches: \[develop, main\]/);
  assert.match(workflow,/push:\n    branches: \[main\]\npermissions:/);
  assert.ok(workflow.includes("cancel-in-progress: ${{ startsWith(github.ref, 'refs/pull/') }}"));
  assert.match(workflow,/node scripts\/ci\/source-check-plan\.mjs --run-contracts full/);
  assert.match(workflow,/node scripts\/test-backend\.mjs/);
  assert.doesNotMatch(workflow,/\bif:|github\.event|GITHUB_EVENT|\[source-only\]|\[skip ci\]|--detect-mode|scripts\/build-backend\.mjs|upload-artifact/);
  const unsupported=spawnSync(process.execPath,[modulePath,'--detect-mode'],{cwd:repository,encoding:'utf8'});
  assert.notEqual(unsupported.status,0);
  assert.equal(unsupported.stdout,'');
});
