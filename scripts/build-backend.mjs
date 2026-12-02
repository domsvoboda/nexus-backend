// Build one pinned backend candidate. Never starts auth, a service or a game.
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { availableParallelism } from 'node:os';
import { backendDistribution } from './source-contract.mjs';
import { backendOfflineCargoConfig, backendSourceArchiveArgs } from './backend-source-archive.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const args = process.argv.slice(2);
const option = (name, fallback) => { const i = args.indexOf(name); return i < 0 ? fallback : args[i + 1]; };
const work = path.resolve(option('--work', 'backend-build'));
const output = path.resolve(option('--output', 'backend-release'));
const target = path.resolve(option('--target-dir', path.join(work, 'target')));
const lockBytes = await fs.readFile(path.join(root, 'build-config.json'));
const lock = JSON.parse(lockBytes);
const distribution = backendDistribution(lock);
const { authUi, cargoFeatures: features } = distribution;
const archSuffix = distribution.architectures[process.arch];
if (process.platform !== 'linux' || !archSuffix) throw Error('Unsupported platform or architecture for this backend channel');
const sha = (data, algorithm = 'sha256') => createHash(algorithm).update(data).digest('hex');
const git = args => execFileSync('git', args, {cwd:root, encoding:'utf8'}).trim();
const commit = git(['rev-parse', 'HEAD']);
if (!/^[a-f0-9]{40}$/.test(commit) || git(['status', '--porcelain', '--untracked-files=no']))
  throw Error('Build only a clean committed backend source');
if (sha(await fs.readFile(path.join(root, 'Cargo.lock'))) !== lock.cargoLockSha256) throw Error('Backend Cargo.lock mismatch');
await fs.mkdir(work);
await fs.mkdir(output);
const source = path.join(work, 'source');
const command = (tool, argv, capture = false) => execFileSync(tool, argv, {
  cwd: source, stdio: capture ? 'pipe' : 'inherit', encoding: 'utf8', maxBuffer: 20 * 1024 * 1024,
  env: { ...process.env, CARGO_TARGET_DIR: target, CARGO_BUILD_JOBS: process.env.CARGO_BUILD_JOBS ?? String(availableParallelism()) },
});
// Compile a fresh checkout of the exact commit, never untracked checkout files.
execFileSync('git', ['clone', '--no-checkout', '--no-hardlinks', '--no-local', root, source], {stdio:'inherit'});
command('git', ['checkout', '--detach', commit]);
if (command('git', ['rev-parse', 'HEAD'], true).trim() !== commit ||
    sha(await fs.readFile(path.join(source, 'build-config.json'))) !== sha(lockBytes)) throw Error('Backend source identity mismatch');
const offline = args.includes('--offline') ? ['--offline'] : [];
const rustc = command('rustc', ['--version'], true).trim();
if (!rustc.startsWith(`rustc ${lock.rust} `)) throw Error(`Use the locked Rust toolchain ${lock.rust}`);
command(process.execPath, [path.join(source, 'scripts/test-backend.mjs'), ...offline]);
command('cargo', ['build', '--release', '--locked', ...offline, ...features, '-p', 'xodus-cli', '-p', 'xodus-service']);
const name = `${distribution.packagePrefix}-${lock.version}-linux-${archSuffix}`;
const bundle = path.join(work, name);
await fs.mkdir(bundle);
const files = {};
for (const file of ['xodus-cli', 'xodus-service', 'LICENSE']) {
  const origin = file === 'LICENSE' ? path.join(source, file) : path.join(target, 'release', file);
  const staged = path.join(bundle, file);
  await fs.copyFile(origin, staged);
  if (file !== 'LICENSE') await fs.chmod(staged, 0o755);
  files[file] = sha(await fs.readFile(staged));
}
const cli = path.join(bundle, 'xodus-cli');
for (const binary of ['xodus-cli', 'xodus-service']) {
  const staged = path.join(bundle, binary);
  const file = await fs.open(staged, 'r');
  const header = Buffer.alloc(64);
  try { await file.read(header, 0, header.length, 0); } finally { await file.close(); }
  if (header.subarray(0,4).toString('hex') !== '7f454c46' || header[4] !== 2 || header[5] !== 1 || header.readUInt16LE(18) !== {x64:62,arm64:183}[process.arch])
    throw Error('Backend ELF architecture mismatch: ' + binary);
  const libraries = command('readelf', ['-d', staged], true);
  if (/lib(?:gtk|webkit|soup|javascriptcore)/i.test(libraries)) throw Error(`Headless ${binary} links a native webview library`);
  if (distribution.nexus && /lib(?:dbus-1|X11)\.so/.test(libraries)) throw Error(`Portable ${binary} links a desktop keyring library`);
}
const help = command(cli, ['--help'], true);
if (!help.includes('--external-webview-stdio')) throw Error('External sign-in capability missing');
const commands = ['account', 'login', 'logout', 'download', 'streaming', 'run', 'offline-pc', 'resolve-package', 'game-activity', 'achievements', 'social'];
if (!distribution.nexus) commands.push('keyring-unlock', 'keyring-create', 'keyring-session-stop');
for (const name of commands) {
  if (!new RegExp(`^\\s{2}${name}\\s{2,}`, 'm').test(help)) throw Error(`Backend lacks ${name}`);
}
if (!command(cli, ['run', '--help'], true).includes('--materialize-chain')) throw Error('Launch-chain support missing');
const launchHelp = command(cli, ['run', '--help'], true);
for (const flag of ['--license-cache', '--offline']) if (!launchHelp.includes(flag)) throw Error('Offline launch capability missing: ' + flag);
if (!command(cli, ['offline-pc', '--help'], true).includes('--license-cache')) throw Error('Offline revocation capability missing');
if (!command(cli, ['resolve-package', '--help'], true).includes('--include-dlc')) throw Error('Managed DLC selection capability missing');
const streamingHelp = command(cli, ['streaming', '--help'], true);
if (!streamingHelp.includes('Nexus capabilities: update-recovery-v1')) throw Error('Durable update recovery capability missing');
if (distribution.nexus && !streamingHelp.split(/\r?\n/).includes('Nexus capabilities: msixvc2-fresh-v1'))
  throw Error('Fresh MSIXVC2 staging capability missing');
for (const flag of ['--progress-json', '--control-stdin', '--selected-content-id', '--download-limit-kib']) {
  if (!streamingHelp.includes(flag)) throw Error(`Structured download capability missing: ${flag}`);
}
// xodus-service has no --help parser; validate it without starting a service or authentication.
if (distribution.nexus) {
  if (command(cli, ['--version'], true).trim() !== `xodus-cli ${lock.version}`) throw Error('CLI package version mismatch');
  const home = await fs.mkdtemp(path.join(work, 'nexus-provider-fixture-'));
  const env = {
    ...Object.fromEntries(['HOME','XDG_CONFIG_HOME','XDG_STATE_HOME','XDG_DATA_HOME','XDG_CACHE_HOME','XDG_RUNTIME_DIR','TMPDIR'].map(key => [key,home])),
    DBUS_SESSION_BUS_ADDRESS: `unix:path=${path.join(home, 'absent-bus')}`,
    SSL_CERT_FILE: path.join(home, 'absent-ca-file'),
    SSL_CERT_DIR: path.join(home, 'absent-ca-dir'),
  };
  const query = (...args) => JSON.parse(execFileSync(cli, ['--credential-store','portable','--profile','ci-fixture',...args], {
    cwd: home, encoding: 'utf8', timeout: 5000, maxBuffer: 65536, env,
  }));
  const noWrites = async () => {
    if ((await fs.readdir(home)).length !== 0) throw Error('The read-only backend probe wrote to the empty fixture');
  };
  const view = query('--provider-status');
  if (view.schema !== 1 || view.provider !== 'portable' || view.state !== 'ready' || view.code !== 'credential-provider-ready')
    throw Error('Portable provider probe failed');
  await noWrites();
  const account = query('account', '--json');
  if (account.stored !== false || account.username !== null || account.player !== null)
    throw Error('Portable read-only account probe failed');
  await noWrites();
  await fs.rmdir(home);
}
command('tar', ['-cJf', path.join(output, `${name}.tar.xz`), '-C', work, name]);
// Include vendored registry/Git dependency sources and offline Cargo config,
// alongside patched upstream source, GPL license, recipe and build tooling.
const config = command('cargo', ['vendor', '--locked', ...offline, 'vendor'], true);
const originalCargoConfig = await fs.readFile(path.join(source, '.cargo/config.toml'), 'utf8').catch(error => {
  if (error.code === 'ENOENT') return '';
  throw error;
});
await fs.mkdir(path.join(source, '.cargo'), { recursive: true });
await fs.writeFile(path.join(source, '.cargo/config.toml'), backendOfflineCargoConfig(originalCargoConfig, config));
const recipe = path.join(work, 'recipe');
await fs.mkdir(recipe);
await fs.copyFile(path.join(root, 'build-config.json'), path.join(recipe, 'build-config.json'));
await fs.writeFile(path.join(recipe, 'source.json'), JSON.stringify({repository:lock.repository, commit}, null, 2)+'\n');
await fs.writeFile(path.join(recipe, 'BUILD.txt'), `Backend source and vendored dependencies.\nSource: ${lock.repository}@${commit}\nRust ${lock.rust}; cargo build --locked --offline --release ${features.join(' ')} -p xodus-cli -p xodus-service from source/.\nRun node scripts/test-backend.mjs --offline for account-free regressions.\nAuthentication UI: ${authUi}.\nNative dependencies and packaging: source/docs/BUILD.md.\nGPL-3.0; dependency licenses retained in vendor/.\n`);
command('tar', backendSourceArchiveArgs(path.join(output, `${name}-source.tar.xz`), work));
for (const archive of [`${name}.tar.xz`, `${name}-source.tar.xz`]) {
  await fs.writeFile(path.join(output, archive.replace('.tar.xz', '.sha512sum')), `${sha(await fs.readFile(path.join(output, archive)), 'sha512')}  ${archive}\n`);
}
const manifest = {
  schema: 2, sourceRepository: lock.repository, version: lock.version, commit, recipeSha256: sha(lockBytes), compatibility: lock.compatibility, authUi, ...distribution.accountFields,
  platform: 'linux', arch: process.arch, archive: `${name}.tar.xz`,
  archiveSha512: sha(await fs.readFile(path.join(output, `${name}.tar.xz`)), 'sha512'), files,
  rustc, glibc: command('getconf', ['GNU_LIBC_VERSION'], true).trim(),
};
await fs.writeFile(path.join(output, `${name}.manifest.json`), JSON.stringify(manifest, null, 2) + '\n');
console.log(`Built ${name}; source, binaries and SHA-512 provenance recorded. No account/service/game started.`);
