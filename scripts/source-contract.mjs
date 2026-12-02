import fs from 'node:fs';
import {createHash} from 'node:crypto';
const accountFieldNames = ['credentialFormat', 'minimumLauncher', 'sdkBaseVersion', 'accountStatus'];
const version = value => typeof value === 'string' && /^(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){2}$/.test(value);
export function validateBuildConfig(config) {
  if (config?.schema !== 1 || config.repository !== 'domsvoboda/nexus-backend' ||
      !version(config.version) || !version(config.rust) ||
      !/^[a-f0-9]{64}$/.test(config.cargoLockSha256 ?? '') || !/^linux-run-v\d+$/.test(config.compatibility ?? '') ||
      !/^[a-f0-9]{40}$/.test(config.upstream?.commit ?? '')) throw Error('Invalid backend build configuration');
  const legacy = config.authUi === 'electron' && accountFieldNames.every(key => config[key] === undefined);
  const nexus = config.authUi === 'external-stdio-v1' && config.credentialFormat === 'nexus-portable-v1' &&
    config.accountStatus === 'read-only-stdio-v1' && version(config.minimumLauncher) && version(config.sdkBaseVersion);
  if (!legacy && !nexus) throw Error('Invalid backend distribution channel');
  return config;
}
export function backendDistribution(config) {
  validateBuildConfig(config);
  const nexus = config.authUi === 'external-stdio-v1';
  return {
    nexus,
    tag: `${nexus ? 'nexus-backend' : 'backend'}-v${config.version}`,
    title: `Nexus Backend ${config.version}`,
    packagePrefix: nexus ? 'nexus-backend' : 'xodus-nexus-backend',
    authUi: config.authUi,
    accountFields: nexus ? Object.fromEntries(accountFieldNames.map(key => [key, config[key]])) : {},
    architectures: nexus ? {x64: 'x86_64'} : {x64: 'x86_64', arm64: 'aarch64'},
    cargoFeatures: nexus ? ['--no-default-features', '--features', 'xodus-cli/msixvc2-stage'] : ['--no-default-features', '--features', 'xodus-cli/linux-keyring,xodus-service/linux-keyring'],
  };
}
export function backendBuildMatrix(config) {
  const { architectures } = backendDistribution(config);
  return { include: Object.entries(architectures).map(([arch, suffix]) => ({
    suffix, runner: arch === 'x64' ? 'ubuntu-22.04' : 'ubuntu-22.04-arm',
  })) };
}
export function readBuildConfig(root) {
  const config = validateBuildConfig(JSON.parse(fs.readFileSync(new URL('build-config.json', root))));
  const digest = createHash('sha256').update(fs.readFileSync(new URL('Cargo.lock', root))).digest('hex');
  if (digest !== config.cargoLockSha256) throw Error('Backend Cargo.lock mismatch');
  return config;
}
