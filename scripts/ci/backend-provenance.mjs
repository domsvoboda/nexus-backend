import fs from 'node:fs/promises';
import path from 'node:path';
import { backendDistribution } from '../source-contract.mjs';

export function validateBackendProvenance(metadata, filename, config, commit, recipeHash) {
  const distribution = backendDistribution(config);
  const suffix = Object.hasOwn(distribution.architectures, metadata?.arch) ? distribution.architectures[metadata.arch] : undefined;
  if (metadata?.schema !== 2 || metadata.sourceRepository !== config.repository ||
      metadata.version !== config.version || metadata.commit !== commit || metadata.recipeSha256 !== recipeHash ||
      metadata.compatibility !== config.compatibility || metadata.authUi !== distribution.authUi || metadata.platform !== 'linux' ||
      ['credentialFormat', 'minimumLauncher', 'sdkBaseVersion', 'accountStatus'].some(key => metadata[key] !== distribution.accountFields[key]) ||
      (distribution.nexus && metadata.glibc !== 'glibc 2.35') ||
      !suffix || metadata.archive !== `${distribution.packagePrefix}-${config.version}-linux-${suffix}.tar.xz` ||
      filename !== metadata.archive.replace('.tar.xz', '.manifest.json') ||
      !/^[a-f0-9]{128}$/.test(metadata.archiveSha512 ?? '') ||
      !metadata.files || Object.keys(metadata.files).sort().join(',') !== 'LICENSE,xodus-cli,xodus-service' ||
      Object.values(metadata.files).some(value => typeof value !== 'string' || !/^[a-f0-9]{64}$/.test(value)))
    throw Error('Backend source provenance mismatch');
}

// The caller has already verified the candidate index and actual asset bytes.
export async function validateBackendCandidate(directory, manifest, config, commit, recipeHash) {
  const metadataFiles = manifest.files.filter(file => file.name.endsWith('.manifest.json'));
  if (metadataFiles.length === 0 || (backendDistribution(config).nexus && metadataFiles.length !== 1))
    throw Error('Incorrect backend candidate architecture set');
  for (const file of metadataFiles) {
    const metadata = JSON.parse(await fs.readFile(path.join(directory, file.name), 'utf8'));
    validateBackendProvenance(metadata, file.name, config, commit, recipeHash);
    const checksumFile = manifest.files.find(entry => entry.name === metadata.archive.replace('.tar.xz', '.sha512sum'));
    if (!checksumFile || (await fs.readFile(path.join(directory, checksumFile.name), 'utf8')).trim() !== `${metadata.archiveSha512}  ${metadata.archive}`)
      throw Error('Backend archive identity mismatch');
  }
}
