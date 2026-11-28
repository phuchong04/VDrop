import { execFileSync } from 'node:child_process';
import { copyFileSync, chmodSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { build } from 'esbuild';

const SEA_FUSE = 'NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2';

function getBinaryName() {
  const platform =
    process.platform === 'win32'
      ? 'win'
      : process.platform === 'darwin'
        ? 'macos'
        : process.platform;
  const ext = process.platform === 'win32' ? '.exe' : '';
  return `vdrop-${platform}-${process.arch}${ext}`;
}

async function main() {
  const rootDir = resolve(process.cwd());
  const outDir = join(rootDir, 'dist-release');
  rmSync(outDir, { recursive: true, force: true });
  mkdirSync(outDir, { recursive: true });

  const bundlePath = join(outDir, 'vdrop.cjs');
  const blobPath = join(outDir, 'sea-prep.blob');
  const seaConfigPath = join(outDir, 'sea-config.json');
  const binPath = join(outDir, getBinaryName());

  console.log('[1/4] Bundling VDrop CLI with esbuild...');
  await build({
    entryPoints: [join(rootDir, 'packages/cli/src/bin.ts')],
    bundle: true,
    platform: 'node',
    target: 'node20',
    format: 'cjs',
    outfile: bundlePath,
    minify: true,
    sourcemap: false,
    // Resolve workspace packages directly from TypeScript sources
    alias: {
      '@vdrop/core': join(rootDir, 'packages/core/src/index.ts'),
      '@vdrop/transport': join(rootDir, 'packages/transport/src/index.ts'),
      '@vdrop/relay': join(rootDir, 'packages/relay/src/index.ts'),
    },
  });

  console.log('[2/4] Generating Node SEA preparation blob...');
  writeFileSync(
    seaConfigPath,
    JSON.stringify(
      {
        main: bundlePath,
        output: blobPath,
        disableExperimentalSEAWarning: true,
        useCodeCache: false,
      },
      null,
      2,
    ),
  );
  execFileSync(process.execPath, ['--experimental-sea-config', seaConfigPath], {
    stdio: 'inherit',
  });

  console.log(`[3/4] Injecting SEA blob into ${binPath}...`);
  copyFileSync(process.execPath, binPath);

  if (process.platform === 'darwin') {
    execFileSync('codesign', ['--remove-signature', binPath], { stdio: 'inherit' });
  }

  const postjectCli = join(rootDir, 'node_modules', 'postject', 'dist', 'cli.js');
  const postjectArgs = [
    postjectCli,
    binPath,
    'NODE_SEA_BLOB',
    blobPath,
    '--sentinel-fuse',
    SEA_FUSE,
    '--overwrite',
  ];
  if (process.platform === 'darwin') {
    postjectArgs.push('--macho-segment-name', 'NODE_SEA');
  }

  execFileSync(process.execPath, postjectArgs, {
    stdio: 'inherit',
  });

  if (process.platform === 'darwin') {
    execFileSync('codesign', ['--sign', '-', binPath], { stdio: 'inherit' });
  }
  if (process.platform !== 'win32') {
    chmodSync(binPath, 0o755);
  }

  console.log('[4/4] Verifying standalone binary...');
  const ver = execFileSync(binPath, ['--version'], { encoding: 'utf8' }).trim();
  console.log(`Built standalone executable: ${binPath} (${ver})`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
