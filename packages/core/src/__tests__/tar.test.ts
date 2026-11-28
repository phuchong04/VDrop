import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import { after, before, describe, it } from 'node:test';
import { createDirectoryTarStream, extractTarStream } from '../tar.js';

function sha256(buf: Uint8Array): string {
  return createHash('sha256').update(buf).digest('hex');
}

describe('Streaming Tar Engine (Zero-Temp Folder Pack & Extract)', () => {
  let workDir = '';

  before(async () => {
    workDir = await mkdtemp(join(tmpdir(), 'vdrop-tar-'));
  });

  after(async () => {
    if (workDir) {
      await rm(workDir, { recursive: true, force: true });
    }
  });

  it('packs and extracts nested folders, empty files, and >100-char paths bit-for-bit', async () => {
    const srcRoot = join(workDir, 'src-project');
    const nestedLong = join(
      srcRoot,
      'very-long-directory-segment-for-pax-and-ustar-validation',
      'another-nested-segment-that-pushes-the-relative-path-past-one-hundred-characters',
    );
    const emptyDir = join(srcRoot, 'empty-dir');
    await mkdir(nestedLong, { recursive: true });
    await mkdir(emptyDir, { recursive: true });

    const f1Data = randomBytes(700 * 1024 + 123);
    const f2Data = Buffer.alloc(0);
    const f3Data = randomBytes(12_345);

    await writeFile(join(srcRoot, 'root.bin'), f1Data);
    await writeFile(join(srcRoot, 'empty.txt'), f2Data);
    await writeFile(join(nestedLong, 'deep-asset.dat'), f3Data);

    const outDir = join(workDir, 'extracted');
    const stats = await extractTarStream(
      createDirectoryTarStream(srcRoot, { rootFolderName: 'src-project' }),
      outDir,
    );

    assert.equal(stats.filesExtracted, 3);
    assert.ok(stats.directoriesCreated >= 2);
    assert.equal(
      sha256(await readFile(join(outDir, 'src-project', 'root.bin'))),
      sha256(f1Data),
    );
    assert.equal((await readFile(join(outDir, 'src-project', 'empty.txt'))).length, 0);
    assert.equal(
      sha256(
        await readFile(
          join(
            outDir,
            'src-project',
            'very-long-directory-segment-for-pax-and-ustar-validation',
            'another-nested-segment-that-pushes-the-relative-path-past-one-hundred-characters',
            'deep-asset.dat',
          ),
        ),
      ),
      sha256(f3Data),
    );
  });

  it('rejects path traversal attacks in tar headers', async () => {
    // Build a malicious minimal tar header with '../evil.txt'
    const header = Buffer.alloc(512);
    header.write('../evil.txt', 0, 'utf8');
    header.write('0000644\0', 100, 'ascii');
    header.write('0000000\0', 108, 'ascii');
    header.write('0000000\0', 116, 'ascii');
    header.write('00000000000\0', 124, 'ascii');
    header.write('00000000000\0', 136, 'ascii');
    header.fill(0x20, 148, 156);
    header[156] = '0'.charCodeAt(0);
    header.write('ustar', 257, 5, 'ascii');
    header.write('00', 263, 2, 'ascii');
    let sum = 0;
    for (let i = 0; i < 512; i++) sum += header[i]!;
    header.write(sum.toString(8).padStart(6, '0'), 148, 6, 'ascii');
    header[154] = 0;
    header[155] = 0x20;

    const malStream = Readable.from([header, Buffer.alloc(1024)]);
    await assert.rejects(
      extractTarStream(malStream, join(workDir, 'safe-out')),
      /Unsafe path traversal/,
    );
  });
});
