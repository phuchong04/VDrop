import type { ConnectionMode, TransferProgress, TransferSummary } from '@vdrop/transport';

const ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  cyan: '\x1b[36m',
  red: '\x1b[31m',
} as const;

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let val = bytes / 1024;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return `${val.toFixed(2)} ${units[idx]!}`;
}

export function formatDuration(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return '--:--';
  const total = Math.ceil(seconds);
  const mins = Math.floor(total / 60);
  const secs = total % 60;
  return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
}

export function formatModeBadge(mode: ConnectionMode): string {
  if (mode === 'DIRECT P2P') {
    return `${ANSI.green}● DIRECT P2P${ANSI.reset}`;
  }
  return `${ANSI.yellow}● E2EE RELAY${ANSI.reset}`;
}

export class LiveProgressRenderer {
  private lastRenderMs = 0;
  private hasDrawnLine = false;
  private readonly isTty = Boolean(process.stdout.isTTY);

  public update(progress: TransferProgress): void {
    const now = Date.now();
    if (progress.phase === 'transferring' && now - this.lastRenderMs < 80) {
      return;
    }
    this.lastRenderMs = now;

    const badge = formatModeBadge(progress.mode);
    const total = Math.max(1, progress.totalBytes);
    const ratio = Math.min(1, Math.max(0, progress.transferredBytes / total));
    const percent = (ratio * 100).toFixed(1);

    const barWidth = 24;
    const filled = Math.round(ratio * barWidth);
    const bar = `${ANSI.cyan}${'█'.repeat(filled)}${ANSI.dim}${'░'.repeat(barWidth - filled)}${ANSI.reset}`;

    const speed =
      progress.bytesPerSecond > 0 ? `${formatBytes(progress.bytesPerSecond)}/s` : '--/s';
    const remainingBytes = Math.max(0, progress.totalBytes - progress.transferredBytes);
    const etaSec =
      progress.bytesPerSecond > 0 ? remainingBytes / progress.bytesPerSecond : Number.NaN;
    const deltaPart =
      progress.deltaSavedRatio > 0
        ? ` | ${ANSI.green}Delta Saved: ${(progress.deltaSavedRatio * 100).toFixed(1)}%${ANSI.reset}`
        : '';

    let line: string;
    if (progress.phase === 'scanning') {
      line = `${badge}  ${ANSI.dim}Scanning & chunking (FastCDC)...${ANSI.reset}`;
    } else if (progress.phase === 'verifying') {
      line = `${badge}  [${bar}] 100.0% | Verifying SHA-256...`;
    } else {
      line = `${badge}  [${bar}] ${percent.padStart(5)}% | ${formatBytes(progress.transferredBytes)}/${formatBytes(progress.totalBytes)} | ${speed} | ETA ${formatDuration(etaSec)}${deltaPart}`;
    }

    if (this.isTty) {
      process.stdout.write(`\r\x1b[2K${line}`);
      this.hasDrawnLine = true;
    } else if (progress.phase === 'done' || progress.phase === 'scanning') {
      process.stdout.write(`${line}\n`);
    }
  }

  public finish(summary: TransferSummary, direction: 'Sent' | 'Received'): void {
    if (this.isTty && this.hasDrawnLine) {
      process.stdout.write('\n');
      this.hasDrawnLine = false;
    }

    const avgSpeed = `${formatBytes(summary.averageBytesPerSecond)}/s`;
    const deltaText =
      summary.deltaSavedRatio > 0
        ? ` (Delta Saved: ${(summary.deltaSavedRatio * 100).toFixed(1)}%)`
        : '';

    console.log(`\n${ANSI.green}${ANSI.bold}✓ ${direction} successfully${ANSI.reset}`);
    console.log(`  File     : ${summary.fileName} (${formatBytes(summary.fileSize)})${deltaText}`);
    console.log(`  Mode     : ${formatModeBadge(summary.mode)} (AES-256-GCM + X25519)`);
    console.log(`  SHA-256  : ${ANSI.cyan}${summary.fileHash}${ANSI.reset}`);
    if (summary.outputPath !== undefined) {
      console.log(`  Saved to : ${summary.outputPath}`);
    }
    console.log(`  Elapsed  : ${(summary.elapsedMs / 1000).toFixed(2)}s (${avgSpeed})\n`);
  }

  public newline(): void {
    if (this.isTty && this.hasDrawnLine) {
      process.stdout.write('\n');
      this.hasDrawnLine = false;
    }
  }
}
