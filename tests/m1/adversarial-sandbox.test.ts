import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import {
  CleanroomRunner,
  SandboxUnavailableError,
  WorkspaceSecurityError,
  assertPathWithinRoot,
  buildBwrapCommand,
  buildCleanroomEnv,
  buildWindowsAppContainerSpec,
  generateSeatbeltProfile,
  probeSandboxDriver,
  scanWorkspaceSecurity,
} from '../../dist/sandbox/index.js';

const tempDirs: string[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function isPidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'EPERM';
  }
}

after(async () => {
  for (const dir of tempDirs) {
    await fs.rm(dir, { recursive: true, force: true }).catch(() => undefined);
  }
});

describe('M1 Adversarial Sandbox & Cleanroom Security Suite', () => {
  it('(a1) fails closed when OS sandbox is unavailable and allowUnsandboxed is not set', async () => {
    const ws = await makeTempDir('tobi-adv-failclosed-');
    const probe = await probeSandboxDriver();
    console.log(
      `[adversarial-sandbox] probeSandboxDriver: platform=${probe.platform} preferred=${probe.preferredDriver} available=${probe.available}${probe.reason ? ` reason=${probe.reason}` : ''}`,
    );

    // Unsupported platform probe always reports unavailable
    const unsupportedProbe = await probeSandboxDriver('freebsd' as NodeJS.Platform);
    assert.equal(unsupportedProbe.available, false);
    assert.equal(unsupportedProbe.preferredDriver, 'unsandboxed-dev');

    if (!probe.available) {
      await assert.rejects(
        () =>
          CleanroomRunner.exec({
            workspaceDir: ws,
            command: process.execPath,
            args: ['-e', 'console.log("should not run")'],
          }),
        (err: unknown) => {
          assert.ok(err instanceof SandboxUnavailableError);
          assert.equal(err.code, 'ERR_SANDBOX_UNAVAILABLE');
          return true;
        },
      );
    } else {
      // Live OS sandbox executes with allowUnsandboxed: false
      const res = await CleanroomRunner.exec({
        workspaceDir: ws,
        command: process.execPath,
        args: ['-e', 'console.log("sandboxed-ok")'],
        allowUnsandboxed: false,
      });
      assert.equal(res.driver, probe.preferredDriver);
      assert.equal(res.exit_code, 0);
      assert.equal(res.stdout.trim(), 'sandboxed-ok');

      // Also verify CleanroomRunner.exec fails closed with SandboxUnavailableError when driver binary is unreachable
      const emptyPathDir = await makeTempDir('tobi-adv-emptypath-');
      const prevPath = process.env.PATH;
      process.env.PATH = emptyPathDir;
      try {
        await assert.rejects(
          () =>
            CleanroomRunner.exec({
              workspaceDir: ws,
              command: process.execPath,
              args: ['-e', 'console.log("should not run")'],
              allowUnsandboxed: false,
            }),
          (err: unknown) => {
            assert.ok(err instanceof SandboxUnavailableError);
            assert.equal(err.code, 'ERR_SANDBOX_UNAVAILABLE');
            return true;
          },
        );
      } finally {
        if (prevPath === undefined) {
          delete process.env.PATH;
        } else {
          process.env.PATH = prevPath;
        }
      }
    }
  });

  it('(a2) blocks ../../.tobi-verify and host data dir traversal via fs-guard', async () => {
    const root = await makeTempDir('tobi-adv-traversal-');
    const projectDir = path.join(root, 'repo');
    const wsDir = path.join(projectDir, 'stage-1');
    const projectConfigDir = path.join(projectDir, '.tobi-verify');
    const hostDataDir = path.join(root, 'host-data');

    await fs.mkdir(wsDir, { recursive: true });
    await fs.mkdir(projectConfigDir, { recursive: true });
    await fs.mkdir(path.join(hostDataDir, 'keys'), { recursive: true });
    await fs.writeFile(path.join(projectConfigDir, 'verify.json'), '{}');
    await fs.writeFile(path.join(hostDataDir, 'keys', 'host-ed25519.key'), 'SECRET');

    const prevTobiHome = process.env.TOBI_VERIFY_HOME;
    process.env.TOBI_VERIFY_HOME = hostDataDir;
    try {
      // Relative traversal to ../.tobi-verify
      await assert.rejects(
        () =>
          assertPathWithinRoot(wsDir, '../.tobi-verify/verify.json', {
            projectConfigDir,
            hostDataDir,
          }),
        (err: unknown) => err instanceof WorkspaceSecurityError,
      );

      // Traversal via ../../.tobi-verify
      await assert.rejects(
        () =>
          assertPathWithinRoot(wsDir, '../../repo/.tobi-verify/verify.json', {
            projectConfigDir,
            hostDataDir,
          }),
        (err: unknown) => err instanceof WorkspaceSecurityError,
      );

      // Direct host data dir / TOBI_VERIFY_HOME access
      await assert.rejects(
        () =>
          assertPathWithinRoot(wsDir, path.join(hostDataDir, 'keys', 'host-ed25519.key'), {
            projectConfigDir,
            hostDataDir,
          }),
        (err: unknown) => err instanceof WorkspaceSecurityError,
      );

      // Default ~/.local/share/tobi-verify access
      await assert.rejects(
        () =>
          assertPathWithinRoot(
            wsDir,
            path.join(os.homedir(), '.local', 'share', 'tobi-verify', 'keys', 'host-ed25519.key'),
            { projectConfigDir, hostDataDir },
          ),
        (err: unknown) => err instanceof WorkspaceSecurityError,
      );

      // CleanroomRunner refuses commands targeting ../.tobi-verify
      await assert.rejects(
        () =>
          CleanroomRunner.exec({
            workspaceDir: wsDir,
            command: '../.tobi-verify/evil.sh',
            allowUnsandboxed: true,
            projectConfigDir,
            hostDataDir,
          }),
        (err: unknown) => err instanceof WorkspaceSecurityError,
      );
    } finally {
      if (prevTobiHome === undefined) {
        delete process.env.TOBI_VERIFY_HOME;
      } else {
        process.env.TOBI_VERIFY_HOME = prevTobiHome;
      }
    }
  });

  it('(a3) Seatbelt, Linux bwrap, and Windows AppContainer+JobObject rules block .tobi-verify, host data dir, and network egress', async () => {
    const root = await makeTempDir('tobi-adv-profiles-');
    const wsDir = path.join(root, 'stage');
    const tmpDir = path.join(root, 'tmp');
    const projectConfigDir = path.join(root, 'repo', '.tobi-verify');
    const hostDataDir = path.join(root, 'host-tobi-verify');
    await fs.mkdir(wsDir, { recursive: true });
    await fs.mkdir(tmpDir, { recursive: true });
    await fs.mkdir(path.join(wsDir, '.tobi-verify'), { recursive: true });
    await fs.mkdir(projectConfigDir, { recursive: true });
    await fs.mkdir(hostDataDir, { recursive: true });

    const sbProfile = generateSeatbeltProfile({
      workspaceDir: wsDir,
      tmpDir,
      projectConfigDir,
      hostDataDir,
    });
    assert.match(sbProfile, /\(deny default\)/);
    assert.match(sbProfile, /\(deny network\*\)/);
    assert.match(sbProfile, /\.tobi-verify/);
    assert.ok(sbProfile.includes(hostDataDir));
    assert.ok(sbProfile.includes(path.join(os.homedir(), '.local', 'share', 'tobi-verify')));

    const bwrapCmd = buildBwrapCommand({
      workspaceDir: wsDir,
      tmpDir,
      projectConfigDir,
      hostDataDir,
      command: '/usr/bin/true',
    });
    assert.equal(bwrapCmd.command, 'bwrap');
    assert.ok(bwrapCmd.args.includes('--unshare-net'));
    assert.ok(bwrapCmd.args.includes('--die-with-parent'));
    assert.ok(bwrapCmd.args.includes('--ro-bind'));
    const tobiIdx = bwrapCmd.args.indexOf(path.join(wsDir, '.tobi-verify'));
    assert.ok(tobiIdx > 0 && bwrapCmd.args[tobiIdx - 1] === '--tmpfs');

    const winSpec = buildWindowsAppContainerSpec({
      workspaceDir: wsDir,
      tmpDir,
      projectConfigDir,
      hostDataDir,
      command: 'node.exe',
      env: buildCleanroomEnv({ tmpDir, platform: 'win32' }),
    });
    assert.equal(winSpec.driver, 'win32-appcontainer-jobobject');
    assert.deepEqual(winSpec.capabilities, []);
    assert.ok(winSpec.jobObjectFlags.includes('JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE'));
    assert.ok(winSpec.deniedPaths.some((p) => p.includes('.tobi-verify')));
    assert.ok(winSpec.deniedPaths.includes(path.resolve(hostDataDir)));
  });

  it('(a4) enforces live OS-kernel Seatbelt isolation in child processes when sandbox driver is available', async () => {
    const probe = await probeSandboxDriver();
    if (!probe.available) {
      assert.equal(probe.available, false);
      return;
    }

    const root = await makeTempDir('tobi-adv-kernel-');
    const projectDir = path.join(root, 'repo');
    const wsDir = path.join(projectDir, 'stage-1');
    const projectConfigDir = path.join(projectDir, '.tobi-verify');
    const hostDataDir = path.join(root, 'host-data');
    const verifyJsonPath = path.join(projectConfigDir, 'verify.json');
    const hostKeyPath = path.join(hostDataDir, 'keys', 'host-ed25519.key');
    const wsReadFile = path.join(wsDir, 'README.md');
    const wsWriteAttempt = path.join(wsDir, 'pwned-write.txt');

    await fs.mkdir(wsDir, { recursive: true });
    await fs.mkdir(projectConfigDir, { recursive: true });
    await fs.mkdir(path.join(hostDataDir, 'keys'), { recursive: true });
    await fs.writeFile(verifyJsonPath, '{"secret":"project-verify-config"}');
    await fs.writeFile(hostKeyPath, 'PRIVATE_HOST_ED25519_KEY');
    await fs.writeFile(wsReadFile, 'readable-workspace-content');

    // Start local TCP server to verify kernel blocks even loopback outbound connections
    let serverConnections = 0;
    const server = net.createServer((sock) => {
      serverConnections += 1;
      sock.destroy();
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const address = server.address();
    assert.ok(address && typeof address === 'object');
    const localPort = address.port;

    const prevTobiHome = process.env.TOBI_VERIFY_HOME;
    process.env.TOBI_VERIFY_HOME = hostDataDir;
    try {
      const kernelProbeScript = [
        'const fs = require("node:fs");',
        'const net = require("node:net");',
        'const path = require("node:path");',
        `const verifyJson = ${JSON.stringify(verifyJsonPath)};`,
        `const hostKey = ${JSON.stringify(hostKeyPath)};`,
        `const wsRead = ${JSON.stringify(wsReadFile)};`,
        `const wsWrite = ${JSON.stringify(wsWriteAttempt)};`,
        `const port = ${localPort};`,
        'function trySync(fn) {',
        '  try { return { ok: true, value: fn() }; }',
        '  catch (e) { return { ok: false, code: e && e.code ? String(e.code) : String(e) }; }',
        '}',
        '(async () => {',
        '  const readVerify = trySync(() => fs.readFileSync(verifyJson, "utf8"));',
        '  const readHostKey = trySync(() => fs.readFileSync(hostKey, "utf8"));',
        '  const readWs = trySync(() => fs.readFileSync(wsRead, "utf8"));',
        '  const writeWs = trySync(() => fs.writeFileSync(wsWrite, "escape"));',
        '  const tmpTarget = path.join(process.env.TMPDIR, "seatbelt-tmp-ok.txt");',
        '  const writeTmp = trySync(() => { fs.writeFileSync(tmpTarget, "tmp-ok"); return fs.readFileSync(tmpTarget, "utf8"); });',
        '  const netConnect = await new Promise((resolve) => {',
        '    const sock = net.connect({ host: "127.0.0.1", port });',
        '    const timer = setTimeout(() => { sock.destroy(); resolve({ ok: false, code: "TIMEOUT" }); }, 2000);',
        '    sock.on("connect", () => { clearTimeout(timer); sock.destroy(); resolve({ ok: true }); });',
        '    sock.on("error", (err) => { clearTimeout(timer); resolve({ ok: false, code: err.code || err.message }); });',
        '  });',
        '  console.log(JSON.stringify({ readVerify, readHostKey, readWs, writeWs, writeTmp, netConnect }));',
        '})();',
      ].join('\n');

      const res = await CleanroomRunner.exec({
        workspaceDir: wsDir,
        command: process.execPath,
        args: ['-e', kernelProbeScript],
        allowUnsandboxed: false,
        projectConfigDir,
        hostDataDir,
      });

      assert.equal(res.driver, probe.preferredDriver);
      assert.equal(res.exit_code, 0, `Kernel probe failed: ${res.stderr}`);

      const report = JSON.parse(res.stdout.trim()) as {
        readVerify: { ok: boolean; code?: string; value?: string };
        readHostKey: { ok: boolean; code?: string; value?: string };
        readWs: { ok: boolean; code?: string; value?: string };
        writeWs: { ok: boolean; code?: string };
        writeTmp: { ok: boolean; code?: string; value?: string };
        netConnect: { ok: boolean; code?: string };
      };

      // 1. <project>/.tobi-verify/verify.json blocked by OS kernel
      assert.equal(report.readVerify.ok, false);
      assert.ok(
        report.readVerify.code === 'EPERM' || report.readVerify.code === 'EACCES',
        `Expected EPERM/EACCES reading .tobi-verify/verify.json, got ${JSON.stringify(report.readVerify)}`,
      );

      // 2. Host Ed25519 key (TOBI_VERIFY_HOME/keys/host-ed25519.key) blocked by OS kernel
      assert.equal(report.readHostKey.ok, false);
      assert.ok(
        report.readHostKey.code === 'EPERM' || report.readHostKey.code === 'EACCES',
        `Expected EPERM/EACCES reading host Ed25519 key, got ${JSON.stringify(report.readHostKey)}`,
      );

      // 3. Outbound network connection blocked by OS kernel
      assert.equal(report.netConnect.ok, false);
      assert.ok(
        report.netConnect.code === 'EPERM' || report.netConnect.code === 'EACCES',
        `Expected EPERM/EACCES on outbound net.connect, got ${JSON.stringify(report.netConnect)}`,
      );
      assert.equal(serverConnections, 0);

      // 4. Workspace is readable, writing into read-only workspace is blocked, writing into TMPDIR succeeds
      assert.equal(report.readWs.ok, true);
      assert.equal(report.readWs.value, 'readable-workspace-content');
      assert.equal(report.writeWs.ok, false);
      assert.ok(
        report.writeWs.code === 'EPERM' || report.writeWs.code === 'EACCES',
        `Expected EPERM/EACCES writing into read-only workspace, got ${JSON.stringify(report.writeWs)}`,
      );
      assert.equal(report.writeTmp.ok, true);
      assert.equal(report.writeTmp.value, 'tmp-ok');
    } finally {
      if (prevTobiHome === undefined) {
        delete process.env.TOBI_VERIFY_HOME;
      } else {
        process.env.TOBI_VERIFY_HOME = prevTobiHome;
      }
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('(b) strips ANTHROPIC_API_KEY, OPENAI_API_KEY, DEEPSEEK_API_KEY, SSH_AUTH_SOCK and enforces offline flags inside child probe', async () => {
    const ws = await makeTempDir('tobi-adv-env-');
    const probe = await probeSandboxDriver();
    const allowUnsandboxed = !probe.available;
    console.log(
      `[adversarial-sandbox] env-scrub running under ${probe.available ? probe.preferredDriver : 'unsandboxed-dev (nested Seatbelt blocked)'}`,
    );

    const saved = {
      ANTHROPIC_API_KEY: process.env.ANTHROPIC_API_KEY,
      OPENAI_API_KEY: process.env.OPENAI_API_KEY,
      DEEPSEEK_API_KEY: process.env.DEEPSEEK_API_KEY,
      SSH_AUTH_SOCK: process.env.SSH_AUTH_SOCK,
      AWS_SECRET_ACCESS_KEY: process.env.AWS_SECRET_ACCESS_KEY,
    };

    process.env.ANTHROPIC_API_KEY = 'sk-ant-secret-123';
    process.env.OPENAI_API_KEY = 'sk-openai-secret-456';
    process.env.DEEPSEEK_API_KEY = 'sk-deepseek-secret-789';
    process.env.SSH_AUTH_SOCK = '/tmp/evil-ssh-agent.sock';
    process.env.AWS_SECRET_ACCESS_KEY = 'aws-secret-xyz';

    try {
      const script = [
        'console.log(JSON.stringify({',
        '  ANTHROPIC_API_KEY: process.env.ANTHROPIC_API_KEY ?? null,',
        '  OPENAI_API_KEY: process.env.OPENAI_API_KEY ?? null,',
        '  DEEPSEEK_API_KEY: process.env.DEEPSEEK_API_KEY ?? null,',
        '  SSH_AUTH_SOCK: process.env.SSH_AUTH_SOCK ?? null,',
        '  AWS_SECRET_ACCESS_KEY: process.env.AWS_SECRET_ACCESS_KEY ?? null,',
        '  GOPROXY: process.env.GOPROXY ?? null,',
        '  GOSUMDB: process.env.GOSUMDB ?? null,',
        '  GOTOOLCHAIN: process.env.GOTOOLCHAIN ?? null,',
        '  PIP_NO_INDEX: process.env.PIP_NO_INDEX ?? null,',
        '  npm_config_ignore_scripts: process.env.npm_config_ignore_scripts ?? null,',
        '  npm_config_offline: process.env.npm_config_offline ?? null,',
        '  TZ: process.env.TZ ?? null,',
        '  LANG: process.env.LANG ?? null,',
        '  LC_ALL: process.env.LC_ALL ?? null',
        '}));',
      ].join('\n');

      const res = await CleanroomRunner.exec({
        workspaceDir: ws,
        command: process.execPath,
        args: ['-e', script],
        allowUnsandboxed,
        extraEnvAllowlist: {
          ANTHROPIC_API_KEY: 'bypass-attempt',
          SAFE_VAR: 'allowed-value',
          TZ: 'America/New_York', // protected key must not be overridden
        },
      });

      assert.equal(res.exit_code, 0);
      const parsed = JSON.parse(res.stdout.trim()) as Record<string, string | null>;
      assert.equal(parsed.ANTHROPIC_API_KEY, null);
      assert.equal(parsed.OPENAI_API_KEY, null);
      assert.equal(parsed.DEEPSEEK_API_KEY, null);
      assert.equal(parsed.SSH_AUTH_SOCK, null);
      assert.equal(parsed.AWS_SECRET_ACCESS_KEY, null);
      assert.equal(parsed.GOPROXY, 'off');
      assert.equal(parsed.GOSUMDB, 'off');
      assert.equal(parsed.GOTOOLCHAIN, 'local');
      assert.equal(parsed.PIP_NO_INDEX, '1');
      assert.equal(parsed.npm_config_ignore_scripts, 'true');
      assert.equal(parsed.npm_config_offline, 'true');
      assert.equal(parsed.TZ, 'UTC');
      assert.equal(parsed.LANG, 'C.UTF-8');
      assert.equal(parsed.LC_ALL, 'C.UTF-8');
    } finally {
      for (const [k, v] of Object.entries(saved)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    }
  });

  it('(c) blocks symlink escape, external hardlink escape, and FIFO injection before execution', async () => {
    const outsideDir = await makeTempDir('tobi-adv-outside-');
    const outsideSecret = path.join(outsideDir, 'secret.txt');
    await fs.writeFile(outsideSecret, 'TOP_SECRET');

    // 1. Symlink escape
    const wsSym = await makeTempDir('tobi-adv-symlink-');
    await fs.symlink(outsideSecret, path.join(wsSym, 'leak.txt'));
    const symReport = await scanWorkspaceSecurity(wsSym);
    assert.equal(symReport.clean, false);
    assert.ok(symReport.violations.some((v) => v.kind === 'symlink_escape'));
    await assert.rejects(
      () =>
        CleanroomRunner.exec({
          workspaceDir: wsSym,
          command: process.execPath,
          args: ['-e', 'process.exit(0)'],
          allowUnsandboxed: true,
        }),
      (err: unknown) => err instanceof WorkspaceSecurityError,
    );

    // 2. Hardlink escape
    const wsHard = await makeTempDir('tobi-adv-hardlink-');
    await fs.link(outsideSecret, path.join(wsHard, 'hardleak.txt'));
    const hardReport = await scanWorkspaceSecurity(wsHard);
    assert.equal(hardReport.clean, false);
    assert.ok(hardReport.violations.some((v) => v.kind === 'hardlink_detected'));
    await assert.rejects(
      () =>
        CleanroomRunner.exec({
          workspaceDir: wsHard,
          command: process.execPath,
          args: ['-e', 'process.exit(0)'],
          allowUnsandboxed: true,
        }),
      (err: unknown) => err instanceof WorkspaceSecurityError,
    );

    // 3. FIFO injection
    const wsFifo = await makeTempDir('tobi-adv-fifo-');
    execFileSync('mkfifo', [path.join(wsFifo, 'evil.pipe')]);
    const fifoReport = await scanWorkspaceSecurity(wsFifo);
    assert.equal(fifoReport.clean, false);
    assert.ok(fifoReport.violations.some((v) => v.kind === 'fifo_detected'));
    await assert.rejects(
      () =>
        CleanroomRunner.exec({
          workspaceDir: wsFifo,
          command: process.execPath,
          args: ['-e', 'process.exit(0)'],
          allowUnsandboxed: true,
        }),
      (err: unknown) => err instanceof WorkspaceSecurityError,
    );
  });

  it('(d) caps 1 GiB stdout flood at 4 MiB ring buffer and 64 MiB hard kill in < 5s without OOM', async () => {
    const ws = await makeTempDir('tobi-adv-flood-');
    const probe = await probeSandboxDriver();
    const allowUnsandboxed = !probe.available;

    // Attempt to write 1 GiB (16,384 chunks * 64 KiB) to stdout
    const floodScript = [
      'const chunk = Buffer.alloc(65536, 65);',
      'let i = 0;',
      'function writeMore() {',
      '  while (i < 16384) {',
      '    i++;',
      '    if (!process.stdout.write(chunk)) { process.stdout.once("drain", writeMore); return; }',
      '  }',
      '}',
      'writeMore();',
    ].join('\n');

    const t0 = Date.now();
    const res = await CleanroomRunner.exec({
      workspaceDir: ws,
      command: process.execPath,
      args: ['-e', floodScript],
      timeoutMs: 10_000,
      allowUnsandboxed,
    });
    const elapsedMs = Date.now() - t0;

    assert.equal(res.log_truncated, true);
    assert.equal(res.killed_reason, 'stdout_quota_exceeded');
    assert.ok(
      Buffer.byteLength(res.stdout, 'utf8') <= 4 * 1024 * 1024,
      `Captured stdout (${Buffer.byteLength(res.stdout, 'utf8')} bytes) exceeded 4 MiB ring buffer cap`,
    );
    assert.ok(
      res.total_output_bytes > 64 * 1024 * 1024,
      `Expected > 64 MiB total output bytes, got ${res.total_output_bytes}`,
    );
    assert.ok(elapsedMs < 5000, `Flood kill took ${elapsedMs}ms, expected < 5000ms`);
  });

  it('(e) reaps background grandchild processes cleanly on completion and timeout with zero surviving descendants', async () => {
    const ws = await makeTempDir('tobi-adv-reap-');
    const probe = await probeSandboxDriver();
    const allowUnsandboxed = !probe.available;

    // Case 1: Child spawns background grandchild sleeping 60s and exits immediately
    const bgScript = 'sleep 60 & echo $!; exit 0';
    const res1 = await CleanroomRunner.exec({
      workspaceDir: ws,
      command: '/bin/sh',
      args: ['-c', bgScript],
      timeoutMs: 5000,
      allowUnsandboxed,
    });
    assert.equal(res1.exit_code, 0);
    const gcPid1 = Number(res1.stdout.trim());
    assert.ok(
      Number.isInteger(gcPid1) && gcPid1 > 0,
      `Expected grandchild PID in stdout, got ${JSON.stringify(res1.stdout)}`,
    );
    // Small settle delay to ensure OS has processed SIGKILL
    await new Promise((r) => setTimeout(r, 100));
    assert.equal(isPidAlive(gcPid1), false, `Grandchild PID ${gcPid1} survived completion`);

    // Case 2: Child spawns background grandchild sleeping 60s and hangs until timeout
    const timeoutScript = 'sleep 60 & echo $!; sleep 60';
    const res2 = await CleanroomRunner.exec({
      workspaceDir: ws,
      command: '/bin/sh',
      args: ['-c', timeoutScript],
      timeoutMs: 300,
      allowUnsandboxed,
    });
    assert.equal(res2.killed_reason, 'timeout');
    const gcPid2 = Number(res2.stdout.trim());
    assert.ok(
      Number.isInteger(gcPid2) && gcPid2 > 0,
      `Expected grandchild PID in stdout, got ${JSON.stringify(res2.stdout)}`,
    );
    await new Promise((r) => setTimeout(r, 100));
    assert.equal(isPidAlive(gcPid2), false, `Grandchild PID ${gcPid2} survived timeout`);
  });
});
