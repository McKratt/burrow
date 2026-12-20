import { ChildProcess, execFileSync, spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';

// Repository root: server/crates/burrow-admin/e2e -> four levels up.
const ROOT = path.resolve(__dirname, '../../../..');
// BURROW_BIN_DIR points the suite at another build of the binaries.
const BIN = process.env.BURROW_BIN_DIR ?? path.join(ROOT, 'server/target/debug');
const SERVER = path.join(BIN, 'burrow-server');
const ADMIN = path.join(BIN, 'burrow-admin');

const children: ChildProcess[] = [];

function run(bin: string, args: string[]): string {
  return execFileSync(bin, args, { encoding: 'utf8' });
}

/** Start `burrow-admin serve` and resolve with the address of its single start line. */
function serve(args: string[]): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = spawn(ADMIN, ['serve', ...args, '--listen', '127.0.0.1:0'], {
      stdio: ['ignore', 'pipe', 'inherit'],
    });
    children.push(child);
    // A server that never prints its start line must not hang the whole run.
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error('burrow-admin did not print its listening line within 30 s'));
    }, 30_000);
    let seen = '';
    child.stdout!.on('data', (chunk: Buffer) => {
      seen += chunk.toString();
      const match = /^listening (https:\/\/\S+)$/m.exec(seen);
      if (match) {
        clearTimeout(timer);
        resolve(match[1]);
      }
    });
    child.on('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`burrow-admin exited early (${code})`));
    });
  });
}

type Admin = { password: string; clientCert: string; clientKey: string };

/**
 * One admin state directory: `init` once and return the initial password and the client
 * certificate files that `init` wrote under `<state>/client/`.
 */
function adminInit(config: string, stateDir: string): Admin {
  const out = run(ADMIN, ['init', '--config', config, '--state-dir', stateDir, '--san', 'localhost', '--san', '127.0.0.1']);
  const match = /^initial password: (\S+)$/m.exec(out);
  if (!match) throw new Error('burrow-admin init did not print a password');
  const files = /^client files: (.+)$/m.exec(out);
  if (!files) throw new Error('burrow-admin init did not print its client files');
  return {
    password: match[1],
    clientCert: path.join(files[1].trim(), 'admin-client.pem'),
    clientKey: path.join(files[1].trim(), 'admin-client.key'),
  };
}

export default async function globalSetup() {
  // Everything below is synthetic and lives in one throwaway directory under /tmp. The
  // documentation screenshots show its paths, so they get a fixed name instead of a random one.
  const dir = process.env.SCREENSHOTS === '1' ? '/tmp/burrow-demo' : fs.mkdtempSync('/tmp/burrow-admin-e2e-');
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });
  const ca = path.join(dir, 'ca');
  const pki = path.join(dir, 'pki');
  const data = path.join(dir, 'data');
  for (const d of [ca, pki, data]) fs.mkdirSync(d, { mode: 0o700 });
  fs.mkdirSync(path.join(dir, 'storage'));

  const config = path.join(dir, 'burrow.toml');
  fs.writeFileSync(
    config,
    [
      'listen = "127.0.0.1:8443"',
      `server_cert = "${pki}/server.pem"`,
      `server_key = "${pki}/server.key"`,
      `ca_cert = "${ca}/ca.pem"`,
      `database = "${data}/registry.sqlite"`,
      `storage_root = "${dir}/storage"`,
      '',
    ].join('\n'),
  );
  run(SERVER, ['init', '--config', config]);
  run(SERVER, ['ca', 'init', '--dir', ca]);
  run(SERVER, ['ca', 'issue-server', '--ca-dir', ca, '--san', 'localhost', '--san', '127.0.0.1', '--out', pki]);

  // Each state directory holds the admin CA (admin-ca.pem), the client certificate and key
  // under client/, and the admin server's own state. Two admin servers share one registry,
  // each with its own account: one with the CA, one without.
  const withState = path.join(dir, 'admin-ca');
  const withoutState = path.join(dir, 'admin-noca');
  const withAdmin = adminInit(config, withState);
  const withoutAdmin = adminInit(config, withoutState);
  process.env.ADMIN_PASSWORD = withAdmin.password;
  process.env.ADMIN_CLIENT_CERT = withAdmin.clientCert;
  process.env.ADMIN_CLIENT_KEY = withAdmin.clientKey;
  process.env.ADMIN_NOCA_PASSWORD = withoutAdmin.password;
  process.env.ADMIN_NOCA_CLIENT_CERT = withoutAdmin.clientCert;
  process.env.ADMIN_NOCA_CLIENT_KEY = withoutAdmin.clientKey;
  process.env.ADMIN_URL = await serve(['--config', config, '--state-dir', withState, '--ca-dir', ca]);
  process.env.ADMIN_NOCA_URL = await serve(['--config', config, '--state-dir', withoutState]);

  // A third admin CA that is only initialised, never served: its client certificate must be
  // refused by both servers.
  const other = adminInit(config, path.join(dir, 'admin-other'));
  process.env.OTHER_CLIENT_CERT = other.clientCert;
  process.env.OTHER_CLIENT_KEY = other.clientKey;

  return () => {
    for (const child of children) child.kill();
    fs.rmSync(dir, { recursive: true, force: true });
  };
}
