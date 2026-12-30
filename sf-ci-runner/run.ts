// The SF CI runner add-on's entry (ADR 0098, Accepted; #1238). The owner's
// decision: "No, run in home assistant". So the runner is a Home Assistant
// add-on on the running box, with no reinstall and no VM.
// Nothing here is installed until this PR is merged, the public add-on
// repository exists, and the box's stewards consent (1571#8194712369).
//
// The Supervisor starts this as root in the add-on's own container, which
// has one extra capability, NET_ADMIN, in its own network only. Before any
// job can run it:
// 1. loads the firewall (nftText) into the container's network and reads it
//    back: DNS to the Supervisor's resolver, TCP 80 and 443 to public
//    addresses, nothing else; no private range, no IPv6;
// 2. checks that Home Assistant, the Supervisor and the host don't answer;
// 3. sets its own OOM score to 1000, so if the box runs short of memory the
//    build is killed, never Home Assistant;
// 4. registers the runner once, with the token from the add-on's options;
// 5. runs the runner as `runner` with no capabilities at all and
//    no_new_privs (setpriv), so no job can change the firewall.
// Any check that fails stops the add-on before the runner starts.

export const REPO = "Social-Fabric-us/social-fabric-platform";

/** The inventory's runner (build/inventory/hosts/host-inventory.yaml). */
export const RUNNER = {
  name: "sf-ci-addon",
  labels: ["sf-ci-light", "sf-ci-addon"],
} as const;

/** Labels that mean secrets, the master-only lane or Docker. Never here. */
export const FORBIDDEN_LABELS: readonly string[] = [
  "mc-node",
  "mc-node-isolated",
  "sf-docker",
];

/** The Supervisor's own network; its resolver and API live here. */
export const HASSIO_NET = {
  prefix: "172.30.32.",
  first: 0,
  last: 511,
} as const;
export const SUPERVISOR = "172.30.32.2";
/** The Supervisor's DNS (Supervisor `docker/manager.py` creates add-ons with Dns=172.30.32.3). */
export const SUPERVISOR_DNS = "172.30.32.3";
/** Docker's own resolver inside a container on a user-defined network; it forwards to ExtServers. */
export const DOCKER_DNS = "127.0.0.11";

export const DATA = "/data";
export const OPTIONS = `${DATA}/options.json`;
export const RUNNER_DIR = `${DATA}/runner`;
export const RUNNER_SRC = "/opt/actions-runner";
/** The runner user's home: in /data, so its caches survive a restart (passwd names it). */
export const RUNNER_HOME = `${DATA}/home`;
export const TABLE = "sf_ci";
export const OOM_SCORE_ADJ = 1000;
export const CARGO_BUILD_JOBS = "2";

/** Every private, shared and special IPv4 range. Jobs reach none of them. */
export const PRIVATE_V4: readonly string[] = [
  "0.0.0.0/8",
  "10.0.0.0/8",
  "100.64.0.0/10",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.0.0.0/24",
  "192.168.0.0/16",
  "198.18.0.0/15",
  "224.0.0.0/4",
  "240.0.0.0/4",
];

/** Ports the LAN check tries on the gateway and the Supervisor. */
export const PROBE_PORTS: readonly number[] = [22, 80, 443, 4357, 8123];

/** Is this an address on the Supervisor's network, 172.30.32.0/23? */
export function onHassioNet(addr: string): boolean {
  const m = /^172\.30\.(32|33)\.(\d{1,3})$/.exec(addr);
  return m !== null && Number(m[2]) <= 255;
}

/**
 * The resolver the firewall lets DNS reach: always the Supervisor's,
 * SUPERVISOR_DNS. resolv.conf must have exactly one `nameserver` line, and
 * it must be either SUPERVISOR_DNS itself, or Docker's own resolver
 * (DOCKER_DNS, reached over loopback) with Docker's `# ExtServers:` comment
 * naming exactly SUPERVISOR_DNS. That second form is what a container on the
 * Supervisor's network really gets (build-env, 1573#8196810187). Anything
 * else is undefined, and the add-on stops.
 */
export function dnsServer(resolvConf: string): string | undefined {
  const lines = resolvConf.split("\n").map((l) => l.trim());
  const servers = lines
    .filter((l) => /^nameserver\s/.test(l))
    .map((l) => l.split(/\s+/)[1]);
  if (servers.length !== 1) return undefined;
  if (servers[0] === SUPERVISOR_DNS) return SUPERVISOR_DNS;
  if (servers[0] !== DOCKER_DNS) return undefined;
  const ext = lines
    .map((l) => /^#\s*ExtServers:\s*\[(.*)\]$/.exec(l))
    .filter((m) => m !== null);
  if (ext.length !== 1) return undefined;
  const upstream = ext[0]![1].trim().split(/\s+/);
  return upstream.length === 1 && upstream[0] === SUPERVISOR_DNS
    ? SUPERVISOR_DNS
    : undefined;
}

/** The default route's gateway from /proc/net/route (little-endian hex). */
export function gateway(route: string): string | undefined {
  for (const line of route.split("\n").slice(1)) {
    const f = line.trim().split(/\s+/);
    if (f.length < 3 || f[1] !== "00000000") continue;
    const hex = f[2];
    if (!/^[0-9A-Fa-f]{8}$/.test(hex)) return undefined;
    const b = [6, 4, 2, 0].map((i) => parseInt(hex.slice(i, i + 2), 16));
    return b.join(".");
  }
  return undefined;
}

/** The firewall, in the container's own network. Output only: nothing listens. */
export function nftText(dns: string): string {
  return [
    `table inet ${TABLE} {`,
    `  set private4 { type ipv4_addr; flags interval; elements = { ${
      PRIVATE_V4.join(", ")
    } } }`,
    `  chain input {`,
    `    type filter hook input priority 0; policy drop;`,
    `    iifname "lo" accept`,
    `    ct state established,related accept`,
    `  }`,
    `  chain output {`,
    `    type filter hook output priority 0; policy drop;`,
    `    oifname "lo" accept`,
    `    ct state established,related accept`,
    `    meta nfproto ipv6 drop`,
    `    ip daddr ${dns} udp dport 53 accept`,
    `    ip daddr ${dns} tcp dport 53 accept`,
    `    ip daddr @private4 drop`,
    `    tcp dport { 80, 443 } accept`,
    `    drop`,
    `  }`,
    `}`,
    "",
  ].join("\n");
}

/**
 * What `nft list table inet sf_ci` must show, in this order. Presence alone
 * isn't enough: an accept above the private drop would let jobs reach the LAN.
 */
export function firewallReadBackErrors(listing: string, dns: string): string[] {
  const errors: string[] = [];
  if (!listing.includes(`table inet ${TABLE}`)) {
    return [`table inet ${TABLE} isn't loaded`];
  }
  // nft lists "priority 0" as "priority filter", so the priority isn't matched.
  for (const hook of ["input", "output"]) {
    if (
      !new RegExp(`hook ${hook} priority [^;]+; policy drop;`).test(listing)
    ) {
      errors.push(`the ${hook} policy isn't drop`);
    }
  }
  for (const range of PRIVATE_V4) {
    if (!listing.includes(range)) errors.push(`the private set lacks ${range}`);
  }
  const order = [
    'oifname "lo" accept',
    "meta nfproto ipv6 drop",
    `ip daddr ${dns} udp dport 53 accept`,
    "ip daddr @private4 drop",
    "tcp dport { 80, 443 } accept",
  ];
  let at = -1;
  for (const rule of order) {
    const i = listing.indexOf(rule);
    if (i < 0) {
      errors.push(`missing rule: ${rule}`);
      continue;
    }
    if (i < at) errors.push(`rules out of order at: ${rule}`);
    at = Math.max(at, i);
  }
  const accepts = listing.split("\n").filter((l) => /\baccept\b/.test(l));
  const allowed = [
    /^\s*iifname "lo" accept$/,
    /^\s*oifname "lo" accept$/,
    /^\s*ct state established,related accept$/,
    new RegExp(
      `^\\s*ip daddr ${dns.replaceAll(".", "\\.")} (udp|tcp) dport 53 accept$`,
    ),
    /^\s*tcp dport \{ 80, 443 \} accept$/,
  ];
  for (const a of accepts) {
    if (!allowed.some((re) => re.test(a))) {
      errors.push(`an accept that isn't ours: ${a.trim()}`);
    }
  }
  return errors;
}

/** Runs argv as `runner` with no capabilities left and no way to gain one. */
export function asRunner(argv: readonly string[]): string[] {
  return [
    "setpriv",
    "--reuid=runner",
    "--regid=runner",
    "--init-groups",
    "--inh-caps=-all",
    "--ambient-caps=-all",
    "--bounding-set=-all",
    "--no-new-privs",
    "--",
    ...argv,
  ];
}

/** The runner's only environment: no Supervisor token, nothing of root's. */
export function runnerEnv(
  extra: Record<string, string> = {},
): Record<string, string> {
  return {
    PATH: "/usr/local/bin:/usr/bin:/bin",
    HOME: RUNNER_HOME,
    LANG: "C.UTF-8",
    CARGO_BUILD_JOBS,
    ...extra,
  };
}

export function configArgv(): string[] {
  return [
    `${RUNNER_DIR}/config.sh`,
    "--unattended",
    "--url",
    `https://github.com/${REPO}`,
    "--name",
    RUNNER.name,
    "--labels",
    RUNNER.labels.join(","),
    "--work",
    "_work",
    "--disableupdate",
  ];
}

export function labelErrors(labels: readonly string[]): string[] {
  return labels.filter((l) => FORBIDDEN_LABELS.includes(l)).map((l) =>
    `label ${l} isn't allowed on this runner`
  );
}

/** How much of a failed registration's output is shown. */
export const REG_OUTPUT_LINES = 30;
/** Of those, how many come from the start of the output. */
export const REG_OUTPUT_HEAD = 10;
export const REG_OUTPUT_LINE_CHARS = 400;

/**
 * A failed config.sh run's output, for the log: stdout then stderr, terminal
 * colour codes removed, then every copy of the token replaced (before any
 * line is cut, so no part of it survives a cut), blank lines dropped. At most
 * REG_OUTPUT_LINES lines: the first REG_OUTPUT_HEAD and the last, with one
 * line saying how many were left out; each at most REG_OUTPUT_LINE_CHARS long.
 */
export function registrationOutput(reg: Result, token: string): string[] {
  // Colour codes come out first, so none left inside the token can put it
  // back together after the replace (build-env, 1588#8215703083).
  let all = `${reg.stdout}\n${reg.stderr}`
    // deno-lint-ignore no-control-regex -- ESC starts a terminal colour code
    .replace(/\x1b\[[0-9;]*[A-Za-z]/g, "")
    .split(token).join("[token]");
  // Its base64 too, the form a request header carries (review-comments,
  // 1588#8215726854). btoa throws on a character beyond Latin-1, which a
  // pasted token could hold; then there's no base64 form to remove.
  try {
    all = all.split(btoa(token)).join("[token]");
  } catch {
    // nothing to remove
  }
  const lines = all
    .split(/\r?\n/)
    .map((l) => l.trimEnd())
    .filter((l) => l.trim() !== "");
  // A crash prints its message first and a long stack after it; the runner's
  // own error comes last. So the first lines and the last are both kept.
  const kept = lines.length <= REG_OUTPUT_LINES ? lines : [
    ...lines.slice(0, REG_OUTPUT_HEAD),
    `… ${lines.length - REG_OUTPUT_LINES} lines not shown …`,
    ...lines.slice(-(REG_OUTPUT_LINES - REG_OUTPUT_HEAD)),
  ];
  return kept.map((l) =>
    l.length > REG_OUTPUT_LINE_CHARS
      ? `${l.slice(0, REG_OUTPUT_LINE_CHARS)}…`
      : l
  );
}

/** The registration token from the add-on's options, or undefined. */
export function tokenFrom(optionsJson: string | undefined): string | undefined {
  if (!optionsJson) return undefined;
  try {
    const t = (JSON.parse(optionsJson) as { registration_token?: unknown })
      .registration_token;
    return typeof t === "string" && t.trim() ? t.trim() : undefined;
  } catch {
    return undefined;
  }
}

export interface Result {
  code: number;
  stdout: string;
  stderr: string;
}

/** Everything the entry does to the world goes through this, so it can be tested. */
export interface Box {
  run(
    argv: readonly string[],
    opts?: { stdin?: string; env?: Record<string, string> },
  ): Promise<Result>;
  /** Like run, but for the long-lived runner: stop signals reach it. */
  serve(argv: readonly string[], env: Record<string, string>): Promise<number>;
  /**
   * Reads an ordinary file. Not for /proc: Deno asks for --allow-all there
   * (build-env, 1573#8196810187), so /proc goes through `cat` and `choom`.
   */
  read(path: string): Promise<string | undefined>;
  /** This entry's own process id, for `choom` and the read-back. */
  readonly pid: number;
  exists(path: string): Promise<boolean>;
  /** Owner and permission bits of the path itself (not a link's target), or undefined. */
  stat(path: string): Promise<Stat | undefined>;
  /** The names in a folder, links included and not followed. */
  list(path: string): Promise<string[]>;
  /** true if something accepts a TCP connection there within a few seconds. */
  answers(host: string, port: number): Promise<boolean>;
  log(line: string): void;
}

/**
 * The runner's program, copied from the image's root-owned /opt. A job must
 * not change it: each entry stays root's, not a link, and not writable by group
 * or others. One level is enough: root never hands the runner anything below
 * these entries, since every path root touches is checked with lstat first and
 * never followed (review-comments' B2 and n2).
 */
export const RUNNER_PROGRAM: readonly string[] = [
  "bin",
  "externals",
  "config.sh",
  "run.sh",
  "env.sh",
  "run-helper.sh.template",
  "safe_sleep.sh",
];
/** What config.sh writes. Once registered, root owns them and the runner may only read them. */
export const RUNNER_STATE: readonly string[] = [
  ".runner",
  ".credentials",
  ".credentials_rsaparams",
  ".env",
  ".path",
];
/** run.sh makes this from the root-owned template; root removes it at each start. */
export const RUNNER_HELPER = "run-helper.sh";
/** The folders the runner owns inside its root-owned folder. */
export const RUNNER_OWNED: readonly string[] = ["_diag", "_work"];

export interface Stat {
  /** What lstat found: a link is reported as a link, never followed. */
  kind: "file" | "dir" | "link" | "other";
  uid: number;
  /** The group: the runner reaches its folder through it. */
  gid: number;
  /** Permission bits, with setuid, setgid and sticky: mode & 0o7777. */
  mode: number;
}

const oct = (n: number) => `0${n.toString(8)}`;
const show = (s: Stat) =>
  `${s.kind}, uid ${s.uid}, gid ${s.gid}, mode ${oct(s.mode)}`;

/**
 * The rule for every path root touches under /data ("check and use the same
 * object", CLAUDE.md): lstat it first; act only on the kind expected; change
 * the owner with `chown -h`; chmod only what lstat has just shown to be a file
 * or folder, never a link; read it back. A link or a wrong kind where a folder
 * the runner owns belongs is removed (`rm -rf` removes the link itself, never
 * its target) and made again; anywhere else it stops the add-on.
 *
 * Nothing can swap a path between the lstat and its use: the entry runs before
 * the runner, in a fresh container, so no process of the runner's is alive
 * yet. The threat is a link a job left behind, and lstat sees it.
 */
async function ensureDir(
  box: Box,
  path: string,
  owner: string,
  replaceIfWrong: boolean,
): Promise<string | undefined> {
  let s = await box.stat(path);
  if (s && s.kind !== "dir") {
    if (!replaceIfWrong) return `${path} is ${show(s)}, not a folder`;
    box.log(`removing ${path} (${show(s)}): it should be a folder`);
    const rm = await box.run(["rm", "-rf", "--", path]);
    if (rm.code !== 0) return `rm ${path} failed: ${rm.stderr.trim()}`;
    s = await box.stat(path);
    if (s) return `${path} is still there after rm`;
  }
  if (!s) {
    const mk = await box.run(["mkdir", "--", path]);
    if (mk.code !== 0) return `mkdir ${path} failed: ${mk.stderr.trim()}`;
  }
  const own = await box.run(["chown", "-h", owner, "--", path]);
  if (own.code !== 0) return `chown ${path} failed: ${own.stderr.trim()}`;
  const after = await box.stat(path);
  const uid = owner.startsWith("root:") ? 0 : undefined;
  if (!after || after.kind !== "dir" || (uid === 0 && after.uid !== 0)) {
    return `${path}: ${after ? show(after) : "missing"} after setting it up`;
  }
  return undefined;
}

/** chmod a path only after lstat shows it is the kind expected; then read it back. */
async function chmodChecked(
  box: Box,
  path: string,
  kind: "file" | "dir",
  mode: number,
): Promise<string | undefined> {
  const s = await box.stat(path);
  if (!s) return `${path} is missing`;
  if (s.kind !== kind) {
    return `${path} is ${show(s)}, not a ${kind}: not changed`;
  }
  const r = await box.run(["chmod", oct(mode), "--", path]);
  if (r.code !== 0) return `chmod ${path} failed: ${r.stderr.trim()}`;
  return undefined;
}

/**
 * Locks /data down as root, then reads every mode back:
 * - /data 0755: the runner can list it, which its config.sh requires of every
 *   folder above /data/runner (0711 failed on the box, build-env at 09:46Z
 *   12-30); it reads no file there but its own, since options.json is 0600;
 * - options.json 0600: the registration token is root's alone (review-comments' B1);
 * - the runner's folder root:runner 1770 (sticky): the runner can add files there,
 *   but can't rename, replace or remove root's (antigravity's C1);
 * - the program root's, no links, not writable by group or others; the helper removed;
 * - its home, _diag and _work the runner's, each a real folder (review-comments' B2).
 */
export async function lockDown(box: Box): Promise<string[]> {
  const fail = (e: string | undefined) => (e ? [e] : undefined);
  let e = fail(await chmodChecked(box, DATA, "dir", 0o755));
  if (e) return e;
  if (await box.stat(OPTIONS)) {
    e = fail(await chmodChecked(box, OPTIONS, "file", 0o600));
    if (e) return e;
  }
  // /data's own entries: only root can write /data, so a wrong kind here
  // wasn't made by a job; stop rather than remove.
  e = fail(await ensureDir(box, RUNNER_DIR, "root:runner", false));
  if (e) return e;
  e = fail(await chmodChecked(box, RUNNER_DIR, "dir", 0o1770));
  if (e) return e;
  e = fail(await ensureDir(box, RUNNER_HOME, "runner:runner", false));
  if (e) return e;
  // The program's names, read from the image's root-owned copy: the source of
  // the allow-list, never a second hand-kept list.
  const program = await box.list(RUNNER_SRC);
  const lacking = RUNNER_PROGRAM.filter((p) => !program.includes(p));
  if (lacking.length) return [`the image's runner lacks ${lacking.join(", ")}`];
  // The sticky folder lets a job add new names (for example a
  // `.runner_migrated` the runner would prefer to `.runner`). Each start
  // removes every entry that isn't the program's, a registration file or a
  // folder the runner owns (review-comments' follow-up at 1573#8189813500).
  const keep = new Set([...program, ...RUNNER_STATE, ...RUNNER_OWNED]);
  for (const name of await box.list(RUNNER_DIR)) {
    if (keep.has(name)) continue;
    const path = `${RUNNER_DIR}/${name}`;
    box.log(`removing ${path}: not the runner's program or state`);
    const rm = await box.run(["rm", "-rf", "--", path]);
    if (rm.code !== 0) return [`rm ${path} failed: ${rm.stderr.trim()}`];
    if (await box.stat(path)) return [`${path} is still there after rm`];
  }
  // The program is copied from the image on every start (forgejo-reviewer's
  // C1): a new add-on version, or a reviewed pin bump, reaches a runner that
  // is already registered, and the whole tree is root's again below the first
  // level. Each entry is removed first, with `rm -rf --`, which removes a link
  // itself and doesn't follow links inside. The registration files and the
  // runner's own folders aren't program names, so they stay.
  for (const p of program) {
    const path = `${RUNNER_DIR}/${p}`;
    const s = await box.stat(path);
    if (!s) continue;
    if (s.kind === "link" || s.uid !== 0) {
      box.log(`removing ${path} (${show(s)}): not the image's`);
    }
    const rm = await box.run(["rm", "-rf", "--", path]);
    if (rm.code !== 0) return [`rm ${path} failed: ${rm.stderr.trim()}`];
    if (await box.stat(path)) return [`${path} is still there after rm`];
  }
  // cp -a keeps the image's root ownership (the Dockerfile extracts with --no-same-owner).
  const cp = await box.run(["cp", "-a", `${RUNNER_SRC}/.`, `${RUNNER_DIR}/`]);
  if (cp.code !== 0) return [`can't copy the runner: ${cp.stderr.trim()}`];
  // `cp -a SRC/. DST/` also gives DST the source folder's owner and mode
  // (root:root 0755; build-env's H3, 1573#8197123297), so the folder is
  // locked again. No process of the runner's is alive yet.
  e = fail(await ensureDir(box, RUNNER_DIR, "root:runner", false));
  if (e) return e;
  e = fail(await chmodChecked(box, RUNNER_DIR, "dir", 0o1770));
  if (e) return e;
  for (const d of RUNNER_OWNED) {
    e = fail(await ensureDir(box, `${RUNNER_DIR}/${d}`, "runner:runner", true));
    if (e) return e;
  }
  // rm doesn't follow a final link.
  const helper = await box.run([
    "rm",
    "-f",
    "--",
    `${RUNNER_DIR}/${RUNNER_HELPER}`,
  ]);
  if (helper.code !== 0) {
    return [`rm ${RUNNER_HELPER} failed: ${helper.stderr.trim()}`];
  }

  const errors: string[] = [];
  const want = async (path: string, check: (s: Stat) => string | undefined) => {
    const s = await box.stat(path);
    const err = s ? check(s) : "missing";
    if (err) errors.push(`${path}: ${err}`);
  };
  await want(
    DATA,
    (s) =>
      s.kind === "dir" && s.uid === 0 && s.mode === 0o755
        ? undefined
        : `${show(s)}, not a root folder 0755`,
  );
  if (await box.stat(OPTIONS)) {
    await want(
      OPTIONS,
      (s) =>
        s.kind === "file" && s.uid === 0 && (s.mode & 0o077) === 0
          ? undefined
          : `${show(s)}: the runner could read the token`,
    );
  }
  // The runner's group is its home's (chowned runner:runner above), so no
  // second list of ids: the folder must carry that group, and it isn't root's.
  const home = await box.stat(RUNNER_HOME);
  await want(
    RUNNER_DIR,
    (s) =>
      s.kind === "dir" && s.uid === 0 && s.mode === 0o1770 &&
        home !== undefined && home.gid !== 0 && s.gid === home.gid
        ? undefined
        : `${show(s)}, not a root folder 1770 in the runner's group (${
          home ? `gid ${home.gid}` : "no home"
        })`,
  );
  for (const p of program) {
    await want(
      `${RUNNER_DIR}/${p}`,
      (s) =>
        s.kind !== "link" && s.uid === 0 && (s.mode & 0o022) === 0
          ? undefined
          : `${show(s)}: a job could change the runner`,
    );
  }
  if (await box.stat(`${RUNNER_DIR}/${RUNNER_HELPER}`)) {
    errors.push(`${RUNNER_HELPER} is still there`);
  }
  if (errors.length) return errors;
  if (await box.stat(`${RUNNER_DIR}/.runner`)) {
    return await lockState(box, false);
  }
  return [];
}

/**
 * What to do when a registration didn't finish. The runner's name may already
 * be on GitHub, so it is removed there first. Setup doesn't pass `--replace`:
 * that would let any token quietly take over a runner by its name.
 */
export const RETRY =
  `To retry: remove the runner named ${RUNNER.name} in the repository's runner settings if it is listed, make a new registration token, paste it into the add-on's options while the add-on is stopped, then start it.`;

/**
 * The registration files: root:runner 0640, read back. A link under one of
 * their names is removed (a job may plant one under a name config.sh didn't
 * write), anything but a file stops it, and nothing is changed through a link.
 *
 * Right after config.sh, the runner owns what it just wrote, and root takes
 * it. At every later start each real registration file is already root's, so
 * one the runner owns can only have been written by a job under a name
 * config.sh left out (`.env`, `.path`, which the runner loads into every
 * job). It is removed, not taken (forgejo-reviewer's N1).
 */
export async function lockState(
  box: Box,
  afterRegistration: boolean,
): Promise<string[]> {
  const errors: string[] = [];
  for (const f of RUNNER_STATE) {
    const path = `${RUNNER_DIR}/${f}`;
    const s = await box.stat(path);
    if (!s) continue;
    const planted = s.kind === "link" || (!afterRegistration && s.uid !== 0);
    if (planted) {
      box.log(
        `removing ${path} (${show(s)}): not a registration file root took`,
      );
      const rm = await box.run(["rm", "-f", "--", path]);
      if (rm.code !== 0) return [`rm ${path} failed: ${rm.stderr.trim()}`];
      if (await box.stat(path)) return [`${path} is still there after rm`];
      continue;
    }
    if (s.kind !== "file") return [`${path} is ${show(s)}, not a file`];
    const own = await box.run(["chown", "-h", "root:runner", "--", path]);
    if (own.code !== 0) return [`chown ${path} failed: ${own.stderr.trim()}`];
    const err = await chmodChecked(box, path, "file", 0o640);
    if (err) return [err];
    const after = await box.stat(path);
    if (
      !after || after.kind !== "file" || after.uid !== 0 ||
      (after.mode & 0o027) !== 0
    ) {
      errors.push(`${path}: ${after ? show(after) : "missing"}, not root 0640`);
    }
  }
  if (!(await box.stat(`${RUNNER_DIR}/.runner`))) {
    errors.push(`${RUNNER_DIR}/.runner is gone after locking. ${RETRY}`);
  }
  return errors;
}

export async function start(
  box: Box,
): Promise<{ ok: boolean; reason?: string; code?: number }> {
  const stop = (reason: string) => {
    box.log(`stopped: ${reason}`);
    return { ok: false, reason };
  };
  const bad = labelErrors(RUNNER.labels);
  if (bad.length) return stop(bad.join("; "));

  // 1. The firewall, before anything else reaches the network.
  const dns = dnsServer((await box.read("/etc/resolv.conf")) ?? "");
  if (!dns) {
    return stop("no resolver on the Supervisor's network in /etc/resolv.conf");
  }
  await box.run(["nft", "delete", "table", "inet", TABLE]); // a restart's old table; absent is fine
  const loaded = await box.run(["nft", "-f", "-"], { stdin: nftText(dns) });
  if (loaded.code !== 0) {
    return stop(`the firewall didn't load: ${loaded.stderr.trim()}`);
  }
  const listing = await box.run(["nft", "list", "table", "inet", TABLE]);
  const fwErrors = listing.code === 0
    ? firewallReadBackErrors(listing.stdout, dns)
    : [`can't list the firewall: ${listing.stderr.trim()}`];
  if (fwErrors.length) {
    return stop(`firewall read-back: ${fwErrors.join("; ")}`);
  }

  // 2. Nothing of the home answers, through the firewall as it stands.
  const route = await box.run(["cat", "/proc/net/route"]);
  if (route.code !== 0) {
    return stop(`can't read /proc/net/route: ${route.stderr.trim()}`);
  }
  const gw = gateway(route.stdout);
  if (!gw) {
    return stop(
      "no default gateway in /proc/net/route, so the LAN check can't run",
    );
  }
  if (!onHassioNet(gw)) {
    return stop(`the gateway ${gw} isn't on the Supervisor's network`);
  }
  for (const host of [gw, SUPERVISOR]) {
    for (const port of PROBE_PORTS) {
      let answered: boolean;
      try {
        answered = await box.answers(host, port);
      } catch (e) {
        return stop(
          `couldn't try ${host}:${port} (${
            (e as Error).name
          }), so the LAN check didn't happen`,
        );
      }
      if (answered) {
        return stop(
          `${host}:${port} answers from inside the add-on; the firewall isn't doing its job`,
        );
      }
    }
  }

  // 3. The build is the one the kernel kills first. Set on this process, so
  // the runner and every job inherit it.
  const set = await box.run([
    "choom",
    "-n",
    String(OOM_SCORE_ADJ),
    "-p",
    String(box.pid),
  ]);
  if (set.code !== 0) {
    return stop(`choom failed: ${set.stderr.trim()}`);
  }
  const readBack = await box.run(["cat", `/proc/${box.pid}/oom_score_adj`]);
  const oom = readBack.code === 0 ? readBack.stdout.trim() : undefined;
  if (oom !== String(OOM_SCORE_ADJ)) {
    return stop(`oom_score_adj reads ${oom}, not ${OOM_SCORE_ADJ}`);
  }

  // 4. /data, locked down on every start (the Supervisor rewrites options.json
  // when the options are saved), then register once.
  const lockErrors = await lockDown(box);
  if (lockErrors.length) {
    return stop(`/data isn't locked down: ${lockErrors.join("; ")}`);
  }
  if (!(await box.exists(`${RUNNER_DIR}/.runner`))) {
    const token = tokenFrom(await box.read(OPTIONS));
    if (!token) {
      return stop(
        "not registered yet: paste a registration token into the add-on's options, then start it again",
      );
    }
    const reg = await box.run(asRunner(configArgv()), {
      env: runnerEnv({ ACTIONS_RUNNER_INPUT_TOKEN: token }),
    });
    // config.sh's output can echo its arguments; never the token, which is in its environment.
    if (reg.code !== 0) {
      // The runner's own error is the only way to tell why (1238, 2026-12-30:
      // a run that showed only the exit code). Shown with the token removed.
      for (const line of registrationOutput(reg, token)) {
        box.log(`config.sh: ${line}`);
      }
      return stop(`registration failed (code ${reg.code}). ${RETRY}`);
    }
    box.log(
      `registered ${RUNNER.name} with labels ${
        RUNNER.labels.join(",")
      }; now clear the token field in the add-on's options and save`,
    );
    const stateErrors = await lockState(box, true);
    if (stateErrors.length) {
      return stop(
        `the registration files aren't locked: ${stateErrors.join("; ")}`,
      );
    }
  }

  // 5. The runner, with nothing of root's.
  box.log("starting the runner as runner, no capabilities");
  const code = await box.serve(asRunner([`${RUNNER_DIR}/run.sh`]), runnerEnv());
  return {
    ok: code === 0,
    code,
    reason: code === 0 ? undefined : `the runner exited with ${code}`,
  };
}

/** The real container. */
export class RealBox implements Box {
  readonly pid = Deno.pid;
  async run(
    argv: readonly string[],
    opts: { stdin?: string; env?: Record<string, string> } = {},
  ): Promise<Result> {
    const child = new Deno.Command(argv[0], {
      args: argv.slice(1),
      stdin: opts.stdin === undefined ? "null" : "piped",
      stdout: "piped",
      stderr: "piped",
      clearEnv: opts.env !== undefined,
      env: opts.env,
    }).spawn();
    if (opts.stdin !== undefined) {
      const w = child.stdin.getWriter();
      await w.write(new TextEncoder().encode(opts.stdin));
      await w.close();
    }
    const out = await child.output();
    const dec = new TextDecoder();
    return {
      code: out.code,
      stdout: dec.decode(out.stdout),
      stderr: dec.decode(out.stderr),
    };
  }
  async serve(
    argv: readonly string[],
    env: Record<string, string>,
  ): Promise<number> {
    const child = new Deno.Command(argv[0], {
      args: argv.slice(1),
      stdin: "null",
      clearEnv: true,
      env,
    }).spawn();
    const forward = (sig: Deno.Signal) => () => child.kill(sig);
    const onTerm = forward("SIGTERM");
    const onInt = forward("SIGINT");
    Deno.addSignalListener("SIGTERM", onTerm);
    Deno.addSignalListener("SIGINT", onInt);
    const status = await child.status;
    Deno.removeSignalListener("SIGTERM", onTerm);
    Deno.removeSignalListener("SIGINT", onInt);
    return status.code;
  }
  async read(path: string): Promise<string | undefined> {
    try {
      return await Deno.readTextFile(path);
    } catch (e) {
      if (e instanceof Deno.errors.NotFound) return undefined;
      throw e;
    }
  }
  async list(path: string): Promise<string[]> {
    const names: string[] = [];
    // readDir reports entries; it doesn't follow links inside the folder.
    for await (const e of Deno.readDir(path)) names.push(e.name);
    return names.sort();
  }
  async stat(path: string): Promise<Stat | undefined> {
    try {
      const s = await Deno.lstat(path);
      // A stat with no owner or mode can't be checked: fail closed.
      if (s.uid === null || s.gid === null || s.mode === null) {
        throw new Error(`lstat ${path} gave no owner, group or mode`);
      }
      const kind = s.isSymlink
        ? "link"
        : s.isFile
        ? "file"
        : s.isDirectory
        ? "dir"
        : "other";
      return { kind, uid: s.uid, gid: s.gid, mode: s.mode & 0o7777 };
    } catch (e) {
      if (e instanceof Deno.errors.NotFound) return undefined;
      throw e;
    }
  }
  async exists(path: string): Promise<boolean> {
    try {
      await Deno.lstat(path);
      return true;
    } catch (e) {
      if (e instanceof Deno.errors.NotFound) return false;
      throw e;
    }
  }
  /**
   * A refusal, an unreachable host, the firewall's own EPERM or silence all
   * mean "doesn't answer". Deno's own permission refusal (NotCapable, an
   * address the run line doesn't allow) means the check didn't happen: it
   * throws, and the add-on stops.
   */
  async answers(host: string, port: number): Promise<boolean> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<false>((r) => {
      timer = setTimeout(() => r(false), 3000);
    });
    const conn = Deno.connect({ hostname: host, port }).then((c) => {
      c.close();
      return true;
    }, (e) => {
      if (e instanceof Deno.errors.NotCapable) throw e;
      return false;
    });
    try {
      return await Promise.race([conn, timeout]);
    } finally {
      clearTimeout(timer);
    }
  }
  log(line: string): void {
    console.log(line);
  }
}

if (import.meta.main) {
  const r = await start(new RealBox());
  Deno.exit(r.ok ? 0 : (r.code && r.code !== 0 ? r.code : 1));
}
