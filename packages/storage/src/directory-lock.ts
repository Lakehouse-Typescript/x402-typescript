import { randomBytes } from "node:crypto";
import { mkdir, readFile, readdir, readlink, rename, rm, rmdir, unlink, writeFile } from "node:fs/promises";
import { hostname } from "node:os";
import { join } from "node:path";
import { PaymentError } from "@x402-typescript/core";

export interface DirectoryLockOptions {
  /** How long to wait for the lock before giving up. */
  timeoutMs: number;
  /** Error code thrown when the wait times out. */
  busyCode: string;
  retryMs?: number;
}

interface Owner { host: string; pid: number; start?: string; boot?: string; space?: string }

const recheckMs = 500;
const occupied = new Set(["EEXIST", "ENOTEMPTY", "EPERM", "EACCES"]);
const code = (error: unknown): string | undefined => (error as NodeJS.ErrnoException).code;
const optional = (value: Promise<string>): Promise<string | undefined> => value.then((text) => text.trim(), () => undefined);

/** Reads a process's state and start time, which tells it from a later process with the same number. Available on Linux. */
async function processOf(pid: number): Promise<{ state?: string; start?: string }> {
  const stat = await optional(readFile(`/proc/${pid}/stat`, "utf8"));
  const [state, start] = stat ? [0, 19].map((field) => stat.slice(stat.lastIndexOf(")") + 2).split(" ")[field]) : [];
  return { ...(state ? { state } : {}), ...(start ? { start } : {}) };
}

let self: Promise<Owner> | undefined;
function identity(): Promise<Owner> {
  return self ??= (async () => {
    const [{ start }, boot, space] = await Promise.all([
      processOf(process.pid), optional(readFile("/proc/sys/kernel/random/boot_id", "utf8")), optional(readlink("/proc/self/ns/pid")),
    ]);
    return { host: hostname(), pid: process.pid, ...(start ? { start } : {}), ...(boot ? { boot } : {}), ...(space ? { space } : {}) };
  })();
}

/** True only when the owner is certain to be gone. Owners on other hosts or in other containers cannot be checked. */
async function abandoned(owner: Owner): Promise<boolean> {
  const own = await identity();
  if (owner.host !== own.host || owner.boot !== own.boot || owner.space !== own.space) return false;
  try { process.kill(owner.pid, 0); }
  catch (error) {
    if (code(error) === "ESRCH") return true;
    // Any other error means that the number is in use, possibly by another user's process.
  }
  const { state, start } = await processOf(owner.pid);
  // A killed process keeps its number in the states Z and X until its parent has noticed.
  return state === "Z" || state === "X" || (start !== undefined && owner.start !== undefined && start !== owner.start);
}

/** Removes the claim of a dead owner. Unlinking a uniquely named file succeeds once, so a new owner is never evicted. */
async function clearAbandoned(path: string): Promise<boolean> {
  let names: string[];
  try { names = await readdir(path); }
  catch (error) { if (code(error) === "ENOENT") return true; throw error; }
  if (names.length === 0) { await rmdir(path).catch(() => {}); return true; }
  if (names.length > 1) return false;
  const claim = join(path, names[0]!);
  let owner: Owner;
  try { owner = JSON.parse(await readFile(claim, "utf8")) as Owner; }
  catch (error) { return code(error) === "ENOENT"; }
  if (typeof owner?.pid !== "number" || !await abandoned(owner)) return false;
  await unlink(claim).catch((error: unknown) => { if (code(error) !== "ENOENT") throw error; });
  await rmdir(path).catch(() => {});
  return true;
}

/**
 * Runs an operation while holding an exclusive lock that is shared by every process using the same path.
 * The lock of a process that died on this machine is taken over. Any other lock is waited for.
 */
export async function withDirectoryLock<T>(path: string, options: DirectoryLockOptions, operation: () => Promise<T>): Promise<T> {
  const token = randomBytes(12).toString("hex");
  const prepared = `${path}.${token}`;
  const deadline = Date.now() + options.timeoutMs;
  await mkdir(prepared, { mode: 0o700 });
  try {
    await writeFile(join(prepared, token), JSON.stringify(await identity()), { mode: 0o600, flag: "wx" });
    let nextCheck = 0;
    for (;;) {
      // Renaming onto a directory succeeds only while that directory is missing or empty, so one contender wins.
      try { await rename(prepared, path); break; }
      catch (error) { if (!occupied.has(code(error) ?? "")) throw error; }
      const now = Date.now();
      if (now >= nextCheck) {
        nextCheck = now + recheckMs;
        if (await clearAbandoned(path)) continue;
      }
      if (now >= deadline) throw new PaymentError(options.busyCode, `Lock is held by another process: ${path}`);
      await new Promise<void>((resolve) => setTimeout(resolve, options.retryMs ?? 20));
    }
  } catch (error) {
    await rm(prepared, { recursive: true, force: true });
    throw error;
  }
  try { return await operation(); }
  finally {
    await unlink(join(path, token)).catch(() => {});
    await rmdir(path).catch(() => {});
  }
}
