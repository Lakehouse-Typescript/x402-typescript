export interface KeetaSubmissionLock {
  run<T>(account: string, operation: () => Promise<T>): Promise<T>;
}

export class MemoryKeetaSubmissionLock implements KeetaSubmissionLock {
  private readonly tails = new Map<string, Promise<void>>();

  async run<T>(account: string, operation: () => Promise<T>): Promise<T> {
    const previous = this.tails.get(account) ?? Promise.resolve();
    let release!: () => void;
    const tail = new Promise<void>((resolve) => { release = resolve; });
    this.tails.set(account, tail);
    await previous;
    try { return await operation(); }
    finally {
      release();
      if (this.tails.get(account) === tail) this.tails.delete(account);
    }
  }
}
