import { PaymentError } from "@x402-typescript/core";

export interface HttpConcurrencyOptions {
  /** Maximum active requests per origin for this client. Omit for unrestricted concurrency. */
  maxConcurrency?: number;
  /** Waiting requests per origin when concurrency is limited. Defaults to 1,000. Use zero to fail fast. */
  maxQueueSize?: number;
}

interface Origin {
  active: number;
  waiting: Set<() => void>;
}

export function requestScheduler(options: HttpConcurrencyOptions) {
  const { maxConcurrency, maxQueueSize = 1000 } = options;
  if (maxConcurrency === undefined && options.maxQueueSize === undefined) return undefined;
  if (maxConcurrency === undefined || !Number.isSafeInteger(maxConcurrency) || maxConcurrency < 1 ||
      !Number.isSafeInteger(maxQueueSize) || maxQueueSize < 0) {
    throw new PaymentError("invalid_http_concurrency");
  }
  const origins = new Map<string, Origin>();
  return async function schedule<T>(url: string, signal: AbortSignal, send: () => Promise<T>): Promise<T> {
    signal.throwIfAborted();
    const origin = new URL(url).origin;
    let pool = origins.get(origin);
    if (!pool) {
      pool = { active: 0, waiting: new Set() };
      origins.set(origin, pool);
    }
    const { waiting } = pool;
    if (pool.active < maxConcurrency) {
      pool.active++;
    } else {
      if (waiting.size >= maxQueueSize) throw new PaymentError("http_queue_full");
      await new Promise<void>((resolve, reject) => {
        const resume = () => {
          signal.removeEventListener("abort", abort);
          resolve();
        };
        const abort = () => {
          waiting.delete(resume);
          reject(signal.reason);
        };
        waiting.add(resume);
        signal.addEventListener("abort", abort, { once: true });
      });
    }
    try {
      signal.throwIfAborted();
      return await send();
    } finally {
      // Hand the slot directly to the oldest waiter so a new arrival cannot jump the queue.
      const next = waiting.values().next().value;
      if (next) {
        waiting.delete(next);
        next();
      } else if (--pool.active === 0) {
        origins.delete(origin);
      }
    }
  };
}
