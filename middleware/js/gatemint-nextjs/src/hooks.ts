import { AuthUser, TokenClaims, EnrichmentHook, OnUserVerifiedHook } from './models';

export class HookRegistry {
  private hooks: Map<string, unknown> = new Map();

  register<T extends (...args: unknown[]) => unknown>(name: string, callback: T): void {
    this.hooks.set(name, callback);
  }

  async call<T = unknown>(
    name: string,
    ...args: unknown[]
  ): Promise<T | null> {
    const hook = this.hooks.get(name);

    if (!hook) {
      if (name === 'enrich_user_claims') {
        return {} as T;
      }
      return null;
    }

    if (typeof hook !== 'function') {
      return null;
    }

    try {
      const result = hook(...args);
      if (result instanceof Promise) {
        return (await result) as T;
      }
      return result as T;
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Unknown error';
      console.error(`Hook ${name} failed:`, message);
      return null;
    }
  }

  has(name: string): boolean {
    return this.hooks.has(name);
  }
}
