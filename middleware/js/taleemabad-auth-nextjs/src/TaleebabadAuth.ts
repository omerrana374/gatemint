import { AuthConfig, AuthUser, TokenClaims, EnrichmentHook, OnUserVerifiedHook } from './models';
import { TaleebabadAuthClient } from './client';
import { HookRegistry } from './hooks';

export class TaleebabadAuth {
  private config: AuthConfig;
  private client: TaleebabadAuthClient;
  public hooks: HookRegistry;

  constructor(
    authServiceUrl: string,
    clientId: string,
    clientSecret: string,
    options: {
      tokenSource?: 'header' | 'session' | 'cookie';
      timeout?: number;
    } = {}
  ) {
    if (!clientId || !clientSecret || !authServiceUrl) {
      throw new Error('clientId, clientSecret, and authServiceUrl are required');
    }

    this.config = {
      auth_service_url: authServiceUrl,
      client_id: clientId,
      client_secret: clientSecret,
      token_source: options.tokenSource || 'header',
      timeout: options.timeout || 10000,
    };

    this.client = new TaleebabadAuthClient(
      authServiceUrl,
      clientId,
      clientSecret,
      options.timeout || 10000
    );

    this.hooks = new HookRegistry();
  }

  registerEnrichmentHook(hook: EnrichmentHook): void {
    this.hooks.register('enrich_user_claims', hook);
  }

  registerOnUserVerifiedHook(hook: OnUserVerifiedHook): void {
    this.hooks.register('on_user_verified', hook);
  }

  getConfig(): AuthConfig {
    return this.config;
  }

  getClient(): TaleebabadAuthClient {
    return this.client;
  }

  async logout(token: string): Promise<{ success: boolean; error?: string }> {
    return this.client.logout(token);
  }
}
