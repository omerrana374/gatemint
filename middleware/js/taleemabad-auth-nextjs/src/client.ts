import { AuthUser, VerifyTokenResponse, SyncUserProfileResponse } from './models';

export class TaleebabadAuthClient {
  private baseUrl: string;
  private clientId: string;
  private clientSecret: string;
  private timeout: number;

  constructor(baseUrl: string, clientId: string, clientSecret: string, timeout: number = 10000) {
    this.baseUrl = baseUrl.replace(/\/$/, '');
    this.clientId = clientId;
    this.clientSecret = clientSecret;
    this.timeout = timeout;
  }

  private getBasicAuthHeader(): string {
    const credentials = `${this.clientId}:${this.clientSecret}`;
    return 'Basic ' + Buffer.from(credentials).toString('base64');
  }

  async verifyToken(token: string): Promise<VerifyTokenResponse> {
    try {
      const response = await fetch(`${this.baseUrl}/api/verify-token`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': this.getBasicAuthHeader(),
        },
        body: JSON.stringify({ token }),
        signal: AbortSignal.timeout(this.timeout),
      });

      const data = (await response.json()) as VerifyTokenResponse;
      return data;
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Unknown error';
      return {
        valid: false,
        error: `Failed to verify token: ${message}`,
      };
    }
  }

  async syncUserProfile(
    userId: string,
    customFields: Record<string, unknown>
  ): Promise<SyncUserProfileResponse> {
    try {
      const response = await fetch(`${this.baseUrl}/api/sync-user-profile`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': this.getBasicAuthHeader(),
        },
        body: JSON.stringify({
          user_id: userId,
          custom_fields: customFields,
        }),
        signal: AbortSignal.timeout(this.timeout),
      });

      const data = (await response.json()) as SyncUserProfileResponse;
      return data;
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Unknown error';
      return {
        success: false,
        error: `Failed to sync profile: ${message}`,
      };
    }
  }

  async logout(token: string): Promise<{ success: boolean; error?: string }> {
    try {
      const response = await fetch(`${this.baseUrl}/api/logout`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': this.getBasicAuthHeader(),
        },
        body: JSON.stringify({ token }),
        signal: AbortSignal.timeout(this.timeout),
      });

      if (!response.ok) {
        return { success: false, error: `HTTP ${response.status}` };
      }

      return { success: true };
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Unknown error';
      return {
        success: false,
        error: `Failed to logout: ${message}`,
      };
    }
  }
}
