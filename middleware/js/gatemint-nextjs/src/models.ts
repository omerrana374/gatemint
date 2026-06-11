export interface AuthUser {
  id: string;
  username: string;
  email: string;
  phone: string;
}

export interface TokenClaims {
  user: AuthUser;
  custom_fields: Record<string, unknown>;
  expires_at: number;
}

export interface VerifyTokenResponse {
  valid: boolean;
  user?: AuthUser;
  expires_at?: number;
  error?: string;
}

export interface SyncUserProfileRequest {
  user_id: string;
  custom_fields: Record<string, unknown>;
}

export interface SyncUserProfileResponse {
  success: boolean;
  error?: string;
}

export interface AuthConfig {
  auth_service_url: string;
  client_id: string;
  client_secret: string;
  token_source: 'header' | 'session' | 'cookie';
  timeout: number;
}

export type EnrichmentHook = (user_id: string) => Promise<Record<string, unknown>>;
export type OnUserVerifiedHook = (user: AuthUser, claims: TokenClaims) => Promise<void>;
