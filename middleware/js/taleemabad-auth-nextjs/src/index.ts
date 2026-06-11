// Main facade
export { TaleebabadAuth } from './TaleebabadAuth';

// Middleware factory
export { createMiddleware } from './middleware';

// Server-side helpers
export {
  getUser,
  getClaims,
  requireUser,
  withAuth,
  UnauthorizedError,
} from './server';

// Models and types
export type {
  AuthUser,
  TokenClaims,
  VerifyTokenResponse,
  SyncUserProfileRequest,
  SyncUserProfileResponse,
  AuthConfig,
  EnrichmentHook,
  OnUserVerifiedHook,
} from './models';

// Components (lower-level, for advanced use)
export { TaleebabadAuthClient } from './client';
export { HookRegistry } from './hooks';
