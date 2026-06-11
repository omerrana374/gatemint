import { NextRequest, NextResponse } from 'next/server';
import { TaleebabadAuth } from './TaleebabadAuth';
import { TokenClaims, AuthUser } from './models';

export function createMiddleware(auth: TaleebabadAuth) {
  return async (request: NextRequest) => {
    try {
      // Extract token based on configured source
      const token = extractToken(request, auth.getConfig().token_source);

      if (!token) {
        // No token found, continue without user
        return NextResponse.next();
      }

      // Verify token with backend
      const verifyResponse = await auth.getClient().verifyToken(token);

      if (!verifyResponse.valid || !verifyResponse.user) {
        // Invalid token, continue without user
        return NextResponse.next();
      }

      const user = verifyResponse.user;
      const expiresAt = verifyResponse.expires_at || Date.now() + 3600000; // Default 1 hour

      // Call enrichment hook
      const customFields = await auth.hooks.call<Record<string, unknown>>(
        'enrich_user_claims',
        user.id
      );

      // Sync enriched data back to Taleemabad (non-fatal)
      if (customFields) {
        auth.getClient().syncUserProfile(user.id, customFields).catch((err) => {
          console.error('Failed to sync user profile:', err);
        });
      }

      // Create claims object
      const claims: TokenClaims = {
        user,
        custom_fields: customFields || {},
        expires_at: expiresAt,
      };

      // Call on_user_verified hook
      auth.hooks.call('on_user_verified', user, claims).catch((err) => {
        console.error('on_user_verified hook failed:', err);
      });

      // Pass user and claims to route handlers via request headers
      // Route handlers will read these via getUser() helper
      const response = NextResponse.next();
      response.headers.set('x-taleemabad-user', JSON.stringify(user));
      response.headers.set('x-taleemabad-claims', JSON.stringify(claims));

      return response;
    } catch (error) {
      console.error('Taleemabad middleware error:', error);
      // Fail open: on error, continue without user
      return NextResponse.next();
    }
  };
}

function extractToken(request: NextRequest, tokenSource: string): string | null {
  if (tokenSource === 'header') {
    const authHeader = request.headers.get('Authorization');
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return null;
    }
    return authHeader.slice(7);
  }

  if (tokenSource === 'cookie') {
    return request.cookies.get('taleemabad_token')?.value || null;
  }

  // Session-based (cookies in Next.js)
  return request.cookies.get('taleemabad_token')?.value || null;
}
