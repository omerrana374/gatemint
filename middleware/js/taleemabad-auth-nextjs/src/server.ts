import { NextRequest, NextResponse } from 'next/server';
import { AuthUser, TokenClaims } from './models';

export function getUser(request: NextRequest): AuthUser | null {
  const userHeader = request.headers.get('x-taleemabad-user');
  if (!userHeader) {
    return null;
  }
  try {
    return JSON.parse(userHeader) as AuthUser;
  } catch {
    return null;
  }
}

export function getClaims(request: NextRequest): TokenClaims | null {
  const claimsHeader = request.headers.get('x-taleemabad-claims');
  if (!claimsHeader) {
    return null;
  }
  try {
    return JSON.parse(claimsHeader) as TokenClaims;
  } catch {
    return null;
  }
}

export function requireUser(request: NextRequest): AuthUser {
  const user = getUser(request);
  if (!user) {
    throw new UnauthorizedError('User not authenticated');
  }
  return user;
}

export function withAuth(
  handler: (request: NextRequest) => Promise<NextResponse> | NextResponse
) {
  return async (request: NextRequest) => {
    try {
      requireUser(request);
      return handler(request);
    } catch (error) {
      if (error instanceof UnauthorizedError) {
        return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
      }
      throw error;
    }
  };
}

export class UnauthorizedError extends Error {
  constructor(message: string = 'Unauthorized') {
    super(message);
    this.name = 'UnauthorizedError';
  }
}
