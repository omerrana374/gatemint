# taleemabad-auth-nextjs

Taleemabad auth middleware for Next.js 16+ (App Router, TypeScript). Zero-auth integration — no auth code needed.

## Installation

```bash
npm install taleemabad-auth-nextjs
```

## Quick Start

### 1. Create `middleware.ts` at project root

```typescript
import { NextRequest } from 'next/server';
import { TaleebabadAuth, createMiddleware } from 'taleemabad-auth-nextjs';

const auth = new TaleebabadAuth(
  process.env.NEXT_PUBLIC_TALEEMABAD_URL,
  process.env.NEXT_PUBLIC_TALEEMABAD_CLIENT_ID,
  process.env.TALEEMABAD_CLIENT_SECRET,
  { tokenSource: 'cookie' }
);

auth.registerEnrichmentHook(async (user_id: string) => {
  const { data: user } = await supabase
    .from('users')
    .select('role, permissions, organization_id')
    .eq('id', user_id)
    .single();

  return user || {};
});

export const middleware = createMiddleware(auth);

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'],
};
```

### 2. Set environment variables

```env
NEXT_PUBLIC_TALEEMABAD_URL=https://your-auth-service.example.com
NEXT_PUBLIC_TALEEMABAD_CLIENT_ID=<your-client-id>
TALEEMABAD_CLIENT_SECRET=<your-client-secret>
```

### 3. Use in route handlers

```typescript
import { NextRequest, NextResponse } from 'next/server';
import { getUser, requireUser } from 'taleemabad-auth-nextjs/server';

export async function GET(request: NextRequest) {
  const user = getUser(request);
  
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }

  return NextResponse.json({ message: `Hello, ${user.username}!` });
}
```

Or with the wrapper:

```typescript
import { withAuth } from 'taleemabad-auth-nextjs/server';
import { NextRequest, NextResponse } from 'next/server';

export const GET = withAuth(async (request: NextRequest) => {
  const user = getUser(request);
  return NextResponse.json({ message: `Hello, ${user.username}!` });
});
```

## API Reference

### `TaleebabadAuth`

Main facade class.

```typescript
const auth = new TaleebabadAuth(
  authServiceUrl,
  clientId,
  clientSecret,
  {
    tokenSource: 'cookie', // 'header' | 'cookie' | 'session'
    timeout: 10000,
  }
);

auth.registerEnrichmentHook(async (user_id) => {
  // Fetch custom fields from your database
  return { role: 'teacher', permissions: { ... } };
});

auth.registerOnUserVerifiedHook(async (user, claims) => {
  // Called after user is verified and enriched
});
```

### `createMiddleware(auth)`

Returns a Next.js middleware function to intercept requests.

### `getUser(request)`

Get the authenticated user from a route handler:

```typescript
const user = getUser(request); // AuthUser | null
```

### `getClaims(request)`

Get the token claims (includes custom fields):

```typescript
const claims = getClaims(request); // TokenClaims | null
```

### `requireUser(request)`

Get user or throw `UnauthorizedError`:

```typescript
const user = requireUser(request); // AuthUser (never null)
```

### `withAuth(handler)`

Wrapper for route handlers that require authentication:

```typescript
export const GET = withAuth(async (request) => {
  // User is guaranteed to be authenticated
  return NextResponse.json({ ok: true });
});
```

## Types

```typescript
interface AuthUser {
  id: string;
  username: string;
  email: string;
  phone: string;
}

interface TokenClaims {
  user: AuthUser;
  custom_fields: Record<string, unknown>;
  expires_at: number;
}
```

## Login/Signup Flow

Create a login page that redirects to Taleemabad:

```typescript
// app/login/page.tsx
export default function LoginPage() {
  const clientId = process.env.NEXT_PUBLIC_TALEEMABAD_CLIENT_ID;
  const serviceUrl = process.env.NEXT_PUBLIC_TALEEMABAD_URL;

  return (
    <div className="flex flex-col gap-4">
      <a
        href={`${serviceUrl}/auth/login?org_id=${clientId}`}
        className="px-4 py-2 bg-blue-500 text-white rounded"
      >
        Login with Taleemabad
      </a>
      <a
        href={`${serviceUrl}/auth/signup?org_id=${clientId}`}
        className="px-4 py-2 bg-green-500 text-white rounded"
      >
        Sign up with Taleemabad
      </a>
    </div>
  );
}
```

After login, Taleemabad redirects to your callback route with tokens in the URL fragment. Store them in a cookie:

```typescript
// app/auth/callback/page.tsx
'use client';

import { useEffect } from 'react';
import { useRouter } from 'next/navigation';

export default function AuthCallback() {
  const router = useRouter();

  useEffect(() => {
    const hash = window.location.hash.slice(1);
    const params = new URLSearchParams(hash);

    const accessToken = params.get('access_token');
    const refreshToken = params.get('refresh_token');
    const error = params.get('error');

    if (error) {
      console.error('Auth failed:', error);
      router.push('/login?error=' + error);
      return;
    }

    if (accessToken) {
      // Store in cookies
      document.cookie = `taleemabad_token=${accessToken}; path=/; secure; samesite=lax`;
      document.cookie = `taleemabad_refresh_token=${refreshToken}; path=/; secure; httponly; samesite=lax`;
      router.push('/dashboard');
    }
  }, [router]);

  return <div>Logging in...</div>;
}
```

## License

MIT
