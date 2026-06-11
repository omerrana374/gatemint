# Taleemabad V2 Middleware Architecture

## Core Principle

**Zero Auth Code in Client**

- Client downloads middleware, adds **one line of setup** in main file
- Client adds **one-liner on logout**
- Everything else is automatic
- Client never writes: token validation, JWT verification, token refresh, user enrichment logic
- No public key distribution
- No auth logic leaks into client codebase

---

## The Problem We're Solving

**Current (V1):**
- Clients get public key, verify JWT locally
- Security gap: clients can forge tokens
- Clients have to handle token refresh themselves
- Clients have to manage user data sync

**V2 Solution:**
- Middleware sits in client app
- Middleware verifies JWT backend-to-backend (client_id:client_secret)
- Middleware automatically refreshes tokens
- Middleware automatically syncs user data
- Client app is completely auth-agnostic

---

## Architecture Overview

```
Client Frontend              Client Backend                  Taleemabad Auth Service
                         (Taleemabad Middleware)
     │                            │                                    │
     │ login with phone/email     │                                    │
     ├───────────────────────────→ │                                    │
     │                            │ POST /api/login                    │
     │                            ├───────────────────────────────────→│
     │                            │                                    │
     │                            │ { access_token, refresh_token }   │
     │                            │←───────────────────────────────────┤
     │                            │                                    │
     │                    (store tokens)                              │
     │                            │                                    │
     │ request with access_token  │                                    │
     ├───────────────────────────→ │                                    │
     │                            │                                    │
     │              (MIDDLEWARE INTERCEPTS)                           │
     │                  ├─ Extract token from header                  │
     │                  ├─ POST /api/verify-token (backend-to-backend)
     │                  ├────────────────────────────────────────────→│
     │                  │ (send: token, client_id, client_secret)    │
     │                  │                                            │
     │                  │ { valid: true, user: {...} }              │
     │                  │←────────────────────────────────────────────┤
     │                  │                                            │
     │                  ├─ Call enrichUserClaims hook                │
     │                  │  (fetch custom fields from CLIENT's DB)   │
     │                  │                                            │
     │                  ├─ POST /api/sync-user-profile              │
     │                  ├────────────────────────────────────────────→│
     │                  │ (send: user + enriched custom fields)     │
     │                  │                                            │
     │                  │ 200 OK                                     │
     │                  │←────────────────────────────────────────────┤
     │                  │                                            │
     │                  ├─ Attach to request.state:                  │
     │                  │  - request.state.user (core fields)       │
     │                  │  - request.state.claims (custom fields)   │
     │                            │                                    │
     │                 (continue to route handler)                   │
     │                            │                                    │
     │ response                   │                                    │
     │←───────────────────────────┤                                    │
     │                            │                                    │
```

---

## Middleware Components

### 1. HTTP Client (`client.py`)
```python
class TaleebabadAuthClient:
    """Handles all HTTP communication with Taleemabad service"""
    
    async def verify_token(self, token: str) -> dict:
        """POST /api/verify-token (backend-to-backend)"""
        # HTTP Basic Auth: client_id:client_secret
        # Returns: { valid: bool, user: {...}, error?: str }
    
    async def login(self, phone_or_email: str, password: str) -> dict:
        """POST /api/login"""
        # Returns: { access_token, refresh_token }
    
    async def refresh(self, refresh_token: str) -> dict:
        """POST /api/refresh"""
        # Returns: { access_token, refresh_token }
    
    async def logout(self, refresh_token: str) -> dict:
        """POST /api/logout"""
        # Revokes refresh_token server-side
    
    async def sync_user_profile(self, user_id: str, custom_fields: dict) -> dict:
        """POST /api/sync-user-profile"""
        # Stores custom_fields in our JSONB
```

### 2. Request Interceptor (`middleware.py`)
```python
class TaleebabadMiddleware:
    """Intercepts every request, validates JWT, enriches claims"""
    
    async def __call__(self, request: Request, call_next):
        # 1. Extract access token from Authorization header
        # 2. Verify token backend-to-backend (POST /api/verify-token)
        # 3. If expired, refresh automatically (POST /api/refresh)
        # 4. Call enrichUserClaims hook (client's custom logic)
        # 5. Sync enriched data to Taleemabad (POST /api/sync-user-profile)
        # 6. Attach user + claims to request.state
        # 7. Continue to route handler
        # 8. Update response with new tokens (if refreshed)
```

### 3. Hook Registry (`hooks.py`)
```python
class HookRegistry:
    """Allows client to register callbacks"""
    
    @register_hook("enrich_user_claims")
    async def enrich_dars_user(user_id: str) -> dict:
        """Client defines this — fetch custom fields from their DB"""
        # Fetch from THEIR database
        # Return: { role, permissions, org_id, ... }
    
    @register_hook("on_user_verified")
    async def handle_verified_user(user, claims):
        """Optional: called after user is verified"""
        # Log, analytics, etc.
```

### 4. Token Manager (`token.py`)
```python
class TokenManager:
    """Handles token storage, expiry checks, refresh logic"""
    
    def is_expired(token: str) -> bool:
        """Quick local check (without verification)"""
    
    async def ensure_valid(request: Request) -> str:
        """If token expired, refresh it automatically"""
```

### 5. Schema Registry (`schema.py`)
```python
class SchemaRegistry:
    """Client defines their schema, middleware knows what to fetch"""
    
    def register_schema(self, core_fields: list, custom_fields: list):
        """
        core_fields: ["username", "email", "phone"]
        custom_fields: ["role", "permissions", "organization_id"]
        """
```

---

## Data Storage Strategy

### Taleemabad Auth Service Database

**users table:**
```sql
CREATE TABLE users (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL,
    username VARCHAR(255),
    email VARCHAR(255),
    phone VARCHAR(20),
    password_hash VARCHAR(255),
    created_at TIMESTAMP,
    updated_at TIMESTAMP,
    custom_fields JSONB  -- Per-org custom data
);
```

**custom_fields JSONB example:**
```json
{
  "dars": {
    "role": "teacher",
    "permissions": {
      "create_class": true,
      "grade_students": true,
      "view_reports": false
    },
    "organization_id": "dars-org-uuid",
    "custom_profile_field": "custom_value"
  },
  "another_client": {
    "role": "admin",
    "permissions": { ... },
    ...
  }
}
```

**refresh_tokens table:**
```sql
CREATE TABLE refresh_tokens (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL,
    token_hash VARCHAR(255) NOT NULL,
    revoked_at TIMESTAMP,
    expires_at TIMESTAMP,
    created_at TIMESTAMP
);
```

### Client's Database

**Whatever they already have** — middleware fetches from here.

Example (Dars):
```sql
-- Dars's users table (unchanged)
CREATE TABLE users (
    id UUID PRIMARY KEY,
    username VARCHAR(255),
    email VARCHAR(255),
    phone VARCHAR(20),
    password_hash VARCHAR(255),
    role VARCHAR(50),
    permissions JSONB,
    organization_id UUID,
    created_at TIMESTAMP
);
```

---

## The Flow — Request Lifecycle

### 1. **Login** (Client's responsibility)

**Client code:**
```javascript
// Frontend (Dars's own login form)
const response = await fetch('http://localhost:8000/api/login', {
  method: 'POST',
  body: JSON.stringify({ phone: "+923001234567", password: "..." })
});
const { access_token, refresh_token } = await response.json();
localStorage.setItem('access_token', access_token);
// Refresh token stored in HTTP-only cookie by middleware
```

**What happens:**
1. Frontend sends phone + password to client's backend
2. Client's backend sends to Taleemabad: `POST /api/login`
3. Taleemabad returns: access_token + refresh_token
4. **Middleware intercepts response**
5. Middleware stores refresh_token in HTTP-only cookie
6. Client stores access_token in localStorage
7. Login complete

**Client's login endpoint:**
```python
@app.post("/api/login")
async def login(request: Request, credentials: LoginRequest):
    # Client just proxies to Taleemabad
    response = await auth.client.login(
        phone_or_email=credentials.phone_or_email,
        password=credentials.password
    )
    return response
```

**Note:** Client's login endpoint is optional. They could call Taleemabad directly from frontend. But if they proxy through their backend, that's fine — middleware doesn't care.

---

### 2. **Request with Token** (Automatic enrichment)

**Flow:**
```
1. Frontend sends: GET /api/classes
   Headers: Authorization: Bearer eyJhbGci...

2. Request hits Taleemabad Middleware (before route handler)
   
   a. Extract token: eyJhbGci...
   
   b. Quick local check: is token obviously expired?
      (Read exp claim without verification)
      NO → continue
      YES → go to refresh logic (step 3)
   
   c. Verify token backend-to-backend:
      POST https://auth.taleemabad.com/api/verify-token
      Authorization: Basic dars-org-uuid:client-secret
      { "token": "eyJhbGci..." }
      
      Response:
      {
        "valid": true,
        "user": {
          "id": "user-123",
          "username": "ahmed",
          "email": "ahmed@dars.com",
          "phone": "+923001234567"
        },
        "expires_at": 1714003600
      }
   
   d. Extract user_id: "user-123"
   
   e. Call enrichUserClaims hook:
      (Client's custom logic to fetch their DB)
      
      Returns:
      {
        "role": "teacher",
        "permissions": {
          "create_class": true,
          "grade_students": true
        },
        "organization_id": "dars-org-uuid"
      }
   
   f. Sync enriched data back to Taleemabad:
      POST https://auth.taleemabad.com/api/sync-user-profile
      Authorization: Basic dars-org-uuid:client-secret
      {
        "user_id": "user-123",
        "custom_fields": {
          "role": "teacher",
          "permissions": {
            "create_class": true,
            "grade_students": true
          },
          "organization_id": "dars-org-uuid"
        }
      }
      
      Taleemabad stores this in users.custom_fields['dars']
   
   g. Attach to request context:
      request.state.user = {
        "id": "user-123",
        "username": "ahmed",
        "email": "ahmed@dars.com",
        "phone": "+923001234567"
      }
      
      request.state.claims = {
        "role": "teacher",
        "permissions": {
          "create_class": true,
          "grade_students": true
        },
        "organization_id": "dars-org-uuid"
      }

3. Route handler executes:
   @app.get("/api/classes")
   async def get_classes(request: Request):
       user_id = request.state.user['id']
       role = request.state.claims['role']
       
       if role != 'teacher':
           return 403
       
       return db.classes.find({'teacher_id': user_id})
   
   Response: [class1, class2, ...]

4. Middleware post-processing (response hook):
   (optional: update cookies if token was refreshed)
```

---

### 3. **Token Refresh** (Automatic on expiry)

**When:**
- Access token has expired (exp < now)
- Refresh token still valid

**Flow:**
```
1. Middleware detects: token.exp < now()

2. Extract refresh_token from HTTP-only cookie

3. POST https://auth.taleemabad.com/api/refresh
   Authorization: Basic dars-org-uuid:client-secret
   { "refresh_token": "eyJyZWZ..." }
   
   Response:
   {
     "access_token": "eyJhbGci... (new)",
     "refresh_token": "eyJyZWZ... (new, rotated)"
   }

4. Middleware updates HTTP-only cookie with new refresh_token

5. Middleware continues request with new access_token

6. After response, update Set-Cookie header with new refresh_token
```

**Client code:** Zero. Automatic.

---

### 4. **Logout** (One-liner)

**Client's logout endpoint:**
```python
@app.post("/user/logout")
async def logout(request: Request):
    await auth.logout(request)  # ← ONE LINER
    return {"status": "logged out"}
```

**What middleware.logout() does:**
```python
async def logout(self, request: Request):
    # 1. Extract refresh_token from HTTP-only cookie
    refresh_token = request.cookies.get('taleemabad_refresh_token')
    
    # 2. Revoke on server:
    #    POST https://auth.taleemabad.com/api/logout
    #    { "refresh_token": "..." }
    await self.client.logout(refresh_token)
    
    # 3. Clear cookie
    response = JSONResponse({"status": "logged out"})
    response.delete_cookie('taleemabad_refresh_token')
    return response
```

**Client code needed:** One line in logout endpoint. That's it.

---

## Backend-to-Backend JWT Verification

### Why?

**❌ V1 Approach (insecure):**
```
Client has public key
Client verifies JWT locally
Problem: Client could forge their own tokens
```

**✅ V2 Approach (secure):**
```
Only Taleemabad has private key
Client calls Taleemabad to verify (backend-to-backend)
Client cannot forge tokens
```

### How?

**POST /api/verify-token**

```
Request:
POST https://auth.taleemabad.com/api/verify-token
Authorization: Basic dars-org-uuid:client-secret-key
Content-Type: application/json

{
  "token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9..."
}

Response (valid):
{
  "valid": true,
  "user": {
    "id": "user-uuid",
    "username": "ahmed",
    "email": "ahmed@dars.com",
    "phone": "+923001234567"
  },
  "expires_at": 1714003600
}

Response (invalid):
{
  "valid": false,
  "error": "Token expired"
}
```

**Credentials sent via HTTP Basic Auth:**
```
Authorization: Basic base64(client_id:client_secret)
```

**On Taleemabad side:**
```python
# In auth service
@app.post("/api/verify-token")
async def verify_token(request: Request, payload: VerifyTokenRequest):
    # 1. Extract Authorization header
    auth_header = request.headers.get("Authorization")
    client_id, client_secret = decode_basic_auth(auth_header)
    
    # 2. Verify credentials (check against org secrets)
    org = db.organizations.find_one({"id": client_id})
    if not org or org['client_secret'] != client_secret:
        return 401, {"error": "Invalid credentials"}
    
    # 3. Verify JWT signature with private key
    try:
        claims = jwt.decode(
            payload.token,
            private_key=PRIVATE_KEY,
            algorithms=["RS256"]
        )
    except jwt.ExpiredSignatureError:
        return {"valid": false, "error": "Token expired"}
    except jwt.InvalidSignatureError:
        return {"valid": false, "error": "Invalid signature"}
    
    # 4. Check if token is revoked
    if is_revoked(payload.token):
        return {"valid": false, "error": "Token revoked"}
    
    # 5. Return user info
    user = db.users.find_one({"id": claims["sub"]})
    return {
        "valid": true,
        "user": {
            "id": user.id,
            "username": user.username,
            "email": user.email,
            "phone": user.phone
        },
        "expires_at": claims["exp"]
    }
```

---

## Middleware Setup (Client's Code)

### Installation

```bash
pip install taleemabad-auth
```

### Configuration

```python
# main.py (or app.py)
from fastapi import FastAPI, Request
from taleemabad_auth import TaleebabadAuth, require_user

app = FastAPI()

# 1. Initialize middleware
auth = TaleebabadAuth(
    auth_service_url="https://auth.taleemabad.com",
    client_id="dars-org-uuid",
    client_secret="your-secret-key",
    schema={
        "core_fields": ["username", "email", "phone"],
        "custom_fields": ["role", "permissions", "organization_id", "department"]
    }
)

# 2. Register enrichment hook (client's custom logic)
@auth.register_hook("enrich_user_claims")
async def enrich_dars_user(user_id: str) -> dict:
    """Fetch custom fields from Dars's database"""
    user = await db.users.find_one({"id": user_id})
    return {
        "role": user.get("role"),
        "permissions": user.get("permissions"),
        "organization_id": user.get("organization_id"),
        "department": user.get("department")
    }

# 3. Optional: register post-verification hook
@auth.register_hook("on_user_verified")
async def log_user_activity(user, claims):
    """Called after user is verified and enriched"""
    await db.audit_logs.insert_one({
        "user_id": user["id"],
        "action": "api_request",
        "timestamp": datetime.now(),
        "claims": claims
    })

# 4. Add middleware to app
app.add_middleware(auth.middleware)

# 5. Protected route example
@app.get("/api/profile")
async def get_profile(request: Request = Depends(require_user)):
    user = request.state.user
    claims = request.state.claims
    return {
        "id": user["id"],
        "username": user["username"],
        "email": user["email"],
        "role": claims["role"],
        "permissions": claims["permissions"]
    }

# 6. Login endpoint (optional proxy)
@app.post("/api/login")
async def login(request: Request, credentials: LoginRequest):
    return await auth.client.login(
        phone_or_email=credentials.phone_or_email,
        password=credentials.password
    )

# 7. Logout endpoint (ONE LINER)
@app.post("/api/logout")
async def logout(request: Request):
    await auth.logout(request)  # ← ONE LINER
    return {"status": "logged out"}
```

---

## JWT Payload

**What's in the access token:**
```json
{
  "sub": "user-uuid",
  "username": "ahmed",
  "email": "ahmed@dars.com",
  "phone": "+923001234567",
  "org_id": "dars-org-uuid",
  "iat": 1714000000,
  "exp": 1714003600
}
```

**Custom fields are NOT in JWT.** They're fetched per-request via `enrichUserClaims` hook.

**Why separate?**
- JWT is authentication (proving who you are) — doesn't change mid-session
- Custom fields are authorization (what you can do) — can change anytime
- Per-request fetching ensures fresh data
- If role changes, user sees it on next request

---

## Request State After Middleware

**In any route handler:**
```python
@app.get("/api/something")
async def handler(request: Request = Depends(require_user)):
    # Middleware has populated these:
    
    user = request.state.user
    # {
    #   "id": "user-uuid",
    #   "username": "ahmed",
    #   "email": "ahmed@dars.com",
    #   "phone": "+923001234567"
    # }
    
    claims = request.state.claims
    # {
    #   "role": "teacher",
    #   "permissions": {
    #     "create_class": true,
    #     "grade_students": true
    #   },
    #   "organization_id": "dars-org-uuid",
    #   "department": "Mathematics"
    # }
    
    # Handler can access both
    if claims["role"] != "teacher":
        return 403, {"error": "Only teachers allowed"}
    
    # Create class for this user
    return await db.classes.create({
        "teacher_id": user["id"],
        "department": claims["department"]
    })
```

---

## Client's Obligations (Minimal)

1. **Install middleware**
   ```bash
   pip install taleemabad-auth
   ```

2. **Initialize in main file** (5 lines)
   ```python
   auth = TaleebabadAuth(...)
   auth.register_hook("enrich_user_claims", my_hook)
   app.add_middleware(auth.middleware)
   ```

3. **Define enrichment hook** (their custom DB fetch logic)
   ```python
   @auth.register_hook("enrich_user_claims")
   async def enrich(user_id):
       return await db.users.find_one({"id": user_id})
   ```

4. **Add logout endpoint** (one-liner)
   ```python
   @app.post("/api/logout")
   async def logout(request: Request):
       await auth.logout(request)
       return {"status": "logged out"}
   ```

5. **Optional: Login endpoint** (proxy to Taleemabad)
   ```python
   @app.post("/api/login")
   async def login(creds):
       return await auth.client.login(creds.phone, creds.password)
   ```

**That's it. No auth logic. No token handling. No JWT verification. No refresh logic.**

---

## Security Guarantees

✅ **No public key distributed** — eliminates token forgery
✅ **Backend-to-backend verification** — only Taleemabad verifies signatures
✅ **Refresh token rotation** — each use invalidates old token
✅ **HTTP-only cookies** — refresh token can't be stolen by XSS
✅ **PII encrypted at rest** — phone/email encrypted in our database
✅ **Per-request token validation** — can't reuse stale tokens
✅ **Audit trail** — every login/logout/API call logged
✅ **Brute force protection** — 5 failures → 15 min lockout
✅ **Rate limiting** — 20 req/min on auth endpoints
✅ **Multi-tenant isolation** — each org's data is separate

---

## How Middleware Doesn't Break Client's Flow

1. **Existing database unchanged**
   - Client's users table stays as-is
   - Client's login/logout logic stays as-is
   - Client's auth forms stay as-is

2. **Route handlers unchanged**
   - Just read `request.state.user` and `request.state.claims`
   - Middleware populates these automatically
   - No changes to existing handlers

3. **Frontend unchanged**
   - Sends tokens normally in Authorization header
   - Stores access token in localStorage (client's choice)
   - Middleware handles the rest

4. **Optional login endpoint**
   - Client can proxy to Taleemabad
   - Or keep their own login logic
   - Middleware doesn't care

5. **Logout is transparent**
   - Middleware handles revocation server-side
   - Frontend just deletes token (normal logout)
   - Client adds one-liner to call middleware.logout()

---

## The Advantages

| Feature | V1 (Before) | V2 (Middleware) |
|---|---|---|
| Public key distribution | ✓ Required | ✗ Not needed |
| Token forgery possible | ✓ Yes | ✗ No |
| Client auth code | ✓ Required | ✗ Zero |
| Token refresh logic | ✓ Client implements | ✗ Middleware automatic |
| Custom field sync | ✓ Manual | ✗ Automatic per-request |
| Logout token revocation | ✓ Optional | ✓ Automatic |
| Brute force protection | ✓ Server-side | ✓ Server-side |
| PII encryption | ✓ At rest | ✓ At rest |
| Audit trail | ✓ Logs | ✓ Comprehensive |
| Integration effort | 40-60 hours | 2-3 hours |

---

## Implementation Checklist (for Taleemabad team)

- [ ] Add `POST /api/verify-token` endpoint
- [ ] Add `POST /api/sync-user-profile` endpoint
- [ ] Add `JSONB custom_fields` column to users table
- [ ] Create migration for custom_fields column
- [ ] Add client_secret storage to organizations table
- [ ] Implement HTTP Basic Auth validation
- [ ] Implement token revocation check in verify_token
- [ ] Build Python middleware package (`taleemabad-auth`)
- [ ] Build JavaScript SDK (`@taleemabad/auth-sdk`) — optional but recommended
- [ ] Write comprehensive integration guides
- [ ] Write schema registration guide
- [ ] Write hook development guide

---

## Security Backbone

✨ **"Core PII handler. RBAC, encryption, consent management, audit trails. The security backbone."**

- **Core PII handler** — username, email, phone stored encrypted in JSONB, at-rest encryption
- **RBAC** — client defines roles/permissions, middleware enriches per-request
- **Encryption** — AES-256-GCM for phone/email
- **Consent management** — audit trail of all access/modifications
- **Audit trails** — every login, logout, token refresh, user modification logged
- **The security backbone** — middleware sits between client and network, validates every request, centralizes all auth decisions in one place (Taleemabad)

Client never handles sensitive auth logic. All security decisions made by Taleemabad.

