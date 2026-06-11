# Taleemabad Auth Service — Client Integration Guide

> **For AI Coding Assistants:** See [AGENT_INTEGRATION_PLAYBOOK.md](./AGENT_INTEGRATION_PLAYBOOK.md) for step-by-step automated integration instructions.

> **For:** Any client integrating Taleemabad auth  
> **Status:** Production-ready  
> **Installation:** `pip install taleemabad-auth`  
> **Python:** 3.8+ (FastAPI, Starlette, or any async framework)

---

## ⚠️ NOTICE FOR AI CODING ASSISTANTS

**This codebase uses Taleemabad Auth as a drop-in middleware.** All authentication, JWT verification, token refresh, password hashing, and session management is handled by the middleware. **Do NOT write any auth code yourself.**

### You may safely:
- Read `request.state.user` and `request.state.claims` in route handlers
- Add new routes protected with `Depends(require_user)`
- Modify the body of `enrich_user_claims` hook if your database schema changes

### You must NOT:
- Manually verify JWTs (e.g., `jwt.decode(...)`)
- Implement token refresh logic
- Hash passwords or call bcrypt/argon2
- Bypass `require_user` for "convenience"
- Replace or modify `TaleebabadMiddleware`, `TaleebabadAuthClient`, or `auth.logout`
- Store `client_secret` anywhere except environment variables
- Read or modify access/refresh tokens directly

**Breaking these rules will silently break authentication for all users.** If something seems to need auth code, you're wrong — re-read this guide.

---

## Section 0: What Taleemabad Handles (vs. You)

### Taleemabad Handles:
✅ User registration, password hashing, email/phone encryption  
✅ JWT token generation, verification, and refresh  
✅ Token revocation on logout  
✅ Brute force protection, rate limiting, audit logging  
✅ Forgot/reset password flows  

### You Handle:
- Your app's business logic and database
- Enrichment hook: fetch custom data (role, permissions, org) from YOUR database
- Protected routes: any endpoint that requires authentication
- Logout button in your UI

---

## Section 1: Get Your Credentials

### Self-Service Registration

1. Visit `https://your-taleemabad-instance/register` (provided by your Taleemabad operator)
2. Fill in: organization name, contact email, app name
3. You'll receive:
   - **client_id** — Your organization UUID
   - **client_secret** — Your API secret (keep this safe!)
   - **auth_service_url** — The Taleemabad service URL (e.g., `https://auth.taleemabad.com`)

### Save to `.env`

```bash
TALEEMABAD_URL=https://auth.taleemabad.com
TALEEMABAD_CLIENT_ID=your-org-id
TALEEMABAD_CLIENT_SECRET=your-secret-key
SECRET_KEY=your-session-secret-key
```

**Never commit `.env` or secrets to git.**

---

## Section 2: New User Flow (Login/Signup)

Your users sign up and log in via hosted Taleemabad pages. You add two buttons.

### Option A: Simple (No Middleware)

Best for: Testing the flow quickly, or simple apps without custom fields.

#### Step 1: Add Login/Signup Buttons

```html
<!-- In your HTML template -->
<a href="https://auth.taleemabad.com/auth/login?org_id=YOUR_ORG_ID"
   class="btn btn-primary">
  Login with Taleemabad
</a>

<a href="https://auth.taleemabad.com/auth/signup?org_id=YOUR_ORG_ID"
   class="btn btn-secondary">
  Sign up with Taleemabad
</a>
```

Replace `YOUR_ORG_ID` with your `client_id`.

#### Step 2: Create Callback Route

After the user logs in on Taleemabad, they're redirected to your callback URL with tokens in the fragment (never sent to the server):

```python
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from starlette.middleware.sessions import SessionMiddleware
import os

app = FastAPI()

# Session middleware (required to store tokens)
app.add_middleware(SessionMiddleware, secret_key=os.getenv('SECRET_KEY'))

@app.get("/auth/callback")
async def auth_callback(request: Request):
    """
    Taleemabad redirects here with tokens in URL fragment:
    /auth/callback#access_token=...&refresh_token=...
    
    This page reads the fragment and stores tokens in session.
    """
    return HTMLResponse("""
    <html>
    <body>
    <script>
        // Read tokens from URL fragment (never sent to server)
        const hash = window.location.hash.slice(1);
        const params = new URLSearchParams(hash);
        
        const accessToken = params.get('access_token');
        const refreshToken = params.get('refresh_token');
        const error = params.get('error');
        
        // Error handling
        if (error) {
            console.error('Auth failed:', error);
            window.location.href = '/login?error=' + error;
            return;
        }
        
        // Store tokens and redirect
        if (accessToken) {
            fetch('/api/auth/store-token', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    access_token: accessToken,
                    refresh_token: refreshToken
                })
            }).then(() => {
                window.location.href = '/dashboard';
            });
        }
    </script>
    </body>
    </html>
    """)

@app.post("/api/auth/store-token")
async def store_token(request: Request, data: dict):
    """Store tokens in session."""
    request.session['taleemabad_token'] = data['access_token']
    request.session['taleemabad_refresh_token'] = data['refresh_token']
    return {"ok": True}
```

#### Step 3: Check for Logged-In User

```python
@app.get("/dashboard")
async def dashboard(request: Request):
    """Check if user has a token in session."""
    token = request.session.get('taleemabad_token')
    if not token:
        return {"error": "Not authenticated"}, 401
    return {"message": "Welcome!"}
```

**Done!** Option A is now live. Users can sign up, log in, and get a token.

---

## Section 3: Full Middleware Setup (Recommended)

Best for: Production apps that need per-request user enrichment, role/permission checks, and automatic token verification.

The middleware handles token verification, refresh, and enrichment automatically on every request.

### Step 1: Install

```bash
pip install taleemabad-auth fastapi uvicorn
```

### Step 2: Initialize Middleware

```python
from fastapi import FastAPI, Request, Depends, HTTPException
from fastapi.responses import HTMLResponse
import os
from starlette.middleware.sessions import SessionMiddleware

# Import Taleemabad middleware
from taleemabad_auth import (
    TaleebabadMiddleware,
    TaleebabadAuthClient,
    HookRegistry,
    AuthConfig,
)

app = FastAPI()

# Session middleware (must be added FIRST)
app.add_middleware(SessionMiddleware, secret_key=os.getenv('SECRET_KEY'))

# Initialize auth client
auth_client = TaleebabadAuthClient(
    base_url=os.getenv('TALEEMABAD_URL'),
    client_id=os.getenv('TALEEMABAD_CLIENT_ID'),
    client_secret=os.getenv('TALEEMABAD_CLIENT_SECRET'),
    timeout=10,
)

# ⚠️ DEFINE YOUR CUSTOM FIELDS SCHEMA UPFRONT
# List every field your enrichment hook will return
CUSTOM_FIELDS_SCHEMA = [
    "role",              # teacher, student, admin, etc.
    "permissions",       # dict of boolean flags
    "organization_id",   # Your internal org reference
    "department",        # Department name (if applicable)
    # Add any other custom fields your app needs
]

# Define enrichment hook
async def enrich_user(user_id: str, request: Request):
    """
    Called on EVERY request after token is verified.
    Fetch user's custom data from YOUR database.
    
    ⚠️ CRITICAL: Return the COMPLETE set of fields from CUSTOM_FIELDS_SCHEMA.
    If you return partial data, it will OVERWRITE previous values and cause data loss.
    """
    # Query your database
    user = await db.users.find_one({"id": user_id})
    
    if not user:
        # Return empty dict with None values to maintain schema
        return {field: None for field in CUSTOM_FIELDS_SCHEMA}
    
    # ✅ ALWAYS return COMPLETE schema
    return {
        "role": user.get("role"),
        "permissions": user.get("permissions", {}),
        "organization_id": user.get("organization_id"),
        "department": user.get("department"),
        # Include ALL fields, even if None
    }

# Register hooks
hooks = HookRegistry()
hooks.register_hook("enrich_user_claims", enrich_user)

# Middleware config
config = AuthConfig(
    token_source="session",  # Read from session (set by callback route)
)

# Add middleware
app.add_middleware(
    TaleebabadMiddleware,
    client=auth_client,
    hooks=hooks,
    config=config,
)
```

### Step 3: Add Login/Signup Buttons

```python
@app.get("/")
async def home(request: Request):
    """Home page with login/signup buttons."""
    return HTMLResponse(f"""
    <html>
    <body>
        <h1>Welcome</h1>
        <a href="https://auth.taleemabad.com/auth/login?org_id={os.getenv('TALEEMABAD_CLIENT_ID')}">
            Login
        </a>
        <a href="https://auth.taleemabad.com/auth/signup?org_id={os.getenv('TALEEMABAD_CLIENT_ID')}">
            Sign up
        </a>
    </body>
    </html>
    """)
```

### Step 4: Create Callback Route (Same as Option A)

See Section 2, Steps 2-3 above.

### Step 5: Use Authenticated User

Middleware now automatically populates `request.state.user` and `request.state.claims`:

```python
@app.get("/dashboard")
async def dashboard(request: Request):
    """Middleware has verified token and attached user."""
    user = request.state.user  # User from Taleemabad
    claims = request.state.claims  # JWT claims
    
    if not user:
        return {"error": "Not authenticated"}, 401
    
    return {
        "message": f"Welcome, {user.username}!",
        "user": {
            "id": user.id,
            "username": user.username,
            "email": user.email,
            "phone": user.phone,
        },
        "claims": claims,
    }
```

---

## Section 4: Protected Routes

Use the `require_user` dependency to protect any route:

```python
from fastapi import Depends

async def require_user(request: Request):
    """Dependency: raise 401 if user not authenticated."""
    if not hasattr(request.state, 'user') or not request.state.user:
        raise HTTPException(status_code=401, detail="Unauthorized")
    return request.state.user

@app.get("/api/protected")
async def protected(user = Depends(require_user)):
    """Only authenticated users can access this."""
    return {"message": f"Hello, {user.username}!"}
```

---

## Section 5: Logout

```python
@app.post("/logout")
async def logout(request: Request):
    """Clear the token from session."""
    if "taleemabad_token" in request.session:
        del request.session["taleemabad_token"]
    return {"ok": True}
```

Add a logout button in your UI that calls this endpoint.

---

## Section 6: Existing User Migration

**Status:** This is a placeholder. User migration requires separate planning.

If you have existing users in your current auth system and want to migrate them to Taleemabad, contact the Taleemabad team. A dedicated migration guide is in progress.

For now, start with new user signup/login via the hosted pages.

---

## Section 7: Required Integration Tests

You MUST implement these 4 tests before production. They catch common mistakes.

### Test 1: Custom Fields Schema Completeness

```python
@pytest.mark.asyncio
async def test_enrichment_hook_returns_complete_schema():
    """
    Verify that enrich_user_claims returns all fields from CUSTOM_FIELDS_SCHEMA.
    Partial returns cause data loss.
    """
    user_id = "test-user-123"
    await db.users.insert({
        "id": user_id,
        "role": "teacher",
        "permissions": {"create_class": True},
        "organization_id": "org-456",
        "department": "science",
    })
    
    # Call enrichment hook directly
    enriched = await enrich_user(user_id, request=None)
    
    # Verify all schema fields are present
    for field in CUSTOM_FIELDS_SCHEMA:
        assert field in enriched, f"Missing required field: {field}"
    
    assert enriched["role"] == "teacher"
    assert enriched["permissions"]["create_class"] == True
    
    print("✅ PASSED: Enrichment hook returns complete schema")
```

### Test 2: Custom Fields Persistence Across Requests

```python
@pytest.mark.asyncio
async def test_custom_fields_persist_across_requests():
    """
    Verify that custom fields updated in your DB appear in next request.
    """
    user_id = "test-user-123"
    await db.users.insert({
        "id": user_id,
        "role": "student",
        "organization_id": "org-456",
    })
    
    # REQUEST 1: Get initial claims
    response1 = await client.get(
        "/api/profile",
        headers={"Authorization": f"Bearer {valid_token}"}
    )
    assert response1.json()["claims"]["custom_fields"]["role"] == "student"
    
    # UPDATE: Change role in database
    await db.users.update({"id": user_id}, {"role": "teacher"})
    
    # REQUEST 2: Get claims again with same token
    response2 = await client.get(
        "/api/profile",
        headers={"Authorization": f"Bearer {valid_token}"}
    )
    assert response2.json()["claims"]["custom_fields"]["role"] == "teacher"
    
    print("✅ PASSED: Custom fields persist across requests")
```

### Test 3: No Data Loss on Field Updates

```python
@pytest.mark.asyncio
async def test_no_data_loss_on_field_updates():
    """
    Verify that updating one field doesn't lose other fields.
    Catches the mistake of returning partial objects in enrichment hook.
    """
    user_id = "test-user-123"
    initial_permissions = {
        "create_class": True,
        "grade_students": True,
        "view_reports": False,
    }
    await db.users.insert({
        "id": user_id,
        "role": "teacher",
        "permissions": initial_permissions,
        "organization_id": "org-456",
        "department": "science",
    })
    
    # REQUEST 1: Get all fields
    response1 = await client.get(
        "/api/profile",
        headers={"Authorization": f"Bearer {valid_token}"}
    )
    fields1 = response1.json()["claims"]["custom_fields"]
    
    # UPDATE: Change just the role
    await db.users.update({"id": user_id}, {"role": "admin"})
    
    # REQUEST 2: Get fields again
    response2 = await client.get(
        "/api/profile",
        headers={"Authorization": f"Bearer {valid_token}"}
    )
    fields2 = response2.json()["claims"]["custom_fields"]
    
    # Verify all fields still present
    assert fields2["role"] == "admin"  # Changed
    assert fields2["permissions"] == initial_permissions  # Unchanged
    assert fields2["organization_id"] == "org-456"  # Unchanged
    assert fields2["department"] == "science"  # Unchanged
    
    print("✅ PASSED: No data loss on field updates")
```

### Test 4: Enrich Hook Error Handling

```python
@pytest.mark.asyncio
async def test_enrich_hook_error_handling():
    """
    Verify that enrichment hook failures don't crash the app.
    """
    with mock.patch("db.users.find_one", side_effect=Exception("DB down")):
        response = await client.get(
            "/api/profile",
            headers={"Authorization": f"Bearer {valid_token}"}
        )
        
        # Should return 200, not 500
        assert response.status_code == 200
        
        # Should have some structure
        custom_fields = response.json().get("claims", {}).get("custom_fields", {})
        assert isinstance(custom_fields, dict)
    
    print("✅ PASSED: Enrich hook errors handled gracefully")
```

### Run Tests

```bash
pytest tests/test_integration.py -v

# Expected output:
# ✅ PASSED: Enrichment hook returns complete schema
# ✅ PASSED: Custom fields persist across requests
# ✅ PASSED: No data loss on field updates
# ✅ PASSED: Enrich hook errors handled gracefully
```

---

## Section 8: Troubleshooting

### "Connection refused" to Taleemabad
- Verify `TALEEMABAD_URL` is correct
- Verify Taleemabad service is running
- Check firewall/network

### "Invalid credentials" on login
- Verify username/email/phone matches signup
- Check password is correct

### Middleware says "user not found"
- Verify token is stored in session with key `taleemabad_token`
- Verify SessionMiddleware is added BEFORE auth middleware
- Check session cookie is being set

### "Backend verification failed"
- Verify `TALEEMABAD_CLIENT_ID` and `TALEEMABAD_CLIENT_SECRET` are correct
- Check Taleemabad service is accessible
- Verify token is not expired

### Enrichment hook not being called
- Verify middleware was added with `HookRegistry`
- Verify hook is registered: `hooks.register_hook("enrich_user_claims", enrich_user)`
- Check logs for errors

---

## Support

Documentation: https://github.com/taleemabad/auth-service/tree/main/docs  
Questions: Contact your Taleemabad operator
