-- Populate NULL client_secret values with placeholder/generated values
-- Run this on Render database to fix existing organizations

UPDATE organizations
SET client_secret = 'placeholder-' || id::text
WHERE client_secret IS NULL;

-- Verify
SELECT id, name, client_secret FROM organizations;
