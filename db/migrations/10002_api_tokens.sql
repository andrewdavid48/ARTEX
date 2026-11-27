-- Read-only access tokens for API clients such as the artex-mcp server. The
-- operator creates and revokes them in the console (System, Access tokens).
-- Only the SHA-256 of a token is stored; the token itself is shown once, when
-- it is created. prefix is the token's first characters, kept so the operator
-- can tell tokens apart. scope is 'read' only: such a token may call the GET
-- routes listed in server/access_tokens.go and nothing else.
--
-- A revoked token keeps its row (revoked_at set) as a record of who had
-- access. Global configuration: not part of a task archive.
CREATE TABLE IF NOT EXISTS api_tokens (
    id           BIGSERIAL PRIMARY KEY,
    name         TEXT NOT NULL,
    prefix       TEXT NOT NULL,
    token_hash   TEXT NOT NULL UNIQUE,
    scope        TEXT NOT NULL DEFAULT 'read' CHECK (scope IN ('read')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at TIMESTAMPTZ,
    expires_at   TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ
);
