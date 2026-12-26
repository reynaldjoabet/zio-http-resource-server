-- The DPoP proofs that were used, so that none is accepted twice (RFC 9449 section 11.1).
--
-- The user that runs this owns the table. The server's own user only needs:
--   GRANT SELECT, INSERT, UPDATE, DELETE ON used_proof TO <the server's user>;

SET lock_timeout = '5s';

CREATE TABLE used_proof (
  -- SHA-256 of the thumbprint of the client's key and the `jti`: always 32 bytes, whatever the client sends
  proof_hash bytea       PRIMARY KEY CHECK (octet_length(proof_hash) = 32),
  -- From then on the proof is refused because of its age, and the row can be deleted
  expires_at timestamptz NOT NULL
);

-- For deleting the expired rows
CREATE INDEX used_proof_expires_at ON used_proof (expires_at);
