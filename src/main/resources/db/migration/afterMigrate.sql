-- Flyway runs this after the migrations, as the owner of the tables. The user of the API gets only what it needs, and
-- nothing on Flyway's own table.
GRANT SELECT, INSERT, UPDATE, DELETE ON used_proof TO "${api_user}";
