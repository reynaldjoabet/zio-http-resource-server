-- Run in the application database with a monitoring role. These statistics are
-- cumulative since reset. Compare samples over the same interval as the load test.
BEGIN READ ONLY;
SET LOCAL statement_timeout = '3s';
SELECT now() AS sampled_at, schemaname, relname,
       n_live_tup, n_dead_tup, n_tup_ins, n_tup_del, n_tup_upd,
       last_autovacuum, autovacuum_count, last_autoanalyze,
       pg_table_size(relid) AS table_bytes, pg_indexes_size(relid) AS index_bytes
FROM pg_stat_user_tables WHERE relid = 'used_proof'::regclass;

-- WAL and replication include all databases on this cluster.
SELECT now() AS sampled_at, wal_bytes, wal_records, wal_fpi, stats_reset
FROM pg_stat_wal;
SELECT application_name, state, sync_state, write_lag, flush_lag, replay_lag,
       pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn) AS replay_gap_bytes
FROM pg_stat_replication WHERE NOT pg_is_in_recovery();
COMMIT;
