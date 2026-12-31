SET lock_timeout = '5s';

ALTER TABLE used_proof SET (
  -- High-churn table whose rows expire within minutes: keep vacuum aggressive and leave room on pages
  fillfactor = 80,
  autovacuum_vacuum_scale_factor = 0.02,
  autovacuum_analyze_scale_factor = 0.05,
  autovacuum_vacuum_cost_delay = 2
);
