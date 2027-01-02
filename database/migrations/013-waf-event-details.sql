ALTER TABLE monitoring_events
  ADD COLUMN IF NOT EXISTS request_method TEXT,
  ADD COLUMN IF NOT EXISTS rule_id TEXT,
  ADD COLUMN IF NOT EXISTS attack_category TEXT,
  ADD COLUMN IF NOT EXISTS severity INTEGER,
  ADD COLUMN IF NOT EXISTS engine_version TEXT,
  ADD COLUMN IF NOT EXISTS crs_version TEXT,
  ADD COLUMN IF NOT EXISTS transaction_id TEXT,
  ADD COLUMN IF NOT EXISTS rule_description TEXT,
  ADD COLUMN IF NOT EXISTS matched_pattern TEXT,
  ADD COLUMN IF NOT EXISTS user_agent TEXT;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'monitoring_events_request_method_check') THEN
    ALTER TABLE monitoring_events
      ADD CONSTRAINT monitoring_events_request_method_check
      CHECK (request_method IS NULL OR request_method ~ '^[!#$%&''*+.^_`|~0-9A-Za-z-]{1,16}$');
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'monitoring_events_rule_id_check') THEN
    ALTER TABLE monitoring_events
      ADD CONSTRAINT monitoring_events_rule_id_check
      CHECK (rule_id IS NULL OR rule_id ~ '^[0-9]{1,20}$');
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'monitoring_events_attack_category_check') THEN
    ALTER TABLE monitoring_events
      ADD CONSTRAINT monitoring_events_attack_category_check
      CHECK (attack_category IS NULL OR attack_category IN (
        'General', 'Injection', 'LFI', 'Node.js', 'PHP', 'RCE', 'RFI', 'SQLi', 'XSS',
        'Method enforcement', 'Protocol attack', 'Protocol enforcement'
      ));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'monitoring_events_severity_check') THEN
    ALTER TABLE monitoring_events
      ADD CONSTRAINT monitoring_events_severity_check
      CHECK (severity IS NULL OR severity BETWEEN 0 AND 7);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'monitoring_events_engine_version_check') THEN
    ALTER TABLE monitoring_events
      ADD CONSTRAINT monitoring_events_engine_version_check
      CHECK (engine_version IS NULL OR engine_version ~ '^ModSecurity v[0-9][A-Za-z0-9.+-]{0,31}$');
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'monitoring_events_crs_version_check') THEN
    ALTER TABLE monitoring_events
      ADD CONSTRAINT monitoring_events_crs_version_check
      CHECK (crs_version IS NULL OR crs_version ~ '^[0-9][A-Za-z0-9.+-]{0,31}$');
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'monitoring_events_transaction_id_check') THEN
    ALTER TABLE monitoring_events
      ADD CONSTRAINT monitoring_events_transaction_id_check
      CHECK (transaction_id IS NULL OR transaction_id ~ '^[A-Za-z0-9._-]{1,128}$');
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'monitoring_events_rule_description_check') THEN
    ALTER TABLE monitoring_events
      ADD CONSTRAINT monitoring_events_rule_description_check
      CHECK (rule_description IS NULL OR char_length(rule_description) <= 512);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'monitoring_events_matched_pattern_check') THEN
    ALTER TABLE monitoring_events
      ADD CONSTRAINT monitoring_events_matched_pattern_check
      CHECK (matched_pattern IS NULL OR matched_pattern IN (
        'Rule match in REQUEST_URI (matched value redacted)',
        'Rule match in REQUEST_HEADERS (matched value redacted)',
        'Rule match in REQUEST_BODY (matched value redacted)',
        'Rule match in REQUEST_COOKIES (matched value redacted)',
        'Rule match in ARGS (matched value redacted)',
        'Rule match in XML (matched value redacted)',
        'Rule match in FILES (matched value redacted)',
        'Rule match in MULTIPART_PART_HEADERS (matched value redacted)',
        'Rule matched request data (matched value redacted)'
      ));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'monitoring_events_user_agent_check') THEN
    ALTER TABLE monitoring_events
      ADD CONSTRAINT monitoring_events_user_agent_check
      CHECK (user_agent IS NULL OR char_length(user_agent) <= 512);
  END IF;
END;
$$;

CREATE INDEX IF NOT EXISTS idx_monitoring_events_source_ip_time
  ON monitoring_events (source_ip, occurred_at DESC);
