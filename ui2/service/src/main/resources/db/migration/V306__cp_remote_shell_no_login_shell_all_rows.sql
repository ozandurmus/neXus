-- Check Point remote shell normalization, all remaining rows (docs/design/CP_REMOTE_SHELL_NORMALIZATION_CONTRACT_2026_11_11.md,
-- FROZEN -- PO APPROVED 2026-12-05). neXus never starts a login shell on a Check Point device: every gate row that carried
-- `bash -lc '<command>'` now carries the one shared prefix (CheckPointCommand.PREFIX) followed by the same command, and every row
-- that carried the phase 1 prefix (V206 MDS export, V230/V238/V239 support bundle) carries the shared prefix, which adds the optional
-- vsenv definition. A login shell reads the vendor /root/.bash_profile, which exports BASH_ENV=$HOME/.bashrc (MDS 2026-11-11;
-- R82 Jumbo Hotfix Take 132 gateways 2026-12-05): the fork storm of docs/design/INCIDENT_2026_11_11_MDS_FORK_STORM.md.
-- source_document_pointer is left as it was (the gate registry fixture carries the same pointers).
-- Commands, vendors, scopes, contexts, action classes, sign-off state, timeouts and frequencies are unchanged; only the shell framing is.
SELECT set_config('app.actor_fingerprint', 'migration:V306_cp_remote_shell_no_login_shell_all_rows', true);
SELECT set_config('app.action_id', 'gate_registry_update_by_migration', true);

-- 1. bash -lc '<command>'  ->  prefix || <command>   (a nested '"'"' quote is unquoted: nothing is nested any more)
UPDATE gate_registry SET canonical_command_key =
  'unset BASH_ENV ENV; . /etc/profile.d/CP.sh >/dev/null 2>&1; [ -r /etc/profile.d/vsenv.sh ] && . /etc/profile.d/vsenv.sh >/dev/null 2>&1; unset BASH_ENV ENV; '
  || replace(substr(canonical_command_key, 11, length(canonical_command_key) - 11), '''"''"''', '''')
WHERE vendor = 'check_point'
  AND left(canonical_command_key, 10) = 'bash -lc ''' AND right(canonical_command_key, 1) = '''';

-- 2. the phase 1 prefix  ->  the shared prefix
UPDATE gate_registry SET canonical_command_key =
  'unset BASH_ENV ENV; . /etc/profile.d/CP.sh >/dev/null 2>&1; [ -r /etc/profile.d/vsenv.sh ] && . /etc/profile.d/vsenv.sh >/dev/null 2>&1; unset BASH_ENV ENV; '
  || substr(canonical_command_key, 81)
WHERE vendor = 'check_point'
  AND left(canonical_command_key, 80) = 'unset BASH_ENV ENV; . /etc/profile.d/CP.sh >/dev/null 2>&1; unset BASH_ENV ENV; ';

-- 2b. With the one shared prefix the M5 HCP listing is byte-identical to the support bundle's cp_sb_ls_hcp_last (both expert context):
-- two rows with one canonical key is an AMBIGUOUS_GATE_RESOLUTION. Its key is narrowed with its own context, as V160 narrowed the
-- phase B collection reads (expert_collect). The command, class, timeout, frequency and sign-off state are unchanged.
UPDATE gate_registry SET shell_context = 'expert_measure'
WHERE gate_id = 'cp_syslog_measure_ls_hcp' AND shell_context = 'expert';

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM gate_registry WHERE vendor = 'check_point'
      AND (canonical_command_key LIKE '%bash -lc%' OR canonical_command_key LIKE '%bash -l %')) THEN
    RAISE EXCEPTION 'Check Point gate row still starts a login shell after the normalization';
  END IF;
  IF EXISTS (SELECT vendor, platform_role_scope, shell_context, transport_kind, canonical_command_key FROM gate_registry
      WHERE canonical_command_key LIKE 'unset BASH_ENV ENV; . /etc/profile.d/CP.sh%'
      GROUP BY vendor, platform_role_scope, shell_context, transport_kind, canonical_command_key HAVING count(*) > 1) THEN
    RAISE EXCEPTION 'two gate rows share one canonical key after the normalization';
  END IF;
  IF EXISTS (SELECT 1 FROM gate_registry WHERE vendor = 'check_point'
      AND left(canonical_command_key, 80) = 'unset BASH_ENV ENV; . /etc/profile.d/CP.sh >/dev/null 2>&1; unset BASH_ENV ENV; ') THEN
    RAISE EXCEPTION 'Check Point gate row still carries the phase 1 prefix after the normalization';
  END IF;
END $$;
