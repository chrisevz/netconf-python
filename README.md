# netconf-python

An Itential IAG5 Python-script driver that pushes a ready-made NETCONF `<config>` XML
payload to a Cisco device, with a preview first and a safe way back. Transport is NETCONF
over SSH (port 830). One driver serves IOS XE and NX-OS with the same service names; the
platform is detected from the YANG modules the device advertises.

## Platform support

| Service | IOS XE | NX-OS |
|---|---|---|
| `netconf-is-alive` | verified | verified |
| `netconf-get-config` | verified | verified |
| `netconf-preview-config` | verified | verified (`xml-diff` preview) |
| `netconf-send-config-xml` | verified | verified |
| `netconf-confirm-commit` | verified | offline-tested only |
| `netconf-cancel-commit` | verified | verified |
| `netconf-save-config` | verified | offline-tested only |
| `netconf-send-cli-lines` | verified | refused |
| `netconf-existing-config-check` | verified | refused (`NotSupported`) |
| `netconf-refused-lines` | verified | not supported |

Verified = run on a real device (IOS XE 17.15 and 17.18, NX-OS 10.5(5)). Offline-tested only
= passes the unit tests, not yet run on a device. Other releases are untested.

## Services

Each service reads the device from the gateway inventory and returns JSON with `success`
(plus `error` and `error_type` on failure). All accept `timeout` (seconds, default 90).

| Service | What it does | Key inputs | Key outputs |
|---|---|---|---|
| `netconf-is-alive` | Checks NETCONF reachability and returns device facts | optional `check_tacacs` | `alive`, `output` (software version), `platform`, `capabilities`, `persist_confirmed_commit`, `tacacs` (with `check_tacacs`) |
| `netconf-get-config` | Reads running or candidate config as XML | `source`, `filter` | `config` |
| `netconf-preview-config` | Stages `config_xml` in the candidate, diffs it against running, then discards it. Never commits | `config_xml` (or parts), `force_discard`, `diff`, `lock_timeout`, `payload_check_only` | `diff`, `diff_rows`, `diff_stats`, `running_hash`, `preview_mode`, `timings` |
| `netconf-send-config-xml` | Pushes `config_xml` (lock, edit, validate, commit) | `config_xml` (or parts), `expect_running_hash`, `confirm_timeout`, `lock_timeout`, `payload_check_only`, optional `refusal_check_seconds` | `commit`, `confirmed_commit`, `drift_check`, `persist_id` + `confirm_deadline_utc` (with `confirm_timeout`); failure fields below |
| `netconf-confirm-commit` | Makes a pending confirmed commit permanent | `persist_id` | `confirmed` |
| `netconf-cancel-commit` | Rolls a pending confirmed commit back now | `persist_id` | `rolled_back` |
| `netconf-send-cli-lines` | Sends allow-listed CLI lines through the CLI-over-NETCONF RPC (IOS XE only) | `cli_lines`, `lock_timeout` | `mode`, `sent`, `lines_sent`, `undo_lines`, `before`, `verified`, `timings` |
| `netconf-save-config` | Copies running to startup (write memory) | - | `method` |
| `netconf-existing-config-check` | Read-only: does the device already carry configuration? Returns short finding lines only, never config text or keys (IOS XE only) | optional `spare_ports` | `found`, `findings` (at most 20), `findings_total`, `spare_in_use` (with `spare_ports`) |
| `netconf-refused-lines` | Read-only: which CLI lines the switch refused in its latest NETCONF commit, from its own log over SSH (IOS XE only) | optional `window_seconds`, `max_lines` (timeout default 60) | `read_ok`, `refused_lines`, `refused_lines_count`, `success_lines_count`, `attempts` |

## Typical flow

1. `netconf-preview-config` with `config_xml`. A person reviews the `diff`.
2. `netconf-send-config-xml` with the same `config_xml`, `expect_running_hash` set to the
   preview's `running_hash`, and `confirm_timeout` (seconds).
3. Verify the change, then `netconf-confirm-commit` with the returned `persist_id`
   (or `netconf-cancel-commit` to roll back).
4. `netconf-save-config` to write it to startup, only after a successful confirm.

## Behaviour notes

- **The device owns the rollback timer.** With `confirm_timeout` the push is a persistent
  confirmed commit (RFC 6241, `:confirmed-commit:1.1`): the change is live and the device
  reverts it by itself unless `netconf-confirm-commit` arrives with the `persist_id` in
  time, so a dead workflow or gateway still ends in a rollback. A device without 1.1 is
  refused (`NoConfirmedCommit`) before anything is edited; there is no fallback. Confirm
  fails once the timer has run out. Without `confirm_timeout` the push is a plain commit.
- **Drift guard.** If running has changed since the preview's `running_hash`, the push is
  refused (`ConfigDrift`). On IOS XE, a drift check that cannot be made refuses too
  (`DriftCheckUnavailable`).
- **Refused commit.** If the device refuses lines at commit time, the push returns
  `error_type=RPCError`, `apply_refused=true` and the device's `rpc_tag`, `rpc_type`,
  `rpc_severity`, `rpc_info`, `rpc_path`, `rpc_message` (these also come with validation
  errors; device text only, never the config). The device's own undo can fail and leave
  running partly changed, and NETCONF shows the real running config only after the device
  resyncs (about 60 s). So the driver compares running before the edit with running polled
  every 10 s for up to `refusal_check_seconds` (default 150, `0` = skip):
  `half_applied=true` plus `changed_sections` (top-level section NAMES only) when they
  differ, otherwise `half_applied="unknown"` (never `false`). Not run on NX-OS.
- **Commit timeout.** If the commit or an earlier RPC of the push times out, the driver sends
  nothing more on that session, ends it with `kill-session` from a fresh session and checks
  the candidate lock. Result fields: `commit_timed_out`, `session_freed`, and when the session
  could not be freed `netconf_restart_needed=true` (NETCONF must be restarted on the switch
  before the next run) and `candidate_lock_holder_session` if the device names it. A lock held
  by another session gives `candidate_locked_by_other=true` (wait, no restart). A confirmed
  commit keeps `persist_id` with `confirmed_commit_state="unknown"`; the switch removes the
  change by itself at the deadline. Sessions that cannot be closed cleanly in other cases are
  also ended with `kill-session` (best effort, never changes the result).
- **Dirty candidate and locks.** Uncommitted changes from another session in the candidate
  make preview return `DirtyCandidate` with a `dirty_diff`; `force_discard=true` discards
  them and continues. A lock held longer than `lock_timeout` returns `CandidateLocked`.
- **Secrets.** Preview and push refuse a `config_xml` that still holds an unresolved
  `$GATEWAYSECRET_` placeholder.
- **Large payloads.** One gateway parameter cannot exceed 128 KiB (the gateway then returns
  `return_code` -255 with no output). Split a bigger `config_xml` at tag boundaries into up
  to 40 pieces (`config_xml`, `config_xml_part_2` ... `config_xml_part_40`) and set
  `config_xml_parts`. The driver joins and checks them (all present, well-formed XML with a
  `<config>` root, no U+FFFD character) before connecting, else `PayloadAssemblyError`.
  Results carry `payload` (`parts`, `length`; preview also `sha256`).
  `payload_check_only=true` only assembles and checks the payload and reports
  `unresolved_placeholders`, without connecting (no inventory node needed).
- **StackWise Virtual ports.** Preview and push refuse a config that names an interface
  carrying `stackwise-virtual` in running (`StackwiseVirtualPort`, `protected_ports`,
  nothing staged); a failed read refuses too.
- **TACACS check.** `check_tacacs=true` adds one read-only `<get>` of
  `aaa-data/aaa-tacacs-stats`: `tacacs: {answered, servers: [...], reason}`. `answered` is
  true when any server has received messages. A problem gives `answered=false` with a
  `reason` and never changes `success` or `alive`.
- **Spare-port check.** `spare_ports="GigabitEthernet1/3,GigabitEthernet1/4"` adds
  `spare_in_use: [{name, reasons}]` for each listed port that is oper-up or has a
  description, an access VLAN other than 1, a switchport mode, trunk allowed VLANs, a
  channel-group or an IPv4 address (`[]` = none). Only presence is read. A failed read
  makes the call `success=false`.
- **`preview_mode`** is always present: `device-rendered` (the device's own CLI text, IOS XE
  17.15-class) or `xml-diff` (NX-OS, and IOS XE images without the render RPC).
  `diff_rows` holds side-by-side rows (changes plus 3 lines of context, at most 5000).
- **Security.** The driver connects with `hostkey_verify=False` (SSH host keys not checked).

## netconf-send-cli-lines

On IOS XE 17.18, `spanning-tree vlan <list> priority <n>` cannot be committed through
edit-config and has no XML form, so this service sends the CLI line through the device's
`config-ios-cli-rpc`.

- **Allow-list.** Only `spanning-tree vlan <list> priority <n>` (0..61440, a multiple of
  4096) and its undo `no spanning-tree vlan <list> priority`; at most 20 lines, all apply or
  all undo. Anything else is refused before connecting (`LineNotAllowed`).
- **No rollback.** The lines go straight to running. Run it after `netconf-confirm-commit`
  and before `netconf-save-config`.
- **Lock gate.** It refuses while another session holds the candidate or a confirmed commit
  is pending.
- **Before-state and undo.** It refuses to overwrite a custom priority
  (`StpPriorityAlreadyCustom`), does nothing when everything already matches
  (`already_applied`), and returns `undo_lines` that restore the previous state.
- **Verify.** A new session reads the STP bridge priority again (`StpPriorityNotApplied` /
  `StpPriorityNotRestored` on a mismatch).

## netconf-refused-lines

A refused NETCONF commit only says "refused". The switch's log
(`show logging profile netconf-yang`) marks each applied line `SUCCESS` and each refused one
`FAILURE`, and NETCONF cannot run a show command on 17.15/17.18, so this service reads that
log over SSH.

- **Read-only.** It runs only that show command (recent minutes first, then the full log),
  each attempt on a fresh SSH connection, and changes nothing.
- **Access.** SSH port 22 on the same host with the NETCONF login; the user needs privilege
  15 and the gateway must be allowed on the vty ACL, otherwise `read_ok=false`.
- **Window.** Keeps lines within `window_seconds` (default 900) of the NEWEST log line, so a
  read right after a refused commit shows that commit and its failed undo.
- **Masked.** Keys, passwords, secrets, SNMP communities and similar values become
  `<MASKED>`; lines are cut at 300 characters.
- **Output.** `refused_lines` (log order, duplicates dropped, at most `max_lines`, default
  30), `refused_lines_count`, `shown_count`, `success_lines_count`, `window_seconds`,
  `command_used`, `channel_used`, `attempts` (one entry per connection: command, channel,
  outcome, bytes; no text). `success` is true whenever the service ran; a failed read gives
  `read_ok=false`, a short `error` and `error_type` (`AuthenticationFailed`,
  `ConnectionFailed`, `Timeout`, `ReadFailed`, `NotSupported`, `NoLogLines`,
  `SshUnavailable`). Empty inputs mean the defaults.

## Requirements

- Python 3 with `ncclient==0.6.19` and `lxml==5.2.2` (`requirements.txt`).
- On the device: NETCONF on port 830, reachable from the gateway. On IOS XE:
  `netconf-yang` and `netconf-yang feature candidate-datastore`.
- Inventory node attributes: `itential_host`, `itential_user`, `itential_password`, and
  optionally `itential_driver_options.netconf` (`port`, `timeout`, `lock_timeout`,
  `lock_poll_interval`).
