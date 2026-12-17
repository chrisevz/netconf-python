# netconf-python

An Itential IAG5 Python-script driver that pushes a ready-made NETCONF `<config>` XML
payload to a Cisco device. It shows a preview first and has a safe way back. Transport is
NETCONF over SSH (port 830).

## Platform support

| Service | IOS XE | NX-OS |
|---|---|---|
| `netconf-is-alive` | verified on a device | verified on a device |
| `netconf-get-config` | verified on a device | verified on a device |
| `netconf-preview-config` | verified on a device | verified on a device (`xml-diff` preview) |
| `netconf-send-config-xml` | verified on a device | verified on a device |
| `netconf-confirm-commit` | verified on a device | offline-tested only |
| `netconf-cancel-commit` | verified on a device | verified on a device |
| `netconf-save-config` | verified on a device | offline-tested only |
| `netconf-send-cli-lines` | offline-tested only | not supported (refused) |
| `netconf-existing-config-check` | verified on a device | not supported yet (returns `error_type=NotSupported`) |
| `netconf-refused-lines` | offline-tested only | not supported (not run) |

- **verified on a device**: run successfully on a real device or lab image.
- **offline-tested only**: the code path exists and passes the unit tests, but has not yet
  been run on a device.
- **not supported yet**: the service refuses the request.

One driver, the same service names for both platforms. The platform is detected from the
YANG modules the device advertises.

Verified on IOS XE 17.15.5 (Catalyst 9500 stack) and NX-OS 10.5(5) (Nexus 9000v). On IOS XE
17.18, reachability, the existing-config check and the preview are verified; the push is
not yet. Other IOS XE releases are untested. If the device cannot render the preview as
CLI text, the preview falls back to `xml-diff`.

## Services

Each service reads the device from the gateway inventory and returns JSON with `success`
(plus `error` and `error_type` on failure). All accept `timeout` (seconds, default 90).

| Service | What it does | Key inputs | Key outputs |
|---|---|---|---|
| `netconf-is-alive` | Checks NETCONF reachability and returns device facts | optional `check_tacacs` (`true`/`1`/`yes`) | `alive`, `output` (software version), `platform`, `capabilities`, `persist_confirmed_commit`; with `check_tacacs` also `tacacs` |
| `netconf-get-config` | Reads running or candidate config as XML | `source`, `filter` | `config` |
| `netconf-preview-config` | Stages `config_xml` in the candidate, diffs it against running, then discards it. Never commits | `config_xml` (or `config_xml_parts` + `config_xml_part_2..40`), `force_discard`, `diff`, `lock_timeout`, `payload_check_only` | `diff`, `diff_rows`, `diff_stats`, `running_hash`, `preview_mode`, `timings` |
| `netconf-send-config-xml` | Pushes `config_xml` (lock, edit, validate, commit) | `config_xml` (or `config_xml_parts` + `config_xml_part_2..40`), `expect_running_hash`, `confirm_timeout`, `lock_timeout`, `payload_check_only`, optional `refusal_check_seconds` (default 150, 0 = skip) | `commit`, `confirmed_commit`, `drift_check`; with `confirm_timeout` also `persist_id`, `confirm_deadline_utc`; when the commit or another RPC times out also `commit_timed_out`, `session_freed`, `netconf_restart_needed`, `candidate_lock_holder_session`; when the device refuses the commit also `apply_refused`, `half_applied`, `changed_sections`, `refusal_check_seconds`, `rpc_*` (see Behaviour notes) |
| `netconf-confirm-commit` | Makes a pending confirmed commit permanent | `persist_id` | `success` |
| `netconf-cancel-commit` | Rolls a pending confirmed commit back now | `persist_id` | `success`, `rolled_back` |
| `netconf-send-cli-lines` | Sends allow-listed CLI lines through the IOS XE CLI-over-NETCONF RPC (IOS XE only) | `cli_lines`, `lock_timeout` | `mode`, `sent`, `lines_sent`, `undo_lines`, `before`, `verified`, `timings` |
| `netconf-save-config` | Copies running to startup (write memory) | - | `method` |
| `netconf-existing-config-check` | Read-only: does the device already carry configuration? (IOS XE only) | optional `spare_ports` (comma-separated interface names) | `found`, `findings` (at most 20), `findings_total`; with `spare_ports` also `spare_in_use` |
| `netconf-refused-lines` | Read-only: which CLI lines did the switch refuse in its latest NETCONF commit? Reads the switch's own log over SSH (IOS XE only) | optional `timeout` (default 60), `window_seconds` (default 900), `max_lines` (default 30) | `read_ok`, `refused_lines`, `refused_lines_count`, `shown_count`, `success_lines_count`, `window_seconds`, `command_used`, `channel_used`, `attempts`, `error` |

## netconf-refused-lines

When an IOS XE switch refuses a NETCONF commit, the operator sees only "refused". The switch's own
log names every refused CLI line: `show logging profile netconf-yang` marks each applied line
`SUCCESS` and each refused one `FAILURE`. NETCONF has no RPC that runs a show command on
17.15/17.18, so this service reads that log over SSH.

- **Read-only.** It runs `show logging profile netconf-yang start last <M> minutes` (M =
  window_seconds/60 rounded up, plus 1) so the switch decodes only recent logs, and the plain
  `show logging profile netconf-yang`. IOS XE allows one channel per SSH session and may close the
  session after an exec channel ends, so EVERY attempt uses its own fresh SSH connection. Order: exec
  start-last, exec plain, then an interactive shell (after `terminal length 0`) for each command whose
  exec gave nothing or errored. It stops at the first attempt that returns command log lines. An
  answered "no log lines" or `% Invalid input` is not retried in a shell. In the shell it learns the
  exact prompt and stops only when the text after the command echo ends with that prompt. All
  attempts share one `timeout`. It sends nothing else and changes nothing on the switch.
- **Privilege.** The SSH user needs enough privilege to run the show command (privilege 15 in
  practice); if not, `read_ok` is false.
- **SSH needs the gateway allowed on the vty ACL.** SSH is port 22 on the same host, with the same
  user and password the driver uses for NETCONF (the host key is not checked, like the NETCONF
  session). If the vty ACL or the SSH server blocks the gateway, the call returns `read_ok=false`.
- **Window.** Lines are kept when they fall within `window_seconds` (default 900) of the NEWEST
  time stamp in the output, not of the current time, so a read right after a refused commit shows
  that commit and its failed undo, not older history. The log lines carry either a full date
  (`2026/12/10 15:13:29.059 ...`) or a bare time (`14:03:41.492 ...`); with no date, a time that
  steps back by more than 12 hours is read as midnight passing.
- **Masked.** Keys, passwords, secrets, SNMP communities (including `snmp-server host <ip> ...
  <community>`), SNMP user passphrases, TACACS/RADIUS/NTP/OSPF/IKE keys, pre-shared keys and long
  hash or token strings become `<MASKED>` before anything is returned. Lines are cut at 300 characters.
- **Bounded.** `timeout` (default 60 s, the switch can be slow to decode its logs) covers the whole
  read. Only the last 5 MB of output is kept (the newest lines are at the end); when older output was
  dropped the result has `output_truncated: true`.
- **Output.** `success` (true when the service ran, also for a failed read), `read_ok`,
  `refused_lines` (masked, in log order, exact duplicates dropped, at most `max_lines`, default 30),
  `refused_lines_count` (total after dedupe), `shown_count`, `success_lines_count` (applied lines
  in the window), `window_seconds`, `command_used` (`start-last` or `plain`), `channel_used` (`exec` or
  `shell`), `attempts` (also on failure) and, only when it happened, `output_truncated: true`. When `read_ok` is false: `error` (short plain text, never a
  secret) and `error_type` (`AuthenticationFailed`, `ConnectionFailed`, `Timeout`, `ReadFailed`,
  `NotSupported`, `NoLogLines`, `SshUnavailable`).
- **attempts.** A list, one entry per connection tried: `{command: start-last|plain, channel:
  exec|shell, outcome: lines|no-lines|invalid-input|empty|error, bytes, error_type (only on error)}`.
  No output text and no secrets. Use it to see which command and channel work on a given switch.
- **Empty values.** All three inputs are optional; an empty value means the default.

## netconf-send-cli-lines

On IOS XE 17.18 the line `spanning-tree vlan <list> priority <n>` cannot be committed through
edit-config (the device turns it into an invalid CLI line) and it has no XML form. This service
sends the exact CLI line through the device's `config-ios-cli-rpc` instead.

- **Allow-list.** Only `spanning-tree vlan <list> priority <n>` (n is 0..61440, a multiple of
  4096) and its undo `no spanning-tree vlan <list> priority` are ever sent; at most 20 lines, all
  apply or all undo. Anything else is refused before connecting (`LineNotAllowed`).
- **No rollback.** The lines go straight to running, outside any confirmed commit. Run it after
  `netconf-confirm-commit` and before `netconf-save-config`.
- **Lock gate.** It first takes and releases the candidate lock, so it refuses while another
  session is editing or a confirmed commit is still pending.
- **Before-state and undo.** In apply mode the current STP priorities are read first. It refuses
  if an instance already has a custom priority (`StpPriorityAlreadyCustom`), and does nothing
  (`already_applied`) if everything already matches. The result returns `undo_lines`; send them
  back through the same service to restore the exact previous state. The change runs before save,
  so until the config is saved a reload also brings the saved config back.
- **Verify.** In a new session it reads the STP bridge priority again and checks every active
  instance in the sent VLANs (`StpPriorityNotApplied` / `StpPriorityNotRestored` on a mismatch).

## Typical flow

1. `netconf-preview-config` with `config_xml`. A person reviews the `diff`.
2. `netconf-send-config-xml` with the same `config_xml`, `expect_running_hash` set to the
   preview's `running_hash`, and `confirm_timeout` (seconds).
3. Verify the change, then `netconf-confirm-commit` with the returned `persist_id`
   (or `netconf-cancel-commit` to roll back).
4. `netconf-save-config` to write it to startup.

## Behaviour notes

- **The device owns the rollback timer.** With `confirm_timeout`, the push is a persistent
  confirmed commit (RFC 6241, `:confirmed-commit:1.1`). The change is live, and the device
  reverts it by itself unless `netconf-confirm-commit` arrives with the `persist_id` in
  time. A dead workflow or gateway therefore still ends in a rollback. A device without
  confirmed-commit 1.1 is refused (`error_type=NoConfirmedCommit`) before anything is
  edited. There is no fallback to a plain commit. Confirm fails if the timer has already
  run out. Save to startup only after a successful confirm. Without `confirm_timeout` the
  push is a plain commit.
- **Drift guard.** `expect_running_hash` is the `running_hash` from the preview. If the
  running config has changed since, the push is refused with `error_type=ConfigDrift`. On
  IOS XE, if the check cannot be made, the push is refused too (`DriftCheckUnavailable`).
- **Refused commit: is running half-applied?** If the device refuses lines at apply time,
  `commit` fails with `error_type=RPCError` and the result carries `apply_refused=true`
  plus `rpc_tag`, `rpc_type`, `rpc_severity`, `rpc_info`, `rpc_path`, `rpc_message`. The
  device then tries to undo the whole change, and that undo can fail too, leaving running
  partly changed (seen on IOS XE 17.15 StackWise Virtual: `DMI-5-SYNC_NEEDED ... Failed to
  rollback configuration`). NETCONF only shows the real running config after the device
  resyncs (about 60 s later), so the driver reads running before the edit, then polls it
  every 10 s for up to `refusal_check_seconds` (default 150, a margin over the resync;
  `0` skips the check). `half_applied=true` means running differs from before the push;
  `changed_sections` then lists the NAMES of the top-level sections that differ (for
  example `["aaa","logging","tacacs"]`, never any value). `half_applied="unknown"` means no
  difference was seen in the window, the pre-edit read failed, or the check was skipped.
  It is never `false`, because the NETCONF view may still be stale. The window is only
  waited after a refused commit; other failures (validation, lock, timeout) and successful
  pushes are unchanged. On NX-OS the check is not run (no extra read; `half_applied="unknown"`,
  `refusal_check_seconds=0`). Example:

  ```json
  {"success": false, "error_type": "RPCError", "error": "<device message>",
   "apply_refused": true, "half_applied": true,
   "changed_sections": ["aaa", "tacacs"], "refusal_check_seconds": 150,
   "rpc_tag": "<tag>", "rpc_type": "<type>", "rpc_severity": "error",
   "rpc_info": "<text>", "rpc_path": "<xpath>", "rpc_message": "<text>",
   "drift_check": "none"}
  ```
- **Commit timeout (fast return).** If the commit (or an earlier RPC of the push) times out,
  nothing more is sent on that stuck session (no discard, no unlock; each used to wait the
  full timeout again, 931 s instead of ~300 s on an IE3500 17.18). The driver drops its
  connection, sends one `kill-session` from a fresh session (30 s cap) and proves the result
  by taking and releasing the candidate lock there (5 s close). Extra result fields:
  `commit_timed_out`, `session_freed` (true/false) and, when not freed,
  `netconf_restart_needed=true` with a plain `error` ("The switch did not finish the commit in
  time and its NETCONF session is stuck; NETCONF must be restarted on the switch (netconf-yang
  off, wait a few minutes, on) before the next run."). If the lock is still held,
  `candidate_lock_holder_session` names the session when the device reports it. A confirmed
  commit keeps `persist_id` and `confirmed_commit_state="unknown"`, and its error text adds that the switch removes the change by itself at the confirm deadline. If the lock is held by a different session than the stuck one, `session_freed=true`, `candidate_locked_by_other=true` and the error says to wait for that session (no restart is requested). Other failures (refused
  commit, validation) still discard and unlock as before.
- **RPC error details.** Validation and commit errors carry the device's `rpc_tag`, `rpc_type`,
  `rpc_severity`, `rpc_info`, `rpc_path`, `rpc_message` (device text only, never the config).
- **Dirty candidate and locks.** If the candidate holds uncommitted changes from another
  session, preview returns `error_type=DirtyCandidate` with a `dirty_diff`.
  `force_discard=true` discards them and continues. If another session holds the lock
  longer than `lock_timeout`, the call returns `CandidateLocked`.
- **Stuck sessions.** If a session cannot be closed cleanly (for example after a timeout),
  the driver opens a new session and ends the old one with `kill-session`, so it does not
  keep holding the candidate lock. Best effort: it never changes the result.
- **Secrets.** `netconf-preview-config` and `netconf-send-config-xml` refuse a `config_xml`
  that still contains an unresolved `$GATEWAYSECRET_` placeholder, so a literal
  placeholder is never sent to a device.
- **Large payloads.** The gateway passes each parameter as one command-line argument, and
  Linux refuses to start a program when one argument exceeds 128 KiB (the gateway then
  returns `return_code` -255 with no output). To send a bigger `config_xml`, split it at
  tag boundaries into up to 40 pieces: `config_xml` (piece 1), `config_xml_part_2` ...
  `config_xml_part_40`, and set `config_xml_parts` to the number of pieces. The driver
  joins them in order, checks that every piece is present, that every piece except the
  last ends with `>`, and that the result is well-formed XML with a `<config>` root. Any
  failure returns `error_type=PayloadAssemblyError` before a device connection is made.
  Results carry `payload` (`parts`, `length`); the preview also carries `sha256` of the
  joined payload. Without `config_xml_parts`, `config_xml` is used as given and a stray
  `config_xml_part_N` is refused. `payload_check_only=true` assembles and checks the
  payload, returns `payload` and `unresolved_placeholders` (a count) and stops without
  connecting to a device (no inventory node is needed). A joined payload that holds a U+FFFD
  replacement character (a damaged character) is refused.
- **StackWise Virtual ports.** Before the lock and any edit, `netconf-preview-config` and
  `netconf-send-config-xml` read the interfaces the config names (`native/interface/<Type>/name`,
  any type) from running, with a name-selection filter. If any of them carries
  `stackwise-virtual`, the call returns `error_type=StackwiseVirtualPort` with
  `protected_ports`, `committed=false`, and nothing is staged. A failed or unreadable read
  refuses too. A config without native interface entries (for example NX-OS) skips the read.
- **Existing-config check.** `netconf-existing-config-check` returns only short finding
  lines, never config text or keys.
- **TACACS check (optional).** With `check_tacacs=true`, `netconf-is-alive` does one extra
  read-only `<get>` of `aaa-data/aaa-tacacs-stats` (Cisco-IOS-XE-aaa-oper) and adds
  `tacacs: {answered, servers: [{group, address, port, messages_sent, messages_received,
  connection_timeouts, connection_failures}], reason}`. `answered` is true when any server
  has `messages_received > 0`. Any problem (read error, empty reply, NX-OS, parse error)
  gives `answered=false` with a plain `reason`; it never changes `success` or `alive`. If the
  login fails, no read is attempted and the `tacacs` key is absent. Off by default.
- **Spare-port check (optional).** With `spare_ports="GigabitEthernet1/3,GigabitEthernet1/4"`,
  `netconf-existing-config-check` adds `spare_in_use: [{name, reasons}]` for each listed port
  that is oper-up (Cisco-IOS-XE-interfaces-oper) or has a description, an access VLAN other
  than 1, a switchport mode, trunk allowed VLANs, a channel-group or an IPv4 address in
  running config (`[]` = none in use; a name the device does not have is not listed). If
  either read fails, the whole call returns `success=false`. Only presence is read, never
  description text or secrets. `found`/`findings` are unchanged. Off by default.
- **`preview_mode`** is always present. `device-rendered` is the device's own CLI text
  (IOS XE 17.15.5-class images). `xml-diff` is a structural XML diff (NX-OS, and IOS XE
  images without the render RPC).
- **`diff_rows`** holds side-by-side data: changed lines plus 3 lines of context, at most
  5000 rows, as raw text (not HTML-escaped). `timings` lists the time taken per step.
- **Security.** The driver connects with `hostkey_verify=False`, so SSH host keys are not
  checked. Review this before wider production use.

## Requirements

- Python 3 with `ncclient==0.6.19` and `lxml==5.2.2` (`requirements.txt`; the versions
  tested on the gateway).
- On the device: NETCONF enabled and port 830 reachable from the gateway. On IOS XE this
  means `netconf-yang`, plus `netconf-yang feature candidate-datastore` for
  candidate/commit.
- Inventory node attributes: `itential_host`, `itential_user`, `itential_password`, and
  optionally `itential_driver_options.netconf` (`port`, `timeout`, `lock_timeout`,
  `lock_poll_interval`).

## Import into IAG5

1. Put this code in your own repository. Keep `requirements.txt` in the same folder as
   `main.py`: the gateway installs the packages from the service's working directory.
2. `services.yml` holds the 10 decorators and 10 services and no `repositories` block.
   Each service names a repository entry that already exists on the gateway
   (`repository:`); that entry holds the URL, the branch or commit (`reference`) and the
   login, so the same file works on every gateway cluster. The gateway pulls the
   repository on every service run, so a branch reference deploys every merge at once.
3. Set `repository:` to your gateway's repository entry name and `working-directory:` to
   the folder that holds `main.py` (relative to the repository root).
4. Import `services.yml` with Force: in Gateway Manager (the import screen accepts YAML),
   or `iagctl db import services.yml --force`.
5. Import adds and replaces by name but never deletes. List what the gateway has with
   `iagctl get services` and `iagctl get decorators`, and remove anything no longer in
   `services.yml`. Check workflow bindings before deleting a service. Delete services
   first, then their decorators (delete does not check references):
   ```bash
   iagctl delete service <name>
   iagctl delete decorator <name>
   ```
   Older iagctl versions take `iagctl delete service python-script <name>`.

### Upgrading a gateway that already has these services

Service names have not changed. A gateway imported before the rename of
`netconf-send-config-xml` still sends the old internal op name `netconf-send-command`.
`main.py` accepts it, so nothing breaks before you re-import.

## Run locally and test

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

NETCONF_OP=netconf-is-alive python main.py --host 192.0.2.1 --user admin --password "$PASS"
NETCONF_OP=netconf-preview-config python main.py --host 192.0.2.1 --user admin \
  --password "$PASS" --config_xml '<config>...</config>'

python3 -m unittest test_main      # offline, no device needed
```
