#!/usr/bin/env python3
"""NETCONF service for IAG5 — Cisco IOS XE and NX-OS.

Pushes a pre-built NETCONF <config> XML payload to a device, after showing
the change as CLI text (IOS XE) or a structural XML diff for human approval.

Transport is NETCONF over SSH, port 830 (IOS XE: DMI netconf-yang).
Verified: IOS XE 17.15.5 on a Catalyst 9500 stack (device-rendered preview,
confirmed commit); NX-OS 10.5(5) on a Nexus 9000v (is-alive, candidate
get-config, xml-diff preview, confirmed commit and cancel from a new session).

Actions: netconf-refused-lines (IOS XE only; read-only, SSH), netconf-is-alive, netconf-get-config, netconf-preview-config,
netconf-send-config-xml, netconf-save-config, netconf-confirm-commit,
netconf-cancel-commit, netconf-send-cli-lines (IOS XE only), netconf-existing-config-check (IOS XE only; NX-OS
returns error_type=NotSupported).

netconf-preview-config is the core feature: it stages a proposed config_xml
change into the candidate datastore, renders/diffs it against running, and
discards — all within one session, leaving zero state on the device. It
reports which rendering mode produced the diff via preview_mode:
  - "device-rendered" — CLI diff via get-modelled-config-clis
    (Cisco-IOS-XE-cli-rpc), available on 17.15.5-class images.
  - "xml-diff" — structural XML diff via plain get-config, used when
    get-modelled-config-clis is unsupported (NX-OS, or an IOS XE image
    without the RPC).
preview_mode is always present in the result — an operator approving a
change needs to know whether they're looking at the device's own rendering
or a structural diff, never a guess.

netconf-send-config-xml pushes the same config_xml for real: lock candidate,
discard any stray staged content, edit, commit. Refuses to touch running
config with expect_running_hash set if running has drifted since a prior
netconf-preview-config call captured its hash.

netconf-send-config-xml with confirm_timeout makes that commit a persistent
confirmed commit: the change is live, but the device reverts it by itself when
the timer runs out unless netconf-confirm-commit is called with the returned
persist_id first (netconf-cancel-commit rolls it back immediately). The timer
lives on the device, so it fires even if the caller dies. Devices without
:confirmed-commit:1.1 are refused, never pushed to with a plain commit.

netconf-save-config copies running-config to startup-config (write memory)
after a successful push, so the change survives a reload. With a confirmed
commit, save only after netconf-confirm-commit succeeds.

Connection parameters are read from stdin as JSON in the gateway5
InventoryInfo format:

    {"inventory_nodes": [{"name": "...", "attributes": {
        "itential_host": "...", "itential_user": "...",
        "itential_password": "...",
        "itential_driver_options": {"netconf": {"port": 830, ...}}
    }}]}

CLI flags for connection params override stdin values — useful for local
testing.

Known limits: the connection uses hostkey_verify=False (hardening item for
production review); what get-modelled-config-clis silently omits per platform
is not confirmed (a non-empty error-message is surfaced as `warning`).

Not yet verified on a device: NX-OS netconf-confirm-commit and netconf-save-config
(the code paths exist, offline-tested only); other IOS XE models and trains (e.g.
IE 3400 / IE 3500, 17.12.x) are untested, and if the CLI render RPC is missing
the preview falls back to xml-diff.
"""

import argparse
import difflib
import hashlib
import json
import os
import re
import socket
import sys
import threading
import time
import uuid
from xml.sax.saxutils import escape as _xml_escape
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import lxml.etree as _etree

try:
    import paramiko  # ncclient depends on it
except ImportError:  # pragma: no cover
    paramiko = None
from ncclient import manager
from ncclient.xml_ import to_ele
from ncclient.operations.rpc import RPCError
from ncclient.operations.errors import TimeoutExpiredError
from ncclient.transport.errors import AuthenticationError, SSHError

# Cisco IOS XE get-modelled-config-clis RPC namespace (Cisco-IOS-XE-cli-rpc
# YANG module). RPC-only module — not advertised in the NETCONF hello
# capability list even when present, so don't gate on a capability check;
# just call it and handle unknown-element (see _get_modelled_config_clis).
_CLI_RPC_NS = "http://cisco.com/ns/yang/Cisco-IOS-XE-cli-rpc"

# NX-OS refuses an unfiltered <get-config> (operation-not-supported, "Request
# without namespace and filter is an unsupported operation"), so a read with
# no caller filter sends this whole-device subtree filter instead.
_NXOS_ROOT_FILTER = '<System xmlns="http://cisco.com/ns/yang/cisco-nx-os-device"/>'

# Single platform (IOS XE) — selects ncclient's generic IETF-style device
# handler.
_DEVICE_PARAMS = {"name": "iosxe"}


def _connect(conn):
    return manager.connect(
        host=conn["host"],
        port=conn["port"],
        username=conn["user"],
        password=conn["password"],
        hostkey_verify=False,
        device_params=_DEVICE_PARAMS,
        timeout=conn["timeout"],
        allow_agent=False,
        look_for_keys=False,
    )


@contextmanager
def _session(conn):
    """Wrap _connect() so a failure while gracefully closing the NETCONF session
    never clobbers a result already computed inside the `with` block. A device
    dropping the connection right after a commit is normal, not exceptional —
    but ncclient's Manager.__exit__() calls close_session() and lets any error
    from that RPC propagate, which would otherwise turn an operation that
    already succeeded on the device into a reported failure.
    """
    m = _connect(conn)
    try:
        yield m
    finally:
        if getattr(m, "_stuck_handled", False) is True:
            # A timed-out RPC was already cleaned up (transport dropped, kill sent
            # from a fresh session): nothing left to close or kill.
            return
        closed = False
        try:
            # Bound the close-session wait so an unresponsive device doesn't
            # hold up the whole process for the full connect timeout.
            m.timeout = min(m.timeout, 5)
            if m.connected:
                m.close_session()
            closed = True
        except Exception:
            pass
        if not closed:
            # The graceful close failed (typically the device is still busy with
            # an RPC this session sent, after a TimeoutExpiredError): drop our end
            # and kill the session on the device so it cannot keep the candidate
            # lock and block every later run.
            session_id = getattr(m, "session_id", None)
            try:
                m._session.close()
            except Exception:
                pass
            _kill_stuck_session(conn, session_id)


def _kill_stuck_session(conn, session_id, verify_lock=False):
    """Kill a NETCONF session whose graceful close failed, from a fresh session
    (what `clear netconf-yang session <id>` does on IOS XE). Seen live: a
    timed-out push left its session open on the device holding the candidate
    lock, and every later preview / push timed out behind it. Killing it makes
    the device release its locks and discard its uncommitted candidate changes
    (RFC 6241 8.3.5.2); a persistent confirmed commit survives the kill
    (RFC 6241 8.4), so the device still rolls it back at its own timer.
    Best effort: a note on stderr, never raises, never changes the result.

    Returns (freed, lock_holder). freed is True when the kill was accepted and,
    with verify_lock, the candidate lock could then really be taken (and is
    released again) from the fresh session: the device can accept a kill and
    still keep a session stuck in a commit, and a taken lock is the proof it
    did not. lock_holder is the session id the device names in a lock-denied
    reply, else None."""
    if not session_id:
        return False, None
    try:
        k = _connect(dict(conn, timeout=min(int(conn.get("timeout") or 30), 30)))
    except Exception as e:
        print(f"stuck NETCONF session {session_id}: could not open a session to kill it "
              f"({type(e).__name__})", file=sys.stderr)
        return False, None
    freed, holder = False, None
    try:
        if str(getattr(k, "session_id", "")) != str(session_id):
            k.kill_session(str(session_id))
            print(f"stuck NETCONF session {session_id}: killed", file=sys.stderr)
            freed = True
        if freed and verify_lock:
            freed = False
            try:
                k.lock(target="candidate")
                freed = True
                try:
                    k.unlock(target="candidate")
                except Exception:
                    pass
            except RPCError as e:
                found = re.search(r"session-id[^0-9]*(\d+)", str(_json_safe(getattr(e, "info", None)) or ""))
                holder = found.group(1) if found else None
                print(f"stuck NETCONF session {session_id}: candidate lock still held"
                      f"{' by session ' + holder if holder else ''}", file=sys.stderr)
    except Exception as e:
        print(f"stuck NETCONF session {session_id}: kill failed ({type(e).__name__})", file=sys.stderr)
    finally:
        try:
            k.timeout = 5
            if k.connected:
                k.close_session()
        except Exception:
            pass
    return freed, holder


def _has_capability(m, name: str) -> bool:
    """Return True if the server advertises IETF base capability `name`
    (e.g. "candidate", "validate") via its URN, not a naive substring match
    against the stringified capability blob — a substring match against
    ":candidate" or ":validate" can false-positive against any capability
    URI that merely contains that text."""
    prefix = f"urn:ietf:params:netconf:capability:{name}:1."
    return any(str(cap).startswith(prefix) for cap in m.server_capabilities)


def _has_candidate(m) -> bool:
    return _has_capability(m, "candidate")


def _has_validate(m) -> bool:
    return _has_capability(m, "validate")


def _has_persistent_confirmed_commit(m) -> bool:
    """True only for :confirmed-commit:1.1 (RFC 6241 §8.4). Version 1.0 is not
    enough: its confirmed commit is tied to the session that issued it and
    reverts as soon as that session closes, and every service call here is a
    fresh session. Only 1.1's persist / persist-id lets a later call confirm
    or cancel."""
    prefix = "urn:ietf:params:netconf:capability:confirmed-commit:1.1"
    return any(str(cap).startswith(prefix) for cap in m.server_capabilities)


def _get_config_xml(m, source: str, filter_xml: str = None) -> str:
    """Fetch a datastore's config as pretty-printed XML text, over an
    already-open session. Plain <get-config> — always available regardless
    of train/platform, unlike get-modelled-config-clis. An explicit filter_xml
    always wins; with none, NX-OS gets _NXOS_ROOT_FILTER and every other
    platform stays unfiltered."""
    if not filter_xml and _detect_platform(m) == "nxos":
        filter_xml = _NXOS_ROOT_FILTER
    reply = m.get_config(
        source=source,
        filter=("subtree", filter_xml) if filter_xml else None,
    )
    try:
        tree = _etree.fromstring(reply.data_xml.encode())
        return _etree.tostring(tree, pretty_print=True).decode().strip()
    except Exception:
        return reply.data_xml


def _get_modelled_config_clis(m, datastore: str = "running"):
    """Call get-modelled-config-clis and return (result_text, error_message).

    This is the RPC behind the operator CLI preview: it renders a whole
    datastore (running or candidate) as CLI text via the device's own
    modelled-config-to-CLI conversion. Not advertised in the NETCONF hello,
    so unsupported-RPC is detected by dispatching it and catching
    unknown-element — do not replace this with a capability check.

    error_message is a normal *output leaf* on a successful RPC reply (the
    device telling us it couldn't render something, e.g. wireless/
    app-hosting/telemetry per Cisco's own docs) — distinct from an
    RPCError, which means the RPC itself failed at the transport/protocol
    level (e.g. unsupported on this train/revision).
    """
    rpc_xml = (
        f'<get-modelled-config-clis xmlns="{_CLI_RPC_NS}">'
        f"<datastore>{datastore}</datastore>"
        f"</get-modelled-config-clis>"
    )
    try:
        reply = m.dispatch(to_ele(rpc_xml))
    except RPCError as e:
        tag = getattr(e, "tag", "") or ""
        if "unknown-element" in tag or "unknown-element" in str(e):
            return None, (
                "get-modelled-config-clis RPC not supported on this device — "
                "requires the Cisco-IOS-XE-cli-rpc YANG module (or a revision "
                "of it that includes get-modelled-config-clis)."
            )
        raise
    xml_str = reply.xml if hasattr(reply, "xml") else str(reply)
    tree = _etree.fromstring(xml_str.encode() if isinstance(xml_str, str) else xml_str)
    result_nodes = tree.xpath(".//*[local-name()='result']")
    error_nodes = tree.xpath(".//*[local-name()='error-message']")
    result = result_nodes[0].text if result_nodes and result_nodes[0].text else None
    error = error_nodes[0].text if error_nodes and error_nodes[0].text else None
    return result, error


def _detect_platform(m) -> str:
    """"nxos", "iosxe" or "unknown", from the YANG modules the server
    advertises. NX-OS is checked first; the two never overlap in practice."""
    caps = [str(cap) for cap in m.server_capabilities]
    if any("http://cisco.com/ns/yang/cisco-nx-os-device" in cap for cap in caps):
        return "nxos"
    if any("http://cisco.com/ns/yang/Cisco-IOS-XE-native" in cap for cap in caps):
        return "iosxe"
    return "unknown"


_VERSION_READS = {
    "iosxe": ("version",
              "<native xmlns=\"http://cisco.com/ns/yang/Cisco-IOS-XE-native\"><version/></native>"),
    "nxos": ("nxosVersion",
             "<System xmlns=\"http://cisco.com/ns/yang/cisco-nx-os-device\">"
             "<showversion-items><nxosVersion/></showversion-items></System>"),
}


def _read_version(m, platform: str) -> str:
    """Read the software version with the platform's own subtree filter.
    Raises on any failure; the caller decides that a failed read must not
    fail the liveness check."""
    local_name, filter_xml = _VERSION_READS[platform]
    reply = m.get(filter=("subtree", filter_xml))
    xml_str = reply.data_xml if hasattr(reply, "data_xml") else str(reply)
    tree = _etree.fromstring(xml_str.encode() if isinstance(xml_str, str) else xml_str)
    nodes = tree.xpath(f".//*[local-name()='{local_name}']")
    return nodes[0].text.strip() if nodes and nodes[0].text else ""


# Software trains (major.minor) on which the fast IOS XE preview (lock first, CLI-render fingerprint) has
# been proven live. Anything else, or a failed version read, gets the original flow.
FAST_PREVIEW_IOSXE_TRAINS = ("17.15",)


def _fast_preview_allowed(m, platform: str) -> bool:
    """True only for IOS XE on a train in FAST_PREVIEW_IOSXE_TRAINS, from the same small version read
    is-alive uses. An "unknown" platform gets the IOS XE read too (like is-alive's fallback): an IOS XE
    switch may list its YANG modules only through yang-library and not in the hello (a Catalyst 9500 stack on
    17.15 does), so the version read decides. A failed or unparsable read, NX-OS or another train is
    False: the preview then runs the original flow (dirty check first with full XML reads, plain XML hash)."""
    if platform not in ("iosxe", "unknown"):
        return False
    try:
        version = _read_version(m, "iosxe")
    except Exception:
        return False
    found = re.match(r"\s*(\d+)\.(\d+)", version or "")
    return bool(found) and f"{found.group(1)}.{found.group(2)}" in FAST_PREVIEW_IOSXE_TRAINS


_AAA_OPER_NS = "http://cisco.com/ns/yang/Cisco-IOS-XE-aaa-oper"
_TACACS_STATS_FILTER = f'<aaa-data xmlns="{_AAA_OPER_NS}"><aaa-tacacs-stats/></aaa-data>'


def _flag_on(args, name) -> bool:
    """An optional true/false input: only the strings true/1/yes (any case) or a real True
    switch it on. Absent, empty or anything else = off."""
    val = getattr(args, name, None)
    if isinstance(val, bool):
        return val
    return isinstance(val, str) and val.strip().lower() in ("true", "1", "yes")


def _int_or(value, default):
    try:
        return int((value or "").strip())
    except (ValueError, AttributeError):
        return default


def _tacacs_check(m, platform: str) -> dict:
    """Read-only <get> of the TACACS server counters. Fails closed: every problem is
    answered=False with a plain reason, never an exception."""
    def closed(reason, servers=None):
        return {"answered": False, "servers": servers or [], "reason": reason}
    if platform == "nxos":
        return closed("the TACACS check is not supported on NX-OS")
    try:
        reply = m.get(filter=("subtree", _TACACS_STATS_FILTER))
        tree = _etree.fromstring(reply.data_xml.encode())
        servers = []
        for entry in tree.iter():
            if _ln(entry) != "aaa-tacacs-stats":
                continue
            leaf = lambda n: _text((_kids(entry, n) or [None])[0])
            servers.append({
                "group": leaf("group-name"),
                "address": leaf("tacacs-server-address"),
                "port": _int_or(leaf("port"), None),
                "messages_sent": _int_or(leaf("messages-sent"), 0),
                "messages_received": _int_or(leaf("messages-received"), 0),
                "connection_timeouts": _int_or(leaf("connection-timeouts"), 0),
                "connection_failures": _int_or(leaf("connection-failures"), 0),
            })
    except RPCError as e:
        return closed(f"the switch refused the TACACS statistics read ({str(e)[:150]})")
    except Exception as e:
        return closed(f"could not read the TACACS statistics ({str(e)[:150]})")
    if not servers:
        return closed("no TACACS statistics returned by the device")
    if any(s["messages_received"] > 0 for s in servers):
        return {"answered": True, "servers": servers, "reason": None}
    timeouts = sum(s["connection_timeouts"] for s in servers)
    return closed(f"the switch has TACACS servers but none answered (timeouts: {timeouts})", servers)


def is_alive(conn, args) -> dict:
    device_name = conn.get("device_name") or conn["host"]
    try:
        with _session(conn) as m:
            platform = _detect_platform(m)
            version = ""
            version_error = None
            # Opening the session is the liveness proof; a failed version read
            # (wrong model for this platform, RPCError, bad XML) is reported
            # but never turns the result into alive:false.
            # "unknown" falls back to the IOS XE read so a device that omits
            # its native module from the hello still reports a version.
            try:
                version = _read_version(m, platform if platform in _VERSION_READS else "iosxe")
            except Exception as e:
                version = ""
                version_error = str(e)[:200]
            confirmed_1_1 = _has_persistent_confirmed_commit(m)
            result = {
                "success": True,
                "alive": True,
                "host": conn["host"],
                "device_name": device_name,
                "output": version,
                # Lets a workflow refuse a device that cannot do a persistent
                # confirmed commit before any operator time is spent.
                "persist_confirmed_commit": confirmed_1_1,
                "platform": platform,
                "capabilities": {
                    "candidate": _has_capability(m, "candidate"),
                    "validate": _has_capability(m, "validate"),
                    "confirmed_commit_1_0": any(
                        str(cap).startswith("urn:ietf:params:netconf:capability:confirmed-commit:1.0")
                        for cap in m.server_capabilities),
                    "confirmed_commit_1_1": confirmed_1_1,
                    "writable_running": _has_capability(m, "writable-running"),
                    "rollback_on_error": _has_capability(m, "rollback-on-error"),
                    "startup": _has_capability(m, "startup"),
                },
                # Base protocol capabilities only; the YANG module list is huge on NX-OS.
                "base_capabilities": sorted(
                    str(cap) for cap in m.server_capabilities
                    if str(cap).startswith("urn:ietf:params:netconf:")),
            }
            if version_error is not None:
                result["version_error"] = version_error
            if _flag_on(args, "check_tacacs"):
                # Never changes success/alive. Not attempted when the login failed (key absent).
                result["tacacs"] = _tacacs_check(m, platform)
            return result
    except (AuthenticationError, SSHError) as e:
        return {"success": False, "alive": False, "host": conn["host"], "device_name": device_name,
                "error": str(e), "error_type": type(e).__name__}
    except Exception as e:
        return {"success": False, "alive": False, "host": conn["host"], "device_name": device_name,
                "error": str(e), "error_type": type(e).__name__}


def get_config(conn, args) -> dict:
    try:
        with _session(conn) as m:
            config_xml = _get_config_xml(m, args.source, args.filter)
            return {"success": True, "host": conn["host"], "source": args.source, "config": config_xml}
    except Exception as e:
        return {"success": False, "host": conn["host"], "error": str(e), "error_type": type(e).__name__}


def _acquire_candidate_lock(m, timeout: int, poll_interval: float) -> float:
    deadline = time.monotonic() + max(timeout, 0)
    start = time.monotonic()
    while True:
        try:
            m.lock(target="candidate")
            return time.monotonic() - start
        except RPCError as e:
            # Match on the tag only — string-sniffing messages like "in-use" or
            # "configuration database locked" was validated against exactly one
            # 17.15 device; a different DMI build (e.g. IE 3400 on 17.12.4) is
            # not guaranteed to phrase it the same way. An unrecognised error is
            # treated as fatal, not transient — retrying an error we didn't
            # parse is worse than failing.
            if getattr(e, "tag", None) != "lock-denied" or timeout == 0 or time.monotonic() >= deadline:
                raise
            time.sleep(poll_interval)


def _try_candidate_lock(m, conn):
    """Take the candidate lock with the usual retry rules. Returns
    (seconds, error): error is None when the lock is held, else the RPCError
    the device refused with, and seconds is then how long the attempt took
    (reported as lock_wait_seconds). Any non-RPCError exception propagates."""
    started = time.monotonic()
    try:
        return _acquire_candidate_lock(m, conn["lock_timeout"], conn["lock_poll_interval"]), None
    except RPCError as e:
        return time.monotonic() - started, e


def _candidate_locked_result(conn, device_name, error, waited) -> dict:
    """Failure result for a candidate lock that could not be taken: another
    session holds it, or the device refused it for another reason (error_type
    CandidateLocked, with the device's own message and tag). Nothing was edited
    or committed on this path."""
    return {"success": False, "host": conn["host"], "device_name": device_name,
            "error": f"could not take the candidate lock — nothing was edited or committed: {error}",
            "error_type": "CandidateLocked",
            "rpc_tag": getattr(error, "tag", None),
            "lock_wait_seconds": round(waited, 2),
            "committed": False}


def _normalize_text(text: str) -> str:
    """rstrip each line, drop blank lines, join with \\n. Used for hashing
    and for change-detection comparisons (dirty check, has_changes) so
    trailing whitespace / blank-line noise from a renderer doesn't produce
    false differences. Do NOT use this for operator-facing diffs — dropping
    blank lines merges unrelated config sections together in the diff
    output. Use _diff_lines for that instead."""
    if not text:
        return ""
    lines = (line.rstrip() for line in text.splitlines())
    return "\n".join(line for line in lines if line)


def _diff_lines(text: str) -> list:
    """rstrip each line but keep blank lines and line positions, for
    operator-facing unified diffs. Unlike _normalize_text, this doesn't
    merge sections separated by blank lines into one diff hunk."""
    if not text:
        return []
    return [line.rstrip() for line in text.splitlines()]


def _text_hash(text: str) -> str:
    """sha256 of normalized text, first 16 hex chars — the fingerprint of the
    running-config XML (via _get_config_xml). It is netconf-preview-config's
    running_hash only when the preview fell back to the XML diff (no CLI render),
    and the push's XML drift guard (unprefixed expect_running_hash) compares
    against it. See _cli_hash for the CLI-render fingerprint."""
    return hashlib.sha256(_normalize_text(text).encode("utf-8")).hexdigest()[:16]


_CLI_HASH_PREFIX = "cli-sha256:"


def _cli_hash(text: str) -> str:
    """Fingerprint of a running-config CLI render (get-modelled-config-clis):
    "cli-sha256:" + the full sha256 of the normalized text. The prefix tells the
    push which source to re-fingerprint, so a hash never gets compared against
    the other kind. The ONE helper both netconf-preview-config (running_hash)
    and netconf-send-config-xml (expect_running_hash drift guard) use."""
    return _CLI_HASH_PREFIX + hashlib.sha256(_normalize_text(text).encode("utf-8")).hexdigest()


_SECRET_PLACEHOLDER = "GATEWAYSECRET_"


def _unresolved_secret_placeholder(config_xml, conn, device_name):
    """Failure result when config_xml still carries a $GATEWAYSECRET_(name) placeholder, else None.

    The gateway swaps each placeholder for the real secret before this process starts, and refuses the whole
    call when a name does not exist. A placeholder that still reaches the driver was therefore not swapped (a
    malformed one, for example), and sending it would set the literal text as the password or key on the
    device. Refuse before any session is opened. The error never echoes config_xml: it may hold other secrets."""
    if _SECRET_PLACEHOLDER not in config_xml:
        return None
    return {"success": False, "host": conn["host"], "device_name": device_name,
            "error": "config_xml still contains a $GATEWAYSECRET_ placeholder: the gateway did not substitute "
                     "it, so it would reach the device as literal text. Nothing was sent to the device.",
            "error_type": "UnresolvedSecretPlaceholder", "committed": False}


# Payloads above ~128 KiB cannot travel as ONE command-line argument (Linux MAX_ARG_STRLEN = 131072 bytes per
# argument; the gateway then returns return_code -255 without starting the script). The caller may therefore
# send config_xml in up to MAX_CONFIG_XML_PARTS pieces (config_xml, config_xml_part_2 ... config_xml_part_40)
# and say how many with config_xml_parts. The pieces are joined here, before any device connection.
MAX_CONFIG_XML_PARTS = 40


class PayloadAssemblyError(Exception):
    """config_xml could not be put back together from its parts. Never carries config text."""


def _config_xml_part(args, n):
    value = getattr(args, "config_xml" if n == 1 else f"config_xml_part_{n}", None)
    return value if isinstance(value, str) else ""


def _assemble_config_xml(args):
    """Return (config_xml, parts_count) for the call.

    No config_xml_parts: legacy mode, config_xml exactly as received (parts_count 1); any config_xml_part_N
    without config_xml_parts fails closed. With config_xml_parts = n (integer 1..40): config_xml and
    config_xml_part_2..n must all be non-empty, parts n+1..40 must be empty, every part but the last must end
    with '>', the joined text must not contain a U+FFFD replacement character (a damaged character), and it must parse
    as XML with a <config> root. Raises PayloadAssemblyError (the
    message names the part, never the content)."""
    declared = getattr(args, "config_xml_parts", None)
    if not isinstance(declared, (int, str)):  # unset (argparse gives None or a string, never another type)
        declared = None
    if declared is None or declared == "":
        extra = [n for n in range(2, MAX_CONFIG_XML_PARTS + 1) if _config_xml_part(args, n)]
        if extra:
            raise PayloadAssemblyError(
                f"config_xml_part_{extra[0]} was sent without config_xml_parts: refusing to guess how the "
                "payload fits together.")
        return getattr(args, "config_xml", None) or "", 1
    if isinstance(declared, bool):
        raise PayloadAssemblyError(f"config_xml_parts must be an integer 1..{MAX_CONFIG_XML_PARTS}, got {declared!r}.")
    try:
        n = int(declared)
    except (TypeError, ValueError):
        raise PayloadAssemblyError(
            f"config_xml_parts must be an integer 1..{MAX_CONFIG_XML_PARTS}, got {declared!r}.") from None
    if not 1 <= n <= MAX_CONFIG_XML_PARTS:
        raise PayloadAssemblyError(f"config_xml_parts must be an integer 1..{MAX_CONFIG_XML_PARTS}, got {n}.")
    names = ["config_xml"] + [f"config_xml_part_{i}" for i in range(2, n + 1)]
    parts = [_config_xml_part(args, i) for i in range(1, n + 1)]
    for i, part in enumerate(parts, start=1):
        if not part:
            raise PayloadAssemblyError(f"part {i} of {n} is missing or empty ({names[i - 1]}).")
    for i in range(n + 1, MAX_CONFIG_XML_PARTS + 1):
        if _config_xml_part(args, i):
            raise PayloadAssemblyError(
                f"config_xml_part_{i} is set but config_xml_parts is {n}: the part count does not match.")
    for i, part in enumerate(parts[:-1], start=1):
        if not part.endswith(">"):
            raise PayloadAssemblyError(f"part {i} of {n} does not end with '>': the payload was cut inside a tag or text.")
    joined = "".join(parts)
    if "\ufffd" in joined:
        raise PayloadAssemblyError(
            "the joined payload contains a U+FFFD replacement character: a character was damaged on the way "
            "(a text-encoding error before the driver).")
    try:
        root = _etree.fromstring(
            joined.encode("utf-8"),
            _etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=True))
    except (_etree.XMLSyntaxError, ValueError) as e:
        raise PayloadAssemblyError(f"the {n} parts joined together are not well-formed XML: {e}") from None
    if _etree.QName(root).localname != "config":
        raise PayloadAssemblyError(
            f"the joined payload must have a <config> root element, found <{_etree.QName(root).localname}>.")
    return joined, n


def _with_payload(result, joined, parts, include_sha256):
    """Add payload {parts, length} (and, for the preview only, sha256) to a result. The push never carries a
    hash: the payload holds real secrets and a hash of it could be tested against guesses."""
    if isinstance(result, dict):
        result["payload"] = {"parts": parts, "length": len(joined)}
        if include_sha256:
            result["payload"]["sha256"] = hashlib.sha256(joined.encode("utf-8")).hexdigest()
    return result


def _guarded_payload_call(conn, args, op_name, include_sha256, run):
    """Shared front of netconf-preview-config and netconf-send-config-xml: assemble config_xml, answer
    payload_check_only without touching the device, otherwise run the op with the assembled text."""
    device_name = conn.get("device_name") or conn["host"]
    check_only = getattr(args, "payload_check_only", False) is True
    try:
        config_xml, parts = _assemble_config_xml(args)
    except PayloadAssemblyError as e:
        return {"success": False, "host": conn["host"], "device_name": device_name,
                "error": f"config_xml could not be assembled: {e} Nothing was sent to the device.",
                "error_type": "PayloadAssemblyError", "committed": False}
    if not config_xml:
        return {"success": False, "host": conn["host"], "device_name": device_name,
                "error": f"config_xml is required for action={op_name}"}
    if check_only:
        result = {"success": True, "payload_check_only": True,
                  "unresolved_placeholders": config_xml.count("$" + _SECRET_PLACEHOLDER + "(")}
        return _with_payload(result, config_xml, parts, include_sha256)
    unresolved = _unresolved_secret_placeholder(config_xml, conn, device_name)
    if unresolved:
        return _with_payload(unresolved, config_xml, parts, include_sha256)
    return _with_payload(run(conn, args, config_xml), config_xml, parts, include_sha256)


_NATIVE_NS = "http://cisco.com/ns/yang/Cisco-IOS-XE-native"


def _payload_interfaces(config_xml):
    """[(Type, name)] for every native/interface/<Type>/name entry in the payload (any interface type, in order, no
    duplicates). A payload without the IOS XE native namespace (NX-OS, anything else) gives []. Raises on XML that does
    not parse (the caller refuses: fail closed)."""
    root = _etree.fromstring(config_xml.encode("utf-8"), _etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=True))
    found = []
    for native in root.iter("{%s}native" % _NATIVE_NS):
        for interface in native.findall("{%s}interface" % _NATIVE_NS):
            for entry in interface:
                if not isinstance(entry.tag, str):
                    continue
                name = entry.find("{%s}name" % _NATIVE_NS)
                if name is not None and (name.text or "").strip():
                    item = (_etree.QName(entry).localname, name.text.strip())
                    if item not in found:
                        found.append(item)
    return found


def _stackwise_guard(m, conn, device_name, config_xml):
    """Refuse (failure result) when the payload touches an interface that carries `stackwise-virtual` in RUNNING; else None.

    StackWise Virtual link and dual-active-detection ports hold the two switches of a pair together; a config that
    shuts them or changes their mode can split the pair. Runs on an open session BEFORE the lock and any edit. It reads
    only the interfaces the payload itself names (one get-config of running, name-selection subtree filter, the form proven
    live); a payload with no native interface entries skips the read. Any failure to read or parse fails closed with the
    same error_type. Never echoes config text."""
    def refuse(error, protected=None):
        result = {"success": False, "host": conn["host"], "device_name": device_name, "error": error,
                  "error_type": "StackwiseVirtualPort", "committed": False}
        if protected is not None:
            result["protected_ports"] = protected
        return result

    try:
        wanted = _payload_interfaces(config_xml)
    except Exception as e:
        return refuse("could not read the interfaces in the config to check for StackWise Virtual ports "
                      f"({type(e).__name__}): refusing. Nothing was staged or committed.")
    if not wanted:
        return None
    by_type = {}
    for kind, name in wanted:
        by_type.setdefault(kind, []).append(name)
    selection = "".join(f"<{kind}><name>{_xml_escape(name)}</name></{kind}>" for kind, names in by_type.items() for name in names)
    flt = f'<native xmlns="{_NATIVE_NS}"><interface>{selection}</interface></native>'
    try:
        reply = m.get_config(source="running", filter=("subtree", flt))
        tree = _etree.fromstring(reply.data_xml.encode("utf-8"))
        protected = []
        for interface in tree.iter("{%s}interface" % _NATIVE_NS):
            for entry in interface:
                if not isinstance(entry.tag, str):
                    continue
                if any(isinstance(c.tag, str) and _etree.QName(c).localname == "stackwise-virtual" for c in entry):
                    name = entry.find("{%s}name" % _NATIVE_NS)
                    item = (_etree.QName(entry).localname, (name.text or "").strip() if name is not None else "")
                    if item in wanted:
                        protected.append(item[0] + item[1])
    except Exception as e:
        return refuse("could not read the running config to check for StackWise Virtual ports "
                      f"({type(e).__name__}: {e}): refusing. Nothing was staged or committed.")
    if not protected:
        return None
    protected = [k + n for k, n in wanted if k + n in protected]   # payload order
    return refuse("the config would change StackWise Virtual port(s) on the device: " + ", ".join(protected) + ". "
                  "These ports hold the two switches together; changing them can split the pair. Mark them excludeConfig in "
                  "NetBox so the template leaves them out. Nothing was staged or committed.", protected)


class _Steps:
    """Wall-clock laps of one preview, reported as timings.steps / timings.driver_total_s so a live
    run shows where the time goes (a live run on a Catalyst 9500 stack took ~222 s while the two CLI renders added up to
    only 22 s + 36 s)."""

    def __init__(self):
        self.start = self.last = time.monotonic()
        self.laps = {}

    def lap(self, name: str) -> None:
        now = time.monotonic()
        self.laps[name] = round(now - self.last, 2)
        self.last = now

    def record(self, name: str, seconds: float) -> None:
        """Add a phase that ran inside another lap (its time is part of that lap too)."""
        self.laps[name] = round(seconds, 2)

    def total(self) -> float:
        return round(time.monotonic() - self.start, 2)


_DIFF_CONTEXT_LINES = 3
_DIFF_MAX_ROWS = 5000


def _side_by_side_rows(old_text: str, new_text: str, context: int = _DIFF_CONTEXT_LINES,
                       max_rows: int = _DIFF_MAX_ROWS) -> tuple:
    """Build a side-by-side diff (old on the left, new on the right) as plain data.

    Returns (rows, stats). Each row is a dict:
      {"kind": "same"|"change", "old_no", "old", "old_mark", "new_no", "new", "new_mark"}
    where *_no is the 1-based line number on that side (None when that side has no
    line in this row), *_mark is "del" (line removed/changed on the old side), "add"
    (line added/changed on the new side) or "" (unchanged), or a gap row
      {"kind": "gap", "hidden": N}
    standing for N unchanged lines that are not shown. Only the changed lines plus
    `context` unchanged lines around them are returned, so a one-line change in a
    3000-line config stays small. Changed blocks are paired line by line; the longer
    side's extra lines sit opposite an empty cell. Presentation (HTML, colours) is the
    caller's job. Lines are compared like _diff_lines (rstripped, blank lines kept).
    stats = {"added", "removed", "truncated"}.
    """
    old = _diff_lines(old_text)
    new = _diff_lines(new_text)
    # default autojunk, like the unified diff above: autojunk=False took 7 s on a 4000-line config with
    # 100 scattered edits (very repetitive lines) against 0.04 s, and gave the same blocks
    ops = difflib.SequenceMatcher(None, old, new).get_opcodes()
    rows, added, removed, truncated = [], 0, 0, False

    def same_row(i, j):
        return {"kind": "same", "old_no": i + 1, "old": old[i], "old_mark": "",
                "new_no": j + 1, "new": new[j], "new_mark": ""}

    for n, (tag, i1, i2, j1, j2) in enumerate(ops):
        if tag == "equal":
            size = i2 - i1
            first, last = n == 0, n == len(ops) - 1
            if first and last:
                continue  # identical: no changes, no rows
            head = 0 if first else context      # lines kept after the previous change
            tail = 0 if last else context       # lines kept before the next change
            if size <= head + tail:
                rows += [same_row(i1 + k, j1 + k) for k in range(size)]
            else:
                rows += [same_row(i1 + k, j1 + k) for k in range(head)]
                rows.append({"kind": "gap", "hidden": size - head - tail})
                rows += [same_row(i2 - tail + k, j2 - tail + k) for k in range(tail)]
            continue
        removed += i2 - i1
        added += j2 - j1
        for k in range(max(i2 - i1, j2 - j1)):
            has_old, has_new = i1 + k < i2, j1 + k < j2
            rows.append({"kind": "change",
                         "old_no": i1 + k + 1 if has_old else None, "old": old[i1 + k] if has_old else "",
                         "old_mark": "del" if has_old else "",
                         "new_no": j1 + k + 1 if has_new else None, "new": new[j1 + k] if has_new else "",
                         "new_mark": "add" if has_new else ""})
    if len(rows) > max_rows:
        hidden = len(rows) - max_rows
        rows = rows[:max_rows] + [{"kind": "gap", "hidden": hidden}]
        truncated = True
    return rows, {"added": added, "removed": removed, "truncated": truncated}


def _start_background_render(conn, datastore: str = "running"):
    """Render a datastore as CLI text in a SECOND, read-only NETCONF session on a
    background thread, so the slow device-side render overlaps the staging work
    done in the main session (lock, edit, validate, candidate render) instead of
    running after it. get-modelled-config-clis on running needs no lock, so it
    cannot collide with the candidate lock held by the main session.

    Returns (thread, box). After thread.join(), box holds result/error (exactly
    what _get_modelled_config_clis returned), exc (the exception if the second
    session or the RPC failed; the caller then renders in its own session), and
    seconds (how long the render took). The thread is a daemon so a main flow that
    ends early never waits on it.
    """
    box = {"result": None, "error": None, "exc": None, "seconds": None}

    def work():
        started = time.monotonic()
        try:
            with _session(conn) as m2:
                box["result"], box["error"] = _get_modelled_config_clis(m2, datastore)
        except Exception as e:  # reported to the caller, which falls back to its own session
            box["exc"] = e
        box["seconds"] = round(time.monotonic() - started, 2)

    thread = threading.Thread(target=work, name=f"render-{datastore}", daemon=True)
    thread.start()
    return thread, box


def _preview_render(m, running_xml: str, candidate_after_xml: str, background=None, cli_render: bool = True) -> dict:
    """Produce the operator-facing diff, trying the device's own CLI
    renderer first and falling back to a structural XML diff of plain
    get-config output when get-modelled-config-clis isn't available.

    Returns preview_mode ("device-rendered" or "xml-diff") alongside diff,
    diff_rows / diff_stats (the same diff as side-by-side data), has_changes,
    candidate_config, running_config, render_warning and timings — always all
    present, so a caller never has to guess which rendering produced the result.

    With `background` (from _start_background_render: the running render already
    in flight in its own session) the candidate render starts now and the two
    overlap; without it they run one after the other in `m`. If the background
    session failed, running is rendered in `m` after all (timings.parallel False).

    `running_xml` and `candidate_after_xml` are the XML text, or a zero-argument
    callable that reads it (running is read lazily when the pre-edit reads were
    skipped). With cli_render=False no CLI render is attempted at all
    (straight to the XML diff). Only the XML-diff fallback needs it, and a plain
    get-config of a large stack config is slow (about 75 s on a two-member C9500
    stack), so the device-rendered path never calls the reader.
    """
    render_started = time.monotonic()
    timings = {"parallel": background is not None}
    if not cli_render:
        running_clis = candidate_clis = running_render_err = candidate_render_err = None
    elif background is not None:
        # The running render has been going since before the staging work. Start the candidate
        # render now; an unsupported RPC fails fast (unknown-element) and falls to the XML diff.
        candidate_started = time.monotonic()
        candidate_clis, candidate_render_err = _get_modelled_config_clis(m, "candidate")
        timings["candidate_render_s"] = round(time.monotonic() - candidate_started, 2)
        thread, box = background
        thread.join()
        timings["running_render_s"] = box["seconds"]
        if box["exc"] is None:
            running_clis, running_render_err = box["result"], box["error"]
        else:
            # the second session (or its RPC) failed: render running here, one after the other
            timings["parallel"] = False
            fallback_started = time.monotonic()
            running_clis, running_render_err = _get_modelled_config_clis(m, "running")
            timings["running_render_s"] = round(time.monotonic() - fallback_started, 2)
        if running_clis is None:
            candidate_clis = None
    else:
        running_started = time.monotonic()
        running_clis, running_render_err = _get_modelled_config_clis(m, "running")
        timings["running_render_s"] = round(time.monotonic() - running_started, 2)
        candidate_clis, candidate_render_err = None, None
        if running_clis is not None:
            candidate_started = time.monotonic()
            candidate_clis, candidate_render_err = _get_modelled_config_clis(m, "candidate")
            timings["candidate_render_s"] = round(time.monotonic() - candidate_started, 2)
    timings["render_wall_s"] = round(time.monotonic() - render_started, 2)
    if running_clis is not None and candidate_clis is not None:
        diff_text = "\n".join(difflib.unified_diff(
            _diff_lines(running_clis), _diff_lines(candidate_clis),
            fromfile="running", tofile="candidate", lineterm="",
        ))
        diff_rows, diff_stats = _side_by_side_rows(running_clis, candidate_clis)
        return {
            "preview_mode": "device-rendered",
            "diff": diff_text,
            "diff_rows": diff_rows,
            "diff_stats": diff_stats,
            "has_changes": _normalize_text(running_clis) != _normalize_text(candidate_clis),
            "candidate_config": candidate_clis or "",
            "running_config": running_clis or "",
            "render_warning": running_render_err or candidate_render_err,
            "timings": timings,
        }

    if callable(running_xml):
        running_xml = running_xml()
    if callable(candidate_after_xml):
        candidate_after_xml = candidate_after_xml()
    diff_text = "\n".join(difflib.unified_diff(
        _diff_lines(running_xml), _diff_lines(candidate_after_xml),
        fromfile="running", tofile="candidate", lineterm="",
    ))
    diff_rows, diff_stats = _side_by_side_rows(running_xml, candidate_after_xml)
    return {
        "preview_mode": "xml-diff",
        "diff": diff_text,
        "diff_rows": diff_rows,
        "diff_stats": diff_stats,
        "has_changes": _normalize_text(running_xml) != _normalize_text(candidate_after_xml),
        "candidate_config": candidate_after_xml or "",
        "running_config": running_xml or "",
        "render_warning": None,
        "timings": timings,
    }


def _preview_config(conn, args, config_xml) -> dict:
    """Stage a proposed config_xml change, diff it against running, and
    leave zero state on the device — all in one session.

    The sequence below is the "lock-first" flow. It runs only on IOS XE on a train in
    FAST_PREVIEW_IOSXE_TRAINS (see _fast_preview_allowed; an undetected platform counts when the IOS XE
    version read answers); NX-OS, another train or a failed version read run the original flow (dirty check first with
    full XML reads, plain XML hash, described last). Results carry dirty_check
    ("lock-first" | "full-read") and fingerprint ("cli" | "xml").

    Lock-first sequence: the CLI render of running starts in
    a second session -> lock candidate -> edit_config with the caller's
    config_xml -> validate (capability-gated, captured not raised) -> CLI render
    of candidate + diff against the running render -> discard_changes + unlock
    in a finally, discarding only if we actually edited. There are NO full
    get-config reads before the edit: a lock on the candidate is only granted
    when it has no uncommitted changes (RFC 6241 section 7.5; confirmed live on
    IOS XE 17.15: lock on a dirty candidate fails with operation-failed /
    "there are outstanding changes to the database"), so a granted lock proves
    the candidate is clean. running_hash is "cli-sha256:" + the hash of the
    running CLI render the diff used (_cli_hash), so no running XML read either.
    Only the XML-diff fallback (render unavailable) reads running and candidate
    as XML, after the edit, and then running_hash is the plain XML hash.

    If the lock is refused with a tag other than lock-denied (the dirty-candidate
    signature), the dirty check runs: plain get-config of running and candidate,
    compared. Dirty without force_discard -> DirtyCandidate with a dirty_diff
    (no lock held, so no lock_wait_seconds key). Dirty with force_discard ->
    discard_changes (needs no lock, RFC 6241 section 8.3.4.2), take the lock
    again and continue. Not dirty -> CandidateLocked. A lock-denied that outlasts
    lock_timeout (another session holds the lock) -> CandidateLocked straight
    away, no reads. Discarding stays gated on force_discard, never unconditional,
    or preview would silently destroy another session's pending work.

    Original flow (NX-OS, and IOS XE outside the gate; lock-on-dirty is not confirmed
    there): get-config(running) -> get-config(candidate) -> dirty check (same
    DirtyCandidate / force_discard rules) -> lock candidate -> edit -> validate
    -> XML diff (no CLI render RPC) -> discard + unlock. running_hash is the
    plain XML hash.

    A lock that cannot be taken ends in CandidateLocked on both platforms
    (nothing edited, nothing committed). The CLI render of running runs in the
    second session while the staging work happens (see timings in the result).
    If the call returns before the render is joined, that render is abandoned
    (daemon thread, ends with the process).

    Never commits (committed is always False in the result) and never
    leaves the candidate populated or locked on any exit path reached after
    the lock is taken. That guarantee depends on `edited` being set to True
    immediately before the edit_config call, not after — a raising
    edit_config (partial apply) still needs the finally's discard. Don't
    reorder it back.
    """
    device_name = conn.get("device_name") or conn["host"]

    force_discard = getattr(args, "force_discard", False)
    include_diff = getattr(args, "diff", True)
    steps = _Steps()

    try:
        with _session(conn) as m:
            steps.lap("connect")
            if not _has_candidate(m):
                return {"success": False, "host": conn["host"], "device_name": device_name,
                        "error": "device has no candidate datastore — netconf-preview-config requires it"}

            blocked = _stackwise_guard(m, conn, device_name, config_xml)
            steps.lap("stackwise_guard")
            if blocked:
                return blocked

            # The CLI render of RUNNING is the slowest device-side step and needs neither the lock nor the
            # edit, so it runs in a second read-only session from the start, hidden behind the staging work
            # (measured on a C9500 stack: ~36 s render).
            # get-modelled-config-clis is IOS XE only: on NX-OS skip the CLI render entirely
            # (no background session, no RPC) and go straight to the XML diff.
            platform = _detect_platform(m)
            cli_render = platform != "nxos"
            background = _start_background_render(conn, "running") if cli_render else None

            # IOS XE: lock first. A granted lock proves the candidate is clean (RFC 6241 section 7.5), which
            # skips the two full get-config reads (~64 s + ~74 s on a Catalyst 9500 stack). NX-OS keeps the dirty
            # check first (lock-on-dirty is not confirmed there).
            # Only on a proven train (see FAST_PREVIEW_IOSXE_TRAINS); any other train, a failed version read
            # or NX-OS runs the original order below.
            lock_first = cli_render and _fast_preview_allowed(m, platform)
            if platform in ("iosxe", "unknown"):
                steps.lap("version_read")
            path = "lock-first" if lock_first else "full-read"
            running_xml = None
            lock_wait, lock_error = 0.0, None
            if lock_first:
                lock_wait, lock_error = _try_candidate_lock(m, conn)
                if lock_error is not None and getattr(lock_error, "tag", None) == "lock-denied":
                    # another session holds the lock and did not let go within lock_timeout
                    return dict(_candidate_locked_result(conn, device_name, lock_error, lock_wait), dirty_check=path)
                steps.lap("lock" if lock_error is None else "lock_refused")

            if not lock_first or lock_error is not None:
                running_xml = _get_config_xml(m, "running")
                steps.lap("get_running_xml")
                candidate_before_xml = _get_config_xml(m, "candidate")
                steps.lap("get_candidate_xml")

                if _normalize_text(running_xml) != _normalize_text(candidate_before_xml):
                    if not force_discard:
                        # Return the diff, not just the refusal — the caller needs to
                        # see what they'd be destroying before deciding. This may be
                        # real pending provisioning from another session, not noise.
                        dirty_diff = "\n".join(difflib.unified_diff(
                            _diff_lines(running_xml), _diff_lines(candidate_before_xml),
                            fromfile="running", tofile="candidate", lineterm="",
                        ))
                        return {
                            "success": False, "host": conn["host"], "device_name": device_name,
                            "error": "candidate datastore is dirty (differs from running) — another "
                                     "session may have uncommitted work staged there. Pass "
                                     "force_discard=true to discard it and proceed.",
                            "error_type": "DirtyCandidate",
                            "dirty_diff": dirty_diff,
                            "dirty_check": path,
                            "committed": False,
                        }
                    # force_discard=true: clear it now — discard-changes requires no lock
                    # (RFC 6241 section 8.3.4.2). Must stay gated on force_discard, never
                    # unconditional, or preview silently destroys another session's pending work.
                    m.discard_changes()
                    if lock_first:
                        # the refused lock is retried now that the candidate is clean
                        lock_wait, lock_error = _try_candidate_lock(m, conn)
                        if lock_error is not None:
                            return dict(_candidate_locked_result(conn, device_name, lock_error, lock_wait), dirty_check=path)
                        steps.lap("lock")
                elif lock_error is not None:
                    # candidate is clean, so the refusal had another cause: report it, edit nothing
                    return dict(_candidate_locked_result(conn, device_name, lock_error, lock_wait), dirty_check=path)

            if not lock_first:
                lock_wait, lock_error = _try_candidate_lock(m, conn)
                if lock_error is not None:
                    return dict(_candidate_locked_result(conn, device_name, lock_error, lock_wait), dirty_check=path)
                steps.lap("lock")

            edited = False
            result = None
            try:
                # Set before the call, not after: a raising edit_config may have
                # partially applied. The discard in the finally is most needed on
                # exactly that path.
                edited = True
                m.edit_config(target="candidate", config=config_xml)
                steps.lap("edit_config")

                if _has_validate(m):
                    try:
                        m.validate(source="candidate")
                        valid, validate_result = True, "valid"
                    except RPCError as e:
                        valid, validate_result = False, str(e)
                else:
                    # Distinct from both "valid" and an actual validation error —
                    # a device without :validate isn't invalid, it just can't tell us.
                    valid, validate_result = None, "unsupported"
                steps.lap("validate")

                def read_candidate_xml():
                    # only called by the XML-diff fallback; inside the render lap, so timed on its own
                    started = time.monotonic()
                    xml = _get_config_xml(m, "candidate")
                    steps.record("get_candidate_xml_after_edit", time.monotonic() - started)
                    return xml

                def read_running_xml():
                    # only called by the XML-diff fallback when the pre-edit reads were skipped (lock first)
                    started = time.monotonic()
                    xml = _get_config_xml(m, "running")
                    steps.record("get_running_xml_after_edit", time.monotonic() - started)
                    return xml

                render = _preview_render(m, running_xml if running_xml is not None else read_running_xml,
                                         read_candidate_xml, background, cli_render)
                steps.lap("render")
                # Fingerprint of the running config the diff was made against. With the CLI render it is the
                # hash of that render (the same helper the push re-checks with); with the XML-diff fallback it
                # is the plain XML hash. Either way it is of the text this preview diffed.
                if lock_first and render["preview_mode"] == "device-rendered":
                    running_hash = _cli_hash(render["running_config"])
                elif running_xml is not None:
                    running_hash = _text_hash(running_xml)
                else:
                    running_hash = _text_hash(render["running_config"])
                if not include_diff:
                    render["diff"] = None
                    render["diff_rows"] = None
                    render["diff_stats"] = None

                result = {
                    "success": True,
                    "host": conn["host"],
                    "device_name": device_name,
                    "lock_wait_seconds": round(lock_wait, 2),
                    "valid": valid,
                    "validate": validate_result,
                    "preview_mode": render["preview_mode"],
                    "diff": render["diff"],
                    # the same diff as plain data for a side-by-side view: changed lines + context
                    "diff_rows": render["diff_rows"],
                    "diff_stats": render["diff_stats"],
                    "has_changes": render["has_changes"],
                    "candidate_config": render["candidate_config"],
                    "running_config": render["running_config"],
                    "running_hash": running_hash,
                    # which path ran: "lock-first" (no pre-edit XML reads) or "full-read" (dirty check
                    # first); and what running_hash fingerprints: the CLI render or the running XML
                    "dirty_check": path,
                    "fingerprint": "cli" if running_hash.startswith(_CLI_HASH_PREFIX) else "xml",
                    "warning": render["render_warning"],
                    # how long each CLI render took and whether the two ran at the same time, plus where
                    # the whole call spent its time (steps) and the driver's own total in seconds
                    "timings": dict(render["timings"], steps=steps.laps, driver_total_s=steps.total()),
                    "committed": False,
                }
                return result
            finally:
                try:
                    if edited:
                        m.discard_changes()
                except Exception:
                    pass
                try:
                    m.unlock(target="candidate")
                except Exception:
                    pass
                if result is not None:
                    # the result dict is already on its way out; the cleanup lap is added to it here
                    steps.lap("discard_unlock")
                    result["timings"]["driver_total_s"] = steps.total()
    except RPCError as e:
        return {"success": False, "host": conn["host"], "device_name": device_name,
                "committed": False,
                "error": str(e), "error_type": "RPCError",
                "rpc_tag": getattr(e, "tag", None),
                "rpc_type": getattr(e, "type", None),
                "rpc_severity": getattr(e, "severity", None),
                "rpc_info": getattr(e, "info", None),
                "rpc_path": getattr(e, "path", None)}
    except Exception as e:
        return {"success": False, "host": conn["host"], "device_name": device_name,
                "error": str(e), "error_type": type(e).__name__,
                "committed": False}


REFUSAL_POLL_SECONDS = 10
REFUSAL_CHECK_DEFAULT_SECONDS = 150


def _json_safe(value):
    """RPC error fields (notably rpc_info) can be an lxml element or dict; the
    result is printed with json.dumps, so anything not a plain scalar is
    stringified rather than risking a serialisation crash on the failure path."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    try:
        if isinstance(value, _etree._Element):
            return _etree.tostring(value).decode()
    except Exception:
        pass
    try:
        return str(value)
    except Exception:
        return None


def _section_fingerprints(xml_text) -> dict:
    """{section name: canonical serialisation} for a get-config reply: the
    children of <native> by local name, plus the other children of <data>.
    Same-named siblings are concatenated in document order. Values stay inside
    this dict; callers only ever report the NAMES."""
    root = _etree.fromstring(xml_text.encode())
    groups = {}

    def add(el):
        groups.setdefault(_ln(el), []).append(_etree.tostring(el, method="c14n"))

    for child in root:
        if not isinstance(child.tag, str):
            continue
        if _ln(child) == "native":
            for sub in child:
                if isinstance(sub.tag, str):
                    add(sub)
        else:
            add(child)
    return {name: b"".join(parts) for name, parts in groups.items()}


def _changed_section_names(before_xml, after_xml) -> list:
    """Sorted NAMES of the top-level sections that differ between two running
    config XML texts (a section on one side only counts). Never any value. If
    either text cannot be parsed the names are unknown: an empty list."""
    try:
        before = _section_fingerprints(before_xml)
        after = _section_fingerprints(after_xml)
    except Exception:
        return []
    return sorted(n for n in set(before) | set(after) if before.get(n) != after.get(n))


def _refusal_check(m, baseline_xml, window_seconds) -> dict:
    """After a refused commit, find out whether the device left running PARTLY
    CHANGED. The switch undoes a refused change itself, but that undo can fail
    too, and NETCONF only shows the real running config after its own resync
    (DMI SYNC_START ~1 s after the failure, SYNC_COMPLETE ~60 s later). So poll
    running every REFUSAL_POLL_SECONDS for up to window_seconds and compare
    against the baseline taken before the edit. A different hash = half-applied
    (with section NAMES only). No difference in the window, no baseline or a
    skipped check = "unknown", never false: the NETCONF view may still be stale.
    Read errors while polling just mean "not yet"."""
    outcome = {"half_applied": "unknown", "refusal_check_seconds": window_seconds}
    if baseline_xml is None or window_seconds <= 0:
        return outcome
    baseline_hash = _text_hash(baseline_xml)
    deadline = time.monotonic() + window_seconds
    while time.monotonic() < deadline:
        time.sleep(max(0, min(REFUSAL_POLL_SECONDS, deadline - time.monotonic())))
        try:
            current_xml = _get_config_xml(m, "running")
            if _text_hash(current_xml) == baseline_hash:
                continue
        except Exception:
            continue
        outcome["half_applied"] = True
        outcome["changed_sections"] = _changed_section_names(baseline_xml, current_xml)
        return outcome
    return outcome


COMMIT_STUCK_ERROR = ("The switch did not finish the commit in time and its NETCONF session is stuck; "
                      "NETCONF must be restarted on the switch (netconf-yang off, wait a few minutes, on) "
                      "before the next run.")
COMMIT_SELF_REVERT_NOTE = " If the switch did apply it, it removes it by itself at the confirm deadline."
RPC_STUCK_ERROR = ("The switch did not answer in time and its NETCONF session is stuck; "
                   "NETCONF must be restarted on the switch (netconf-yang off, wait a few minutes, on) "
                   "before the next run.")
COMMIT_TIMEOUT_FREED_ERROR = ("The switch did not finish the commit in time. Its stuck NETCONF session was "
                              "cleared, so the next run can proceed; whether the change was applied is unknown.")
RPC_TIMEOUT_FREED_ERROR = ("The switch did not answer in time. Its stuck NETCONF session was cleared, "
                           "so the next run can proceed.")


def _rpc_fields(e) -> dict:
    """The device's own RPC error fields (never the config payload)."""
    return {
        "rpc_tag": _json_safe(getattr(e, "tag", None)),
        "rpc_type": _json_safe(getattr(e, "type", None)),
        "rpc_severity": _json_safe(getattr(e, "severity", None)),
        "rpc_info": _json_safe(getattr(e, "info", None)),
        "rpc_path": _json_safe(getattr(e, "path", None)),
        "rpc_message": _json_safe(getattr(e, "message", None)),
    }


def _timed_out_failure(m, conn, device_name, drift_check, exc, commit_phase, persist_id=None) -> dict:
    """An RPC timed out (ncclient TimeoutExpiredError): the session is stuck on
    the device. Send NOTHING more on it (discard / unlock would each wait the
    full timeout again, 931 s live instead of ~300 s). Drop our transport, try
    one kill-session from a fresh session and prove the result by taking the
    candidate lock there. Flagging the manager lets _session skip its own close
    and kill. Returns the failure result with the stuck-session fields."""
    session_id = getattr(m, "session_id", None)
    try:
        m._session.close()
    except Exception:
        pass
    try:
        m._stuck_handled = True
    except Exception:
        pass
    freed, holder = _kill_stuck_session(conn, session_id, verify_lock=True)
    # A holder named by the lock-denied reply (only asked after the kill was accepted)
    # that is not the stuck session is someone else's session: a restart would cut it.
    other = bool(holder) and str(holder) != str(session_id)
    what = "finish the commit" if commit_phase else "answer"
    if other:
        error = (f"The switch did not {what} in time. Our stuck NETCONF session was cleared, but another "
                 f"NETCONF session (id {holder}) now holds the candidate lock; wait until it is finished "
                 "before the next run.")
    elif freed:
        error = COMMIT_TIMEOUT_FREED_ERROR if commit_phase else RPC_TIMEOUT_FREED_ERROR
    else:
        error = COMMIT_STUCK_ERROR if commit_phase else RPC_STUCK_ERROR
    if commit_phase and persist_id:
        error += COMMIT_SELF_REVERT_NOTE
    failure = {
        "success": False,
        "host": conn["host"],
        "device_name": device_name,
        "error": error,
        "error_type": type(exc).__name__,
        "drift_check": drift_check,
        "commit_timed_out": bool(commit_phase),
        "session_freed": bool(freed or other),
    }
    if other:
        failure["candidate_locked_by_other"] = True
        failure["candidate_lock_holder_session"] = holder
    else:
        if not freed:
            failure["netconf_restart_needed"] = True
        if holder:
            failure["candidate_lock_holder_session"] = holder
    return failure


def _send_config_xml(conn, args, config_xml) -> dict:
    """Push config_xml for real: lock candidate, discard any stray staged
    content, edit, commit. The supported flow is netconf-preview-config
    (stage -> diff -> discard) followed by a separate call here — there is
    no do_commit=false staging mode. IOS XE's candidate is a single global
    datastore, not per-session: a second workflow run, or any other
    session, would merge into or clobber a candidate left staged across an
    operator review, so staging-then-later-finishing is not supported.

    With confirm_timeout set the commit is a persistent confirmed commit
    (RFC 6241 :confirmed-commit:1.1): the change goes live but the DEVICE
    reverts it on its own when the timer expires unless a later
    netconf-confirm-commit call presents the returned persist_id. So if the
    workflow, the gateway or this process dies mid-review, the device still
    rolls back. Fail closed: if the device does not advertise 1.1 nothing is
    edited or committed, and there is no fallback to a plain commit.

    expect_running_hash is the running_hash of a preview. "cli-sha256:..." is
    re-checked against a fresh CLI render of running (fail closed with
    DriftCheckUnavailable if it cannot be rendered); any other value against the
    plain XML hash, as before. A candidate lock that cannot be taken ends in
    CandidateLocked, with nothing edited or committed."""
    device_name = conn.get("device_name") or conn["host"]
    expect_running_hash = getattr(args, "expect_running_hash", None)
    confirm_timeout = getattr(args, "confirm_timeout", None)
    persist_id = uuid.uuid4().hex if confirm_timeout else None
    refusal_check_seconds = getattr(args, "refusal_check_seconds", None)
    if not isinstance(refusal_check_seconds, int) or isinstance(refusal_check_seconds, bool):
        refusal_check_seconds = REFUSAL_CHECK_DEFAULT_SECONDS
    current_running_xml = None

    try:
        with _session(conn) as m:
            blocked = _stackwise_guard(m, conn, device_name, config_xml)
            if blocked:
                return blocked
            drift_check = "none"
            if expect_running_hash:
                # Drift guard: caller captured running_hash from an earlier
                # netconf-preview-config call and wants to be sure nothing else
                # changed running config in between. Re-fingerprint before
                # touching candidate at all, and refuse to apply on a mismatch.
                # The prefix says what the preview hashed: "cli-sha256:" is a
                # running CLI render (the usual IOS XE preview), anything else is
                # the plain XML hash (XML-diff fallback, NX-OS, or a preview made
                # by an older driver).
                drift_check = "cli" if expect_running_hash.startswith(_CLI_HASH_PREFIX) else "xml"
                if drift_check == "cli":
                    try:
                        running_clis, render_error = _get_modelled_config_clis(m, "running")
                    except Exception as e:
                        running_clis, render_error = None, f"{type(e).__name__}: {e}"
                    if running_clis is None:
                        # Cannot re-fingerprint: fail closed, never push unchecked.
                        return {
                            "success": False,
                            "host": conn["host"],
                            "device_name": device_name,
                            "error": "could not render running config to check for drift "
                                     f"(expect_running_hash is a CLI-render hash) — refusing to apply: "
                                     f"{render_error or 'empty render'}",
                            "error_type": "DriftCheckUnavailable",
                            "drift_check": drift_check,
                            "committed": False,
                        }
                    actual_hash = _cli_hash(running_clis)
                else:
                    current_running_xml = _get_config_xml(m, "running")
                    actual_hash = _text_hash(current_running_xml)
                if actual_hash != expect_running_hash:
                    return {
                        "success": False,
                        "host": conn["host"],
                        "device_name": device_name,
                        "error": "running config has drifted since expect_running_hash was captured — refusing to apply",
                        "error_type": "ConfigDrift",
                        "drift_check": drift_check,
                        "expected_running_hash": expect_running_hash,
                        "actual_running_hash": actual_hash,
                    }

            # Fail closed, same as preview. Editing running directly would apply
            # the change live with no preview parity and no commit-level
            # rollback — the spec requires candidate + commit for every push.
            if not _has_candidate(m):
                return {"success": False, "host": conn["host"], "device_name": device_name,
                        "error": "device has no candidate datastore — netconf-send-config-xml requires it",
                        "error_type": "NoCandidate"}

            if confirm_timeout and not _has_persistent_confirmed_commit(m):
                return {"success": False, "host": conn["host"], "device_name": device_name,
                        "error": "device does not advertise :confirmed-commit:1.1 — refusing to push "
                                 "without a device-side rollback timer (no fallback to a plain commit)",
                        "error_type": "NoConfirmedCommit",
                        "committed": False}

            lock_wait, lock_error = _try_candidate_lock(m, conn)
            if lock_error is not None:
                return dict(_candidate_locked_result(conn, device_name, lock_error, lock_wait), drift_check=drift_check)
            unlocked = False
            timed_out = False
            try:
                # Baseline for the refused-commit check: the running config as it is
                # before the edit (reused from the XML drift guard when that ran). A
                # failed read must never stop or change the push: no baseline only
                # means the check later answers "unknown".
                # IOS XE only: the half-applied undo is the IOS XE DMI mechanism, and on
                # NX-OS this read pulls the whole System tree on every push. Platform
                # detection reads only the hello capabilities, no extra RPC. On NX-OS the
                # window is reported as 0 (check not run).
                is_nxos = _detect_platform(m) == "nxos"
                check_window = 0 if is_nxos else refusal_check_seconds
                baseline_xml = None if is_nxos else current_running_xml
                if baseline_xml is None and not is_nxos:
                    try:
                        baseline_xml = _get_config_xml(m, "running")
                        _text_hash(baseline_xml)
                    except Exception:
                        baseline_xml = None

                # IOS XE's candidate is a single global datastore, not per-session.
                # The lock grants exclusive write access; it does NOT guarantee an
                # empty candidate. Without this, edit_config stacks on top of
                # whatever a prior or killed session left staged, and commit
                # pushes all of it.
                m.discard_changes()

                m.edit_config(target="candidate", config=config_xml)

                # Validate before commit when the device supports it. A failure
                # here refuses the commit; the except below discards the candidate.
                validate_result = "unsupported"
                if _has_validate(m):
                    try:
                        m.validate(source="candidate")
                        validate_result = "valid"
                    except RPCError as e:
                        m.discard_changes()
                        return {
                            "success": False,
                            "host": conn["host"],
                            "device_name": device_name,
                            "error": f"candidate failed validation — not committed: {e}",
                            "error_type": "ValidationFailed",
                            "drift_check": drift_check,
                            **_rpc_fields(e),
                            "committed": False,
                        }

                try:
                    if confirm_timeout:
                        # Take the timestamp BEFORE the commit: the device starts its
                        # timer while processing the commit, so a deadline computed
                        # from before the call can only be earlier than the real one,
                        # never later.
                        started = datetime.now(timezone.utc)
                        commit_reply = m.commit(confirmed=True, timeout=str(confirm_timeout),
                                                persist=persist_id)
                        deadline = started + timedelta(seconds=confirm_timeout)
                    else:
                        commit_reply = m.commit()
                except RPCError as refused:
                    # The device refused lines at APPLY time. Its own undo can fail
                    # too and leave running partly changed, so look (see
                    # _refusal_check). Only a refused commit gets this: edit and
                    # validate errors and timeouts keep their old results.
                    try:
                        m.discard_changes()
                    except Exception:
                        pass
                    if baseline_xml is not None and check_window > 0:
                        # free the candidate lock before waiting up to minutes
                        try:
                            m.unlock(target="candidate")
                        except Exception:
                            pass
                        unlocked = True
                    check = _refusal_check(m, baseline_xml, check_window)
                    failure = {
                        "success": False,
                        "host": conn["host"],
                        "device_name": device_name,
                        "error": str(refused),
                        "error_type": "RPCError",
                        "drift_check": drift_check,
                        "apply_refused": True,
                        "half_applied": check["half_applied"],
                    }
                    if "changed_sections" in check:
                        failure["changed_sections"] = check["changed_sections"]
                    failure["refusal_check_seconds"] = check["refusal_check_seconds"]
                    failure.update({
                        "rpc_tag": _json_safe(getattr(refused, "tag", None)),
                        "rpc_type": _json_safe(getattr(refused, "type", None)),
                        "rpc_severity": _json_safe(getattr(refused, "severity", None)),
                        "rpc_info": _json_safe(getattr(refused, "info", None)),
                        "rpc_path": _json_safe(getattr(refused, "path", None)),
                        "rpc_message": _json_safe(getattr(refused, "message", None)),
                    })
                    if confirm_timeout:
                        failure["persist_id"] = persist_id
                        failure["confirmed_commit_state"] = "unknown"
                    return failure
                except TimeoutExpiredError as te:
                    timed_out = True
                    failure = _timed_out_failure(m, conn, device_name, drift_check, te, True, persist_id)
                    if confirm_timeout:
                        failure["persist_id"] = persist_id
                        failure["confirmed_commit_state"] = "unknown"
                    return failure

                result = {
                    "success": True,
                    "host": conn["host"],
                    "device_name": device_name,
                    "lock_wait_seconds": round(lock_wait, 2),
                    "datastore": "candidate",
                    "validate": validate_result,
                    "commit": getattr(commit_reply, "xml", str(commit_reply)),
                    "confirmed_commit": bool(confirm_timeout),
                    "drift_check": drift_check,
                }
                if confirm_timeout:
                    result.update({
                        "persist_id": persist_id,
                        "confirm_timeout": confirm_timeout,
                        "confirm_deadline_utc": deadline.strftime("%Y-%m-%d %H:%M:%S"),
                    })
                return result
            except TimeoutExpiredError as te:
                # Timed out before the commit (discard / edit / validate): same stuck session.
                timed_out = True
                return _timed_out_failure(m, conn, device_name, drift_check, te, False)
            except Exception as inner:
                try:
                    m.discard_changes()
                except Exception:
                    pass
                failure = {
                    "success": False,
                    "host": conn["host"],
                    "device_name": device_name,
                    "error": str(inner),
                    "error_type": type(inner).__name__,
                    "drift_check": drift_check,
                }
                if isinstance(inner, RPCError):
                    failure.update(_rpc_fields(inner))
                if confirm_timeout:
                    # If the commit reply was lost after the device applied it, the
                    # device state is unknown here. The persist_id lets a caller
                    # cancel it, and the device reverts it on its own at the timer.
                    failure["persist_id"] = persist_id
                    failure["confirmed_commit_state"] = "unknown"
                return failure
            finally:
                if not unlocked and not timed_out:
                    try:
                        m.unlock(target="candidate")
                    except Exception:
                        pass

    except RPCError as e:
        return {"success": False, "host": conn["host"], "device_name": device_name,
                "error": str(e), "error_type": "RPCError",
                "rpc_tag": getattr(e, "tag", None),
                "rpc_type": getattr(e, "type", None),
                "rpc_severity": getattr(e, "severity", None),
                "rpc_info": getattr(e, "info", None),
                "rpc_path": getattr(e, "path", None)}
    except Exception as e:
        return {"success": False, "host": conn["host"], "device_name": device_name,
                "error": str(e), "error_type": type(e).__name__}


def preview_config(conn, args) -> dict:
    """netconf-preview-config. config_xml may arrive in parts (see _assemble_config_xml); payload_check_only
    answers after assembly without connecting. The staging flow itself is documented on _preview_config."""
    return _guarded_payload_call(conn, args, "netconf-preview-config", True, _preview_config)


def send_config_xml(conn, args) -> dict:
    """netconf-send-config-xml. config_xml may arrive in parts (see _assemble_config_xml); payload_check_only
    answers after assembly without connecting. The push flow itself is documented on _send_config_xml."""
    return _guarded_payload_call(conn, args, "netconf-send-config-xml", False, _send_config_xml)


def _rpc_failure(conn, device_name, e) -> dict:
    return {"success": False, "host": conn["host"], "device_name": device_name,
            "error": str(e), "error_type": "RPCError",
            "rpc_tag": getattr(e, "tag", None),
            "rpc_type": getattr(e, "type", None),
            "rpc_severity": getattr(e, "severity", None),
            "rpc_info": getattr(e, "info", None),
            "rpc_path": getattr(e, "path", None)}


def confirm_commit(conn, args) -> dict:
    """Confirm a pending persistent confirmed commit started by
    netconf-send-config-xml with confirm_timeout. Sends the confirming <commit>
    carrying the persist_id, which makes the change permanent in running. It
    does NOT save to startup — run netconf-save-config after this succeeds.

    Failure is expected and meaningful when the device's timer already ran out:
    the change was rolled back on its own and there is no pending confirmed
    commit left to confirm (a late click, or a device that lost management
    reachability after the push). success=False / confirmed=False means the
    change is NOT confirmed — treat the device as rolled back and verify."""
    device_name = conn.get("device_name") or conn["host"]
    persist_id = getattr(args, "persist_id", None)
    if not persist_id:
        return {"success": False, "confirmed": False, "host": conn["host"], "device_name": device_name,
                "error": "persist_id is required for action=netconf-confirm-commit"}
    try:
        with _session(conn) as m:
            if not _has_persistent_confirmed_commit(m):
                return {"success": False, "confirmed": False, "host": conn["host"],
                        "device_name": device_name,
                        "error": "device does not advertise :confirmed-commit:1.1",
                        "error_type": "NoConfirmedCommit"}
            m.commit(persist_id=persist_id)
            return {"success": True, "confirmed": True, "host": conn["host"],
                    "device_name": device_name, "persist_id": persist_id}
    except RPCError as e:
        return dict(_rpc_failure(conn, device_name, e), confirmed=False)
    except Exception as e:
        return {"success": False, "confirmed": False, "host": conn["host"], "device_name": device_name,
                "error": str(e), "error_type": type(e).__name__}


def cancel_commit(conn, args) -> dict:
    """Cancel a pending persistent confirmed commit now, rolling the device back
    to the config it had before the push instead of waiting for the timer."""
    device_name = conn.get("device_name") or conn["host"]
    persist_id = getattr(args, "persist_id", None)
    if not persist_id:
        return {"success": False, "rolled_back": False, "host": conn["host"], "device_name": device_name,
                "error": "persist_id is required for action=netconf-cancel-commit"}
    try:
        with _session(conn) as m:
            if not _has_persistent_confirmed_commit(m):
                return {"success": False, "rolled_back": False, "host": conn["host"],
                        "device_name": device_name,
                        "error": "device does not advertise :confirmed-commit:1.1",
                        "error_type": "NoConfirmedCommit"}
            m.cancel_commit(persist_id=persist_id)
            return {"success": True, "rolled_back": True, "host": conn["host"],
                    "device_name": device_name, "persist_id": persist_id}
    except RPCError as e:
        return dict(_rpc_failure(conn, device_name, e), rolled_back=False)
    except Exception as e:
        return {"success": False, "rolled_back": False, "host": conn["host"], "device_name": device_name,
                "error": str(e), "error_type": type(e).__name__}


# Two ways IOS XE exposes "write memory" over NETCONF. Which one a given
# image carries is not advertised reliably, so try them in order and report
# which one worked. (Some images lack cisco-ia — hence the fallback.)
_SAVE_CONFIG_RPCS = [
    ("cisco-ia:save-config", '<save-config xmlns="http://cisco.com/yang/cisco-ia"/>'),
    ("Cisco-IOS-XE-rpc:copy",
     '<copy xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-rpc">'
     "<source-drop-node-name>running-config</source-drop-node-name>"
     "<destination-drop-node-name>startup-config</destination-drop-node-name>"
     "</copy>"),
]

# NX-OS has no startup datastore over NETCONF and refuses the IOS XE RPCs;
# Cisco documents its own copy RPC in the device model (since 9.2(1)).
_NXOS_SAVE_CONFIG_RPCS = [
    ("cisco-nx-os-device:copy_running_config_src",
     '<copy_running_config_src xmlns="http://cisco.com/ns/yang/cisco-nx-os-device">'
     "<startup-config/>"
     "</copy_running_config_src>"),
]


def save_config(conn, args) -> dict:
    """Persist running-config to startup-config (NETCONF equivalent of
    `write memory`). A committed change only reaches running; without this a
    reload silently reverts it. Saves the WHOLE running config, not just the
    last change."""
    device_name = conn.get("device_name") or conn["host"]
    attempts = []
    try:
        with _session(conn) as m:
            rpcs = _NXOS_SAVE_CONFIG_RPCS if _detect_platform(m) == "nxos" else _SAVE_CONFIG_RPCS
            for method, rpc_xml in rpcs:
                try:
                    reply = m.dispatch(to_ele(rpc_xml))
                except RPCError as e:
                    attempts.append({"method": method, "error": str(e),
                                     "rpc_tag": getattr(e, "tag", None)})
                    continue
                xml_str = reply.xml if hasattr(reply, "xml") else str(reply)
                tree = _etree.fromstring(xml_str.encode() if isinstance(xml_str, str) else xml_str)
                result_nodes = tree.xpath(".//*[local-name()='result']")
                return {
                    "success": True,
                    "host": conn["host"],
                    "device_name": device_name,
                    "method": method,
                    "result": result_nodes[0].text.strip() if result_nodes and result_nodes[0].text else None,
                    "failed_attempts": attempts,
                }
    except Exception as e:
        return {"success": False, "host": conn["host"], "device_name": device_name,
                "error": str(e), "error_type": type(e).__name__, "failed_attempts": attempts}
    return {"success": False, "host": conn["host"], "device_name": device_name,
            "error": "no supported save-config RPC on this device — running-config NOT saved to startup",
            "error_type": "SaveUnsupported", "failed_attempts": attempts}




# --- netconf-send-cli-lines -------------------------------------------------
# IOS XE 17.18 cannot commit `spanning-tree vlan <list> priority <n>` through a
# normal edit-config (the device mirrors it into an invalid CLI line) and the
# line has no XML form. This op sends the exact CLI line through the device's
# CLI-over-NETCONF RPC (config-ios-cli-rpc), which applies straight to running:
# NO confirmed-commit rollback. Hence the strict allow-list below, the lock
# gate, the before-state read and the exact undo lines.
#
# THE ONLY LINES THIS OP WILL EVER SEND (everything else is refused before any
# connection is opened):
#   apply:  spanning-tree vlan <vlan-list> priority <n>
#   undo:   no spanning-tree vlan <vlan-list> priority
# <vlan-list> = comma-separated <id> or <lo>-<hi> (ids 1..4094, no leading
# zeros, lo <= hi, no spaces); <n> = 0..61440, a multiple of 4096.
_STP_ITEM = r"[1-9][0-9]{0,3}(?:-[1-9][0-9]{0,3})?"
_STP_LINE_RE = re.compile(
    rf"(?P<no>no )?spanning-tree vlan (?P<vlans>{_STP_ITEM}(?:,{_STP_ITEM})*) priority"
    r"(?: (?P<prio>0|[1-9][0-9]{0,4}))?", re.ASCII)
_CLI_MAX_LINES = 20
_CLI_MAX_LINE_LEN = 200
_CLI_RPC_UNSUPPORTED_TAGS = ("unknown-element", "operation-not-supported", "unknown-namespace")
_STP_OPER_NS = "http://cisco.com/ns/yang/Cisco-IOS-XE-spanning-tree-oper"
_STP_OPER_FILTER = (f'<stp-details xmlns="{_STP_OPER_NS}"><stp-detail><instance/><bridge-priority/>'
                    "</stp-detail></stp-details>")
_STP_INSTANCE_RE = re.compile(r"^VLAN([0-9]{1,4})$", re.ASCII)
_STP_DEFAULT_PRIORITY = 32768
_DEVICE_RESULT_MAX = 2000
_VERIFY_ATTEMPTS = 3
_VERIFY_RETRY_SLEEP = 2


def _parse_vlan_list(text):
    """Set of VLAN ids for an allow-listed vlan list, or None if any item is out of range / reversed."""
    out = set()
    for item in text.split(","):
        lo, _, hi = item.partition("-")
        lo = int(lo)
        hi = int(hi) if hi else lo
        if not (1 <= lo <= hi <= 4094):
            return None
        out.update(range(lo, hi + 1))
    return out


def _vlan_ranges(vlans) -> str:
    """Sorted VLAN ids as a compact list, consecutive ids as lo-hi: {1,40,998,999} -> "1,40,998-999"."""
    ids = sorted(vlans)
    parts = []
    i = 0
    while i < len(ids):
        j = i
        while j + 1 < len(ids) and ids[j + 1] == ids[j] + 1:
            j += 1
        parts.append(str(ids[i]) if i == j else f"{ids[i]}-{ids[j]}")
        i = j + 1
    return ",".join(parts)


def _validate_cli_lines(raw):
    """Normalise and check the requested lines against the allow-list.
    Returns (ok, lines, parsed, mode, offending): parsed is [(vlan_set, priority|None)] per line, mode is
    "apply" or "undo". One request is all-apply or all-undo; anything else is refused as a whole."""
    lines = []
    for line in str(raw or "").replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = " ".join(line.split())
        if line:
            lines.append(line)
    if not lines:
        return False, lines, [], None, ["(no lines given)"]
    if len(lines) > _CLI_MAX_LINES:
        return False, lines, [], None, [f"(more than {_CLI_MAX_LINES} lines: {len(lines)})"]
    parsed, modes, offending = [], set(), []
    for line in lines:
        mt = _STP_LINE_RE.fullmatch(line) if len(line) <= _CLI_MAX_LINE_LEN else None
        vlans = _parse_vlan_list(mt.group("vlans")) if mt else None
        prio = None
        ok = vlans is not None
        if ok and mt.group("no"):
            ok = mt.group("prio") is None
        elif ok:
            ok = mt.group("prio") is not None
            if ok:
                prio = int(mt.group("prio"))
                ok = prio <= 61440 and prio % 4096 == 0
        if not ok:
            offending.append(line if len(line) <= _CLI_MAX_LINE_LEN else line[:_CLI_MAX_LINE_LEN] + "...")
            continue
        modes.add("undo" if mt.group("no") else "apply")
        parsed.append((vlans, prio))
    if offending:
        return False, lines, [], None, offending
    if len(modes) != 1:
        return False, lines, [], None, ["(apply and undo lines cannot be mixed in one request)"]
    return True, lines, parsed, modes.pop(), []


def _stp_classify(reported, prio, vid):
    """"wanted" (prio or prio+vid), "default" (32768 or 32768+vid) or "other". The device may or may not add
    the extended system-id (the VLAN id) to the reported priority. A valid priority is a multiple of 4096 and
    vid is 1..4094 (< 4096), so prio+vid can never equal another multiple of 4096 or its +vid form: the two
    forms never collide with the default 32768 unless prio itself is 32768."""
    try:
        value = int(str(reported).strip())
    except ValueError:
        return "other"
    if prio is not None and value in (prio, prio + vid):
        return "wanted"
    if value in (_STP_DEFAULT_PRIORITY, _STP_DEFAULT_PRIORITY + vid):
        return "default"
    return "other"


def _read_stp_priorities(m, unrecognized=None) -> dict:
    """{vlan id: reported bridge-priority text} from the STP oper data, for instances named VLANnnnn. Raises on
    any read problem. Read-only. Instance names that do not look like VLANnnnn are appended to `unrecognized`
    (when given) so a result can show them instead of silently checking nothing."""
    reply = m.get(filter=("subtree", _STP_OPER_FILTER))
    tree = _etree.fromstring(reply.data_xml.encode())
    out = {}
    for detail in tree.iter():
        if _ln(detail) != "stp-detail":
            continue
        name = _text((_kids(detail, "instance") or [None])[0])
        found = _STP_INSTANCE_RE.match(name or "")
        if found:
            out[int(found.group(1))] = _text((_kids(detail, "bridge-priority") or [None])[0])
        elif unrecognized is not None and len(unrecognized) < 10:
            unrecognized.append(name)
    return out


def _effective_sets(parsed):
    """Per line, the VLANs for which that line is the last one naming them (CLI semantics: last line wins)."""
    eff = []
    for i, (vlans, _prio) in enumerate(parsed):
        later = set().union(*[p[0] for p in parsed[i + 1:]]) if i + 1 < len(parsed) else set()
        eff.append(vlans - later)
    return eff


def _undo_lines_for(parsed, wanted_before) -> list:
    """The exact lines that restore the before-state of an apply request: per line, its effective VLANs minus
    those that already held the wanted priority. Each one is checked against the allow-list again."""
    out = []
    for eff in _effective_sets(parsed):
        todo = eff - set(wanted_before)
        if todo:
            line = f"no spanning-tree vlan {_vlan_ranges(todo)} priority"
            ok, _l, _p, mode, _o = _validate_cli_lines(line)
            if not ok or mode != "undo":
                raise AssertionError(f"generated undo line is not allow-listed: {line}")
            out.append(line)
    return out


def _cli_failure(conn, device_name, mode, error, error_type, sent, **extra) -> dict:
    return dict({"success": False, "host": conn["host"], "device_name": device_name, "mode": mode,
                 "error": error, "error_type": error_type, "sent": sent}, **extra)


def _parse_cli_rpc_reply(reply) -> dict:
    xml_str = reply.xml if hasattr(reply, "xml") else str(reply)
    tree = _etree.fromstring(xml_str.encode() if isinstance(xml_str, str) else xml_str)

    def leaf(name):
        nodes = tree.xpath(f".//*[local-name()='{name}']")
        return (nodes[0].text or "").strip() if nodes else None
    return {"result": leaf("result"), "lineno": leaf("lineno"), "error_code": leaf("error-code"),
            "error_string": leaf("error-string"), "error_tag": leaf("error-tag")}


def _cli_reply_refused(out) -> bool:
    code = out["error_code"]
    try:
        bad_code = code not in (None, "") and int(code) != 0
    except ValueError:
        bad_code = True
    return bool(out["error_string"] or out["error_tag"] or bad_code
                or any(l.strip().startswith("%") for l in (out["result"] or "").splitlines()))


def send_cli_lines(conn, args) -> dict:
    """Send allow-listed CLI lines (see _STP_LINE_RE) through IOS XE's config-ios-cli-rpc, straight to running.
    No confirmed-commit rollback: call it only after the main push was confirmed and before saving. Fails
    closed: allow-list before connecting, lock gate, before-state read (apply), fresh-session verify."""
    device_name = conn.get("device_name") or conn["host"]
    ok, lines, parsed, mode, offending = _validate_cli_lines(getattr(args, "cli_lines", None))
    if not ok:
        return _cli_failure(conn, device_name, None,
                            "refused — only allow-listed lines are ever sent; nothing was sent",
                            "LineNotAllowed", False, offending_lines=offending[:_CLI_MAX_LINES + 1])
    rpc_timeout = max(10, min(1800, int(conn["timeout"])))
    timings = {}
    undo_lines = []
    before = None
    sent = False
    unrecognized = []

    def tail():
        return {"lines_sent": lines, "timings": timings, **({"undo_lines": undo_lines} if mode == "apply" else {}),
                **({"unrecognized_instances": sorted(set(unrecognized))} if unrecognized else {})}

    try:
        with _session(conn) as m:
            if _detect_platform(m) == "nxos":
                return _cli_failure(conn, device_name, mode, "CLI-over-NETCONF RPC is IOS XE only; nothing was sent",
                                    "CliRpcUnsupported", False)
            t0 = time.monotonic()
            waited, lock_error = _try_candidate_lock(m, conn)
            if lock_error is not None:
                return dict(_candidate_locked_result(conn, device_name, lock_error, waited),
                            error=f"could not take the candidate lock — nothing was sent: {lock_error}",
                            mode=mode, sent=False)
            m.unlock(target="candidate")
            timings["lock_check_s"] = round(time.monotonic() - t0, 2)

            if mode == "apply":
                t0 = time.monotonic()
                try:
                    prios = _read_stp_priorities(m, unrecognized)
                except Exception as e:
                    return _cli_failure(conn, device_name, mode,
                                        f"could not read the STP state before the change — nothing was sent: {e}",
                                        "StpBeforeStateUnreadable", False)
                timings["before_s"] = round(time.monotonic() - t0, 2)
                final_prio = {}
                for vlans, prio in parsed:
                    for v in vlans:
                        final_prio[v] = prio
                classes = {v: _stp_classify(prios[v], final_prio[v], v) for v in final_prio if v in prios}
                other = sorted(v for v, c in classes.items() if c == "other")
                if other:
                    return _cli_failure(
                        conn, device_name, mode,
                        "an instance already has a custom STP priority that could not be restored exactly — "
                        "nothing was sent", "StpPriorityAlreadyCustom", False,
                        instances=[{"vlan": v, "reported": prios[v]} for v in other[:20]],
                        instances_total=len(other))
                wanted_before = {v for v, c in classes.items() if c == "wanted"}
                before = {"checked_instances": len(classes), "wanted": _vlan_ranges(wanted_before),
                          "default": _vlan_ranges(v for v, c in classes.items() if c == "default")}
                if classes and len(wanted_before) == len(classes):
                    return {"success": True, "host": conn["host"], "device_name": device_name, "mode": mode,
                            "sent": False, "already_applied": True, "lines_sent": [], "undo_lines": [],
                            "before": before, "checked_instances": len(classes), "verified": True,
                            "timings": timings}
                undo_lines = _undo_lines_for(parsed, wanted_before)

            clis = _xml_escape("\n".join(lines))
            rpc_xml = (f'<config-ios-cli-rpc xmlns="{_CLI_RPC_NS}"><config-clis>{clis}</config-clis>'
                       f"<timeout>{rpc_timeout}</timeout></config-ios-cli-rpc>")
            t0 = time.monotonic()
            try:
                sent = True
                reply = m.dispatch(to_ele(rpc_xml))
            except RPCError as e:
                if getattr(e, "tag", None) in _CLI_RPC_UNSUPPORTED_TAGS:
                    return _cli_failure(conn, device_name, mode,
                                        f"the device does not support config-ios-cli-rpc — nothing was sent: {e}",
                                        "CliRpcUnsupported", False, rpc_tag=getattr(e, "tag", None))
                return dict(_rpc_failure(conn, device_name, e), mode=mode, sent=True,
                            may_be_partly_applied=True, **tail())
            timings["send_s"] = round(time.monotonic() - t0, 2)
            out = _parse_cli_rpc_reply(reply)
            device_result = (out["result"] or "")[:_DEVICE_RESULT_MAX]
            if _cli_reply_refused(out):
                return _cli_failure(conn, device_name, mode, "the device refused a CLI line",
                                    "CliLineRefused", True, may_be_partly_applied=True,
                                    lineno=out["lineno"], error_code=out["error_code"],
                                    error_string=out["error_string"], error_tag=out["error_tag"],
                                    device_result=device_result, **tail())
    except Exception as e:
        return _cli_failure(conn, device_name, mode, str(e), type(e).__name__, sent,
                            **({"may_be_partly_applied": True, **tail()} if sent else {}))

    # Verify in a NEW session: also proves the device still answers NETCONF after the change.
    result = {"success": True, "host": conn["host"], "device_name": device_name, "mode": mode, "sent": True,
              "device_result": device_result, "checked_instances": 0, "verified": False, **tail()}
    if before is not None:
        result["before"] = before
    expected = {}
    for vlans, prio in parsed:
        for v in vlans:
            expected[v] = prio
    t0 = time.monotonic()
    try:
        with _session(conn) as m2:
            timings["fresh_session_s"] = round(time.monotonic() - t0, 2)
            t0 = time.monotonic()
            try:
                for attempt in range(_VERIFY_ATTEMPTS):
                    prios = _read_stp_priorities(m2, unrecognized)
                    checked = [v for v in expected if v in prios]
                    mismatches = []
                    for v in sorted(checked):
                        want = "default" if mode == "undo" else "wanted"
                        if _stp_classify(prios[v], expected[v], v) != want:
                            mismatches.append({"vlan": v, "reported": prios[v],
                                               "expected": _STP_DEFAULT_PRIORITY if mode == "undo" else expected[v]})
                    if not mismatches:
                        break
                    if attempt + 1 < _VERIFY_ATTEMPTS:
                        time.sleep(_VERIFY_RETRY_SLEEP)
                timings["verify_s"] = round(time.monotonic() - t0, 2)
                result["checked_instances"] = len(checked)
                if unrecognized:
                    result["unrecognized_instances"] = sorted(set(unrecognized))
                if mismatches:
                    return dict(result, success=False, may_be_partly_applied=True,
                                error="the STP priority on the device does not match after the change",
                                error_type="StpPriorityNotRestored" if mode == "undo" else "StpPriorityNotApplied",
                                mismatches=mismatches[:20], mismatches_total=len(mismatches))
                if checked:
                    result["verified"] = True
                else:
                    result["verify_note"] = "no active STP instance in the sent VLAN range to check"
            except Exception as e:
                timings["verify_s"] = round(time.monotonic() - t0, 2)
                result["verify_error"] = f"{type(e).__name__}: {e}"
    except Exception as e:
        return dict(result, success=False, may_be_partly_applied=True,
                    error=f"the change was sent, but a new NETCONF session could not be opened to verify it: {e}",
                    error_type="DeviceUnreachableAfterChange")
    return result


# Interface types checked for leftover configuration: every physical type plus
# Port-channel. SVIs and Loopbacks are not part of the check.
_CHECK_PHYSICAL_TYPES = ("GigabitEthernet", "TwoGigabitEthernet", "FiveGigabitEthernet",
                         "TenGigabitEthernet", "TwentyFiveGigE", "FortyGigabitEthernet", "HundredGigE",
                         "AppGigabitEthernet")

# Not every node is in the native namespace: channel-group is in Cisco-IOS-XE-ethernet; the tacacs container is native
# but its `server` list is in Cisco-IOS-XE-aaa (the aaa-namespace `tacacs` under `ip` is the source-interface setting,
# a different node). A filter element in the wrong namespace silently matches nothing.
_CHECK_CHANNEL_GROUP = '<channel-group xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-ethernet"/>'
_CHECK_TACACS = '<tacacs><server xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-aaa"><name/></server></tacacs>'

_EXISTING_CONFIG_FILTER = (
    '<native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native">'
    "<interface>"
    + "".join(f"<{t}><name/><switchport-config/>{_CHECK_CHANNEL_GROUP}<vrf/></{t}>" for t in _CHECK_PHYSICAL_TYPES)
    + "<Port-channel><name/></Port-channel>"
    "</interface>"
    "<aaa/>"
    + _CHECK_TACACS +
    "</native>"
)

_FINDINGS_MAX = 20

# Spare-port check (optional spare_ports input). Only these extra leaves are read for it: the description
# (presence only, its text never leaves) and the IPv4 address subtree.
_SPARE_EXTRA = "<description/><ip><address/></ip>"
_INTERFACES_OPER_NS = "http://cisco.com/ns/yang/Cisco-IOS-XE-interfaces-oper"
_SPARE_NAME_RE = re.compile(r"^([A-Za-z][A-Za-z-]*)(\d[\d/.:]*)$")


def _ln(el) -> str:
    return _etree.QName(el).localname if isinstance(el.tag, str) else ""


def _kids(el, name):
    return [c for c in el if _ln(c) == name]


def _text(el) -> str:
    return (el.text or "").strip() if el is not None else ""


def _switchport_notes(port) -> list:
    """Access VLAN (not 1), mode, trunk allowed list and channel-group of one port element."""
    notes = []
    for sw in port.iter():
        if _ln(sw) != "switchport":
            continue
        for vlan in sw.xpath("./*[local-name()='access']/*[local-name()='vlan']/*[local-name()='vlan']"):
            if _text(vlan) and _text(vlan) != "1":
                notes.append(f"access VLAN {_text(vlan)}")
        for mode in _kids(sw, "mode"):
            for m_ in mode:
                if _ln(m_) in ("access", "trunk"):
                    notes.append(f"mode {_ln(m_)}")
        for allowed in sw.xpath("./*[local-name()='trunk']/*[local-name()='allowed']"):
            vlans = [_text(v) for v in allowed.iter() if _ln(v) == "vlans" and _text(v)]
            notes.append(f"trunk allowed VLANs {','.join(vlans)}" if vlans else "trunk allowed VLANs")
    for group in _kids(port, "channel-group"):
        numbers = [_text(n) for n in _kids(group, "number")]
        notes.append(f"channel-group {numbers[0]}" if numbers and numbers[0] else "channel-group")
    return list(dict.fromkeys(notes))   # the device returns the new and the legacy switchport tree


def _interface_findings(native) -> list:
    """One short line per physical port that carries access/trunk/channel-group
    configuration, plus one per Port-channel. The out-of-band management port
    (GigabitEthernet0/0, or whatever sits in Mgmt-vrf) is skipped. Only VLAN
    numbers, modes and the channel number are read, never anything else."""
    findings = []
    for interface in _kids(native, "interface"):
        for port in interface:
            kind = _ln(port)
            if kind not in _CHECK_PHYSICAL_TYPES and kind != "Port-channel":
                continue
            name = f"{kind}{_text((_kids(port, 'name') or [None])[0])}"
            if kind == "Port-channel":
                findings.append(name)
                continue
            vrfs = [_text(f) for v in _kids(port, "vrf") for f in _kids(v, "forwarding")]
            if name == "GigabitEthernet0/0" or "Mgmt-vrf" in vrfs:
                continue
            notes = _switchport_notes(port)
            if notes:
                findings.append(f"{name}: {', '.join(notes)}")
    return findings


def _parse_spare_ports(args):
    """The spare_ports input as a de-duplicated list of names, or [] (= feature off)."""
    raw = getattr(args, "spare_ports", None)
    if not isinstance(raw, str):
        return []
    return list(dict.fromkeys(p.strip() for p in raw.split(",") if p.strip()))


def _spare_config_filter() -> str:
    """The existing narrow filter plus description and IPv4 address on every physical port."""
    return _EXISTING_CONFIG_FILTER.replace("<switchport-config/>", "<switchport-config/>" + _SPARE_EXTRA)


def _spare_config_reasons(native) -> dict:
    """{lower-case full port name: [reason, ...]} from running config. Native interface elements are split by
    type (<GigabitEthernet><name>1/0/3</name>), so the full name is type + name."""
    out = {}
    for interface in _kids(native, "interface"):
        for port in interface:
            kind = _ln(port)
            if kind not in _CHECK_PHYSICAL_TYPES and kind != "Port-channel":
                continue
            name = f"{kind}{_text((_kids(port, 'name') or [None])[0])}"
            reasons = []
            if any(_text(d) for d in _kids(port, "description")):
                reasons.append("description")
            reasons += _switchport_notes(port)
            if port.xpath("./*[local-name()='ip']/*[local-name()='address']/*"):
                reasons.append("IP address")
            out.setdefault(name.lower(), [])
            out[name.lower()] += [r for r in reasons if r not in out[name.lower()]]
    return out


def _spare_oper_up(m, names) -> set:
    """Lower-case names of the given ports whose oper-status is if-oper-state-ready. Raises on any read problem."""
    wanted = "".join(f"<interface><name>{_xml_escape(n)}</name><oper-status/></interface>" for n in names)
    reply = m.get(filter=("subtree", f'<interfaces xmlns="{_INTERFACES_OPER_NS}">{wanted}</interfaces>'))
    tree = _etree.fromstring(reply.data_xml.encode())
    up = set()
    for entry in tree.iter():
        if _ln(entry) != "interface":
            continue
        if _text((_kids(entry, "oper-status") or [None])[0]) == "if-oper-state-ready":
            up.add(_text((_kids(entry, "name") or [None])[0]).lower())
    return up


def _aaa_findings(native) -> list:
    findings = []
    for aaa in _kids(native, "aaa"):
        for child in aaa:
            kind = _ln(child)
            if kind == "new-model":
                findings.append("AAA: aaa new-model")
            elif kind in ("authentication", "authorization", "accounting"):
                findings.append(f"AAA: {kind}")
            elif kind == "group":
                findings.append("AAA: group server")
    return findings


def _tacacs_findings(native) -> list:
    servers = [s for t in _kids(native, "tacacs") for s in _kids(t, "server")]
    return [f"TACACS servers: {len(servers)}"] if servers else []


def existing_config_check(conn, args) -> dict:
    """Read-only check for configuration already on a staged device: a port with
    an access VLAN other than 1, a switchport mode, a trunk allowed list or a
    channel-group, any Port-channel, any AAA, any TACACS server. One get-config
    of running with a narrow subtree filter; no lock, no candidate. The config is
    evaluated here and only a short summary leaves: never the raw config, and
    never a key or secret value (the filter does not even ask for them).

    `found` is True when anything above exists; `findings` is capped, with the
    full count in `findings_total`. IOS XE only."""
    device_name = conn.get("device_name") or conn["host"]
    spare = _parse_spare_ports(args)
    up = set()
    try:
        bad = [n for n in spare if not _SPARE_NAME_RE.match(n)]
        if bad:
            return {"success": False, "host": conn["host"], "device_name": device_name,
                    "error": f"spare_ports has a name that is not an interface name: {bad[0][:60]!r}",
                    "error_type": "InvalidInput"}
        with _session(conn) as m:
            if _detect_platform(m) == "nxos":
                return {"success": False, "host": conn["host"], "device_name": device_name,
                        "error": "existing-config check is not supported on NX-OS",
                        "error_type": "NotSupported"}
            reply = m.get_config(source="running",
                                 filter=("subtree", _spare_config_filter() if spare else _EXISTING_CONFIG_FILTER))
            tree = _etree.fromstring(reply.data_xml.encode())
            if spare:
                up = _spare_oper_up(m, spare)
    except RPCError as e:
        return _rpc_failure(conn, device_name, e)
    except Exception as e:
        return {"success": False, "host": conn["host"], "device_name": device_name,
                "error": str(e), "error_type": type(e).__name__}
    # AAA and TACACS first, so the cap never hides them; then Port-channels, then ports, each in natural order
    aaa, tacacs, interfaces = [], [], []
    for native in tree.iter():
        if _ln(native) == "native":
            aaa += _aaa_findings(native)
            tacacs += _tacacs_findings(native)
            interfaces += _interface_findings(native)
    natural = lambda line: [int(p) if p.isdigit() else p for p in re.split(r"(\d+)", line.split(":")[0])]
    channels = sorted((f for f in interfaces if f.startswith("Port-channel")), key=natural)
    ports = sorted((f for f in interfaces if not f.startswith("Port-channel")), key=natural)
    findings = aaa + tacacs + channels + ports
    result = {"success": True, "host": conn["host"], "device_name": device_name,
              "found": bool(findings), "findings": findings[:_FINDINGS_MAX],
              "findings_total": len(findings)}
    if spare:
        configured = {}
        for native in tree.iter():
            if _ln(native) == "native":
                configured.update(_spare_config_reasons(native))
        in_use = []
        for name in spare:
            reasons = (["oper up"] if name.lower() in up else []) + configured.get(name.lower(), [])
            if reasons:
                in_use.append({"name": name, "reasons": reasons})
        result["spare_in_use"] = in_use
    return result


# --- netconf-refused-lines: read the switch's own log of refused CLI lines over SSH -------------------------------
# NETCONF has no RPC that runs a show command on 17.15/17.18, so this one op opens an SSH session (port 22, same
# login and the same no-host-key-check policy as the NETCONF session) and runs exactly one command. Read-only.

_SSH_PORT = 22
_REFUSED_LINES_CMD = "show logging profile netconf-yang"
_REFUSED_TIMEOUT_DEFAULT = 60
_REFUSED_WINDOW_DEFAULT = 900
_REFUSED_MAX_LINES_DEFAULT = 30
_REFUSED_MAX_LINES_CEILING = 500
_REFUSED_MAX_BYTES = 5 * 1024 * 1024
_REFUSED_LINE_CHARS = 300

# Masking: every line is masked before it is returned (rules ported from the CLI mask reader used on the
# command-template results). A word that introduces a secret masks the token after it.
_SECRET_WORD = re.compile(
    r"(?i)\b(key(?:-string)?|password|secret|community|md5|authentication-key|pre-shared-key|priv|auth|"
    r"encrypted|server-key|key-chain-key|cak|ckn)\b(\s+(?:\d{1,2}\s+)?)"
    r"(?!(?:key(?:-string)?|password|secret|md5|auth|priv|encrypted)\b)(\S+)")
# $8$/$9$ hashes and long base64-like blobs (never names containing "/")
_LONG_TOKEN = re.compile(r"(?<!\S)(\$\d+\$\S+|[A-Za-z0-9+=]{24,})(?!\S)")
# `snmp-server host <ip> [informs|traps] [version 1|2c|3 <level>] [vrf <v>] <community> ...`: the community has no keyword
_SNMP_HOST = re.compile(r"(?i)(snmp-server host \S+(?: (?:informs|traps))?(?: version (?:1|2c|3 \S+))?(?: vrf \S+)?) (\S+)")
# `snmp-server user ... auth sha <pass> priv aes 128 <pass>`: the pass follows the algorithm word
_SNMP_USER_PASS = re.compile(r"(?i)\b(auth|priv)(\s+(?:md5|sha\d*|sha-\d+|des|3des|aes(?:\s+\d+)?)\s+)(?:\d\s+)?(\S+)")
# `ntp authentication-key 1 md5 <key>`: the key follows the algorithm word
_NTP_KEY = re.compile(r"(?i)\b(authentication-key\s+\d+\s+(?:md5|sha1|sha2|hmac-sha\S*|cmac\S*))(\s+)(?:\d\s+)?(\S+)")
# `wpa-psk ascii <pass>`, `psk <pass>`
_PSK = re.compile(r"(?i)\b((?:wpa-)?psk)(\s+(?:(?:ascii|hex|\d)\s+)?)(\S+)")
# IKEv2 `pre-shared-key local|remote [0|6] <key>`
_IKE_PSK = re.compile(r"(?i)\b(pre-shared-key\s+(?:local|remote))(\s+(?:\d\s+)?)(\S+)")


def _mask_cli_line(line: str) -> str:
    line = _SNMP_HOST.sub(lambda m: m.group(1) + " <MASKED>", line)
    line = _SNMP_USER_PASS.sub(lambda m: m.group(1) + m.group(2) + "<MASKED>", line)
    line = _NTP_KEY.sub(lambda m: m.group(1) + m.group(2) + "<MASKED>", line)
    line = _PSK.sub(lambda m: m.group(1) + m.group(2) + "<MASKED>", line)
    line = _IKE_PSK.sub(lambda m: m.group(1) + m.group(2) + "<MASKED>", line)
    line = _SECRET_WORD.sub(lambda m: m.group(1) + m.group(2) + "<MASKED>", line)
    return _LONG_TOKEN.sub("<MASKED-TOKEN>", line)


# Log lines: a time stamp at the start of the line (full `2026/12/10 15:13:29.059422358 ...` as the device prints it,
# or bare `14:03:41.492 ...` with no date), then `cmd: '<the CLI line>' SUCCESS|FAILURE`.
_LOG_TS_FULL = re.compile(r"^\s*(\d{4})[/-](\d{2})[/-](\d{2})[ T](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?")
_LOG_TS_TIME = re.compile(r"^\s*(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(?!\d)")
_LOG_CMD = re.compile(r"\bcmd: '(.*)' (SUCCESS|FAILURE)\b")
_NOT_ACCEPTED = re.compile(r"(?im)^\s*%\s*(invalid input|invalid command|unrecognized command|ambiguous command|incomplete command)")


def _frac(digits):
    return float("0." + digits) if digits else 0.0


def _parse_netconf_log(text: str, window_seconds: int) -> dict:
    """Pick the refused (FAILURE) and applied (SUCCESS) CLI lines from the log text that fall within window_seconds
    of the NEWEST time stamp in it. A log with no date stamps its lines with a time of day only, so a step back of
    more than 12 hours is read as midnight passing. Returns {"failures": [raw cmd, ...] in order, "success_count",
    "entries_seen"}; a line without a time stamp is skipped."""
    cur_date = datetime(2000, 1, 1)
    prev_tod = None
    entries = []  # (absolute seconds, cmd or None, status or None)
    for line in text.splitlines():
        m = _LOG_TS_FULL.match(line)
        if m:
            y, mo, d, hh, mi, ss = (int(x) for x in m.groups()[:6])
            try:
                cur_date = datetime(y, mo, d)
            except ValueError:
                continue
            tod = hh * 3600 + mi * 60 + ss + _frac(m.group(7))
        else:
            m = _LOG_TS_TIME.match(line)
            if not m:
                continue
            hh, mi, ss = (int(x) for x in m.groups()[:3])
            if hh > 23 or mi > 59 or ss > 59:
                continue
            tod = hh * 3600 + mi * 60 + ss + _frac(m.group(4))
            if prev_tod is not None and tod < prev_tod - 43200:
                cur_date += timedelta(days=1)
        prev_tod = tod
        absolute = cur_date.replace(tzinfo=timezone.utc).timestamp() + tod
        c = _LOG_CMD.search(line)
        entries.append((absolute, c.group(1) if c else None, c.group(2) if c else None))
    if not any(e[2] for e in entries):
        return {"failures": [], "success_count": 0, "entries_seen": 0}
    newest = max(e[0] for e in entries)
    start = newest - window_seconds
    failures, success = [], 0
    for absolute, cmd, status in entries:
        if status is None or absolute < start:
            continue
        if status == "FAILURE":
            failures.append(cmd)
        else:
            success += 1
    return {"failures": failures, "success_count": success, "entries_seen": sum(1 for e in entries if e[2])}


class _RefusedReadError(Exception):
    def __init__(self, error_type, message):
        super().__init__(message)
        self.error_type = error_type


def _read_ssh_channel(chan, deadline, max_bytes, done=None, quiet=1.0):
    """Read a paramiko channel until EOF, or (shell) until done(text) is true and the channel has been quiet for
    `quiet` seconds. Bounded by the deadline. Keeps a rolling TAIL of at most max_bytes (the newest log lines are at
    the end). Returns (text, truncated)."""
    chunks, size, truncated, last_data = [], 0, False, time.monotonic()
    chan.settimeout(0.5)
    while True:
        if time.monotonic() > deadline:
            raise _RefusedReadError("Timeout", "timed out waiting for the switch output")
        try:
            data = chan.recv(65536)
        except socket.timeout:
            if done and chunks and time.monotonic() - last_data >= quiet \
                    and done(b"".join(chunks).decode("utf-8", "replace")):
                break
            continue
        if not data:
            break
        chunks.append(data)
        size += len(data)
        last_data = time.monotonic()
        while size > max_bytes:
            truncated = True
            excess = size - max_bytes
            if len(chunks[0]) <= excess:
                size -= len(chunks.pop(0))
            else:
                chunks[0] = chunks[0][excess:]
                size -= excess
    return b"".join(chunks).decode("utf-8", "replace"), truncated


def _shell_run(chan, cmd, prompt, deadline, max_bytes):
    """Send one command on an open shell and read until the text after the command's echo ends with the exact prompt
    (and the channel is quiet). Returns (text after the echo, truncated)."""
    chan.send(cmd + "\n")

    def after_echo(text):
        i = text.rfind(cmd)
        return None if i < 0 else text[text.index("\n", i) + 1:] if "\n" in text[i:] else None

    def done(text):
        tail = after_echo(text)
        return tail is not None and tail.rstrip().endswith(prompt)

    text, truncated = _read_ssh_channel(chan, deadline, max_bytes, done=done, quiet=1.0)
    tail = after_echo(text)
    return (text if tail is None else tail), truncated


def _shell_open(client, deadline, max_bytes):
    """Open an interactive shell, learn the exact prompt from the first prompt line, send `terminal length 0`."""
    chan = client.invoke_shell(width=511, height=1000)
    chan.settimeout(0.5)
    first, _t = _read_ssh_channel(chan, deadline, max_bytes, done=lambda t: t.rstrip()[-1:] in ("#", ">"), quiet=1.0)
    lines = first.rstrip().splitlines()
    prompt = lines[-1].strip() if lines else ""
    if not prompt or prompt[-1] not in "#>":
        raise _RefusedReadError("ReadFailed", "could not learn the switch prompt in the SSH shell")
    chan.send("terminal length 0\n")
    _read_ssh_channel(chan, deadline, max_bytes,
                      done=lambda t: t[t.rfind("terminal length 0") + 17:].rstrip().endswith(prompt)
                      if "terminal length 0" in t else False, quiet=0.3)
    return chan, prompt


def _attempt_read(conn, cmd, channel, deadline, max_bytes):
    """ONE attempt = one FRESH SSH connection, one channel, one command, then close. (IOS XE allows one channel per SSH
    session and may close the session when an exec channel ends, so a connection is never reused.) The connect gets
    the time left of the shared deadline. Returns (text, truncated); raises _RefusedReadError or an SSH/OS error."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise _RefusedReadError("Timeout", "timed out before the switch answered")
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())  # same policy as the NETCONF session (hostkey_verify=False)
    try:
        try:
            client.connect(conn["host"], port=_SSH_PORT, username=conn["user"], password=conn["password"],
                           timeout=remaining, banner_timeout=remaining, auth_timeout=remaining,
                           allow_agent=False, look_for_keys=False)
        except paramiko.AuthenticationException:
            raise _RefusedReadError("AuthenticationFailed", "SSH login was refused (check the user and password)")
        except (socket.timeout, TimeoutError):
            raise _RefusedReadError("Timeout", f"SSH connection to port {_SSH_PORT} timed out")
        except (paramiko.SSHException, OSError) as e:
            raise _RefusedReadError("ConnectionFailed", f"SSH connection to port {_SSH_PORT} failed: {type(e).__name__}")
        if channel == "exec":
            _i, stdout, _e = client.exec_command(cmd, timeout=max(1.0, deadline - time.monotonic()))
            return _read_ssh_channel(stdout.channel, deadline, max_bytes)
        chan, prompt = _shell_open(client, deadline, max_bytes)
        return _shell_run(chan, cmd, prompt, deadline, max_bytes)
    finally:
        try:
            client.close()
        except Exception:
            pass


def _classify_read(text) -> str:
    if not text.strip():
        return "empty"
    if _LOG_CMD.search(text):
        return "lines"
    if _NOT_ACCEPTED.search(text):
        return "invalid-input"
    return "no-lines"


def _ssh_show_log(conn, timeout, window_seconds=_REFUSED_WINDOW_DEFAULT, max_bytes=None, attempts=None):
    """Read the netconf-yang log over SSH. Attempts, each on its own fresh connection and all inside one shared
    `timeout`: exec `... start last <M> minutes` (M = ceil(window/60) + 1), exec plain `show logging profile
    netconf-yang`, then an interactive shell (after `terminal length 0`) for each command whose exec gave nothing or
    errored. Stops at the first attempt that returns command log lines. Nothing else is ever sent. Every attempt is
    appended to `attempts` (command, channel, outcome, bytes, error_type; never any output text).
    Returns {"text", "truncated", "command_used", "channel_used"}. Raises _RefusedReadError."""
    if paramiko is None:
        raise _RefusedReadError("SshUnavailable", "the paramiko library is not installed on the gateway")
    attempts = attempts if attempts is not None else []
    max_bytes = max_bytes or _REFUSED_MAX_BYTES
    minutes = -(-int(window_seconds) // 60) + 1
    commands = [("start-last", f"{_REFUSED_LINES_CMD} start last {minutes} minutes"), ("plain", _REFUSED_LINES_CMD)]
    deadline = time.monotonic() + timeout
    last_error = None
    plan = [(n, c, "exec") for n, c in commands]
    stop = False
    for phase in ("exec", "shell"):
        for name, cmd, channel in plan:
            if stop:
                break
            if channel != phase:
                continue
            rec = {"command": name, "channel": channel, "bytes": 0}
            try:
                text, truncated = _attempt_read(conn, cmd, channel, deadline, max_bytes)
            except _RefusedReadError as e:
                rec.update(outcome="error", error_type=e.error_type)
                attempts.append(rec)
                if e.error_type in ("AuthenticationFailed", "Timeout"):
                    raise
                last_error, stop = e, True  # cannot connect: more connections will not help
                continue
            except (paramiko.SSHException, OSError, EOFError) as e:
                rec.update(outcome="error", error_type=type(e).__name__)
                attempts.append(rec)
                last_error = _RefusedReadError("ReadFailed", f"could not run the show command over SSH: {type(e).__name__}")
                continue
            rec["outcome"] = _classify_read(text)
            rec["bytes"] = len(text.encode("utf-8", "replace"))
            attempts.append(rec)
            if rec["outcome"] == "lines":
                return {"text": text, "truncated": truncated, "command_used": name, "channel_used": channel}
        if phase == "exec":
            # shell only for the commands whose exec gave nothing or errored (an answered "no lines" or
            # "invalid input" is a real answer, not retried)
            failed = {a["command"] for a in attempts if a["outcome"] in ("empty", "error") and a["channel"] == "exec"}
            plan = [(n, c, "shell") for n, c in commands if n in failed]
    outcomes = {a["outcome"] for a in attempts}
    if "no-lines" in outcomes:
        raise _RefusedReadError("NoLogLines", "the switch returned no netconf-yang command log lines")
    if "invalid-input" in outcomes:
        raise _RefusedReadError("NotSupported", "the switch did not accept the show command (not IOS XE?)")
    if last_error:
        raise last_error
    raise _RefusedReadError("NoLogLines", "the switch returned no netconf-yang command log lines")


def _refused_lines_failure(conn, device_name, window, error_type, error, attempts=None):
    error = str(error)
    if conn.get("password"):
        error = error.replace(conn["password"], "<MASKED>")
    return {"success": True, "host": conn["host"], "device_name": device_name, "read_ok": False,
            "refused_lines": [], "refused_lines_count": 0, "shown_count": 0, "success_lines_count": 0,
            "window_seconds": window, "error": error[:300], "error_type": error_type,
            "attempts": list(attempts or [])}


def _positive_or(value, default, ceiling=None):
    try:
        n = int(value)
    except (TypeError, ValueError):
        return default
    if n <= 0:
        return default
    return min(n, ceiling) if ceiling else n


def refused_lines(conn, args) -> dict:
    """Read-only. Which CLI lines did the switch refuse in its most recent NETCONF commit? Reads
    `show logging profile netconf-yang` (bounded with `start last <M> minutes` first) over SSH, keeps the FAILURE lines within `window_seconds` of the newest log
    time stamp, masks them and returns them (at most `max_lines`). A failed read returns read_ok=false with a short
    reason, never an exception and never a secret. IOS XE only."""
    device_name = conn.get("device_name") or conn["host"]
    timeout = _positive_or(getattr(args, "timeout", None), _REFUSED_TIMEOUT_DEFAULT)
    window = _positive_or(getattr(args, "window_seconds", None), _REFUSED_WINDOW_DEFAULT)
    max_lines = _positive_or(getattr(args, "max_lines", None), _REFUSED_MAX_LINES_DEFAULT, _REFUSED_MAX_LINES_CEILING)
    attempts = []
    try:
        got = _ssh_show_log(conn, timeout, window, attempts=attempts)
        text = got["text"]
        if got["truncated"] and "\n" in text:
            text = text.split("\n", 1)[1]  # the first line of a rolling tail may be cut in half
        parsed = _parse_netconf_log(text, window)
        if not parsed["entries_seen"]:
            raise _RefusedReadError("NoLogLines", "the switch returned no netconf-yang command log lines")
    except _RefusedReadError as e:
        return _refused_lines_failure(conn, device_name, window, e.error_type, e, attempts)
    except Exception as e:
        return _refused_lines_failure(conn, device_name, window, type(e).__name__,
                                      f"unexpected error while reading the log ({type(e).__name__})", attempts)
    masked, seen = [], set()
    for raw in parsed["failures"]:
        line = _mask_cli_line(raw.strip())[:_REFUSED_LINE_CHARS]
        if line not in seen:
            seen.add(line)
            masked.append(line)
    result = {"success": True, "host": conn["host"], "device_name": device_name, "read_ok": True,
              "refused_lines": masked[:max_lines], "refused_lines_count": len(masked),
              "shown_count": min(len(masked), max_lines), "success_lines_count": parsed["success_count"],
              "window_seconds": window, "command_used": got["command_used"], "channel_used": got["channel_used"],
              "attempts": attempts}
    if got["truncated"]:
        result["output_truncated"] = True
    return result


_DISPATCH = {
    "netconf-is-alive": is_alive,
    "netconf-get-config": get_config,
    "netconf-preview-config": preview_config,
    "netconf-send-config-xml": send_config_xml,
    # Gateways imported before this version still send the old op name.
    "netconf-send-command": send_config_xml,
    "netconf-save-config": save_config,
    "netconf-existing-config-check": existing_config_check,
    "netconf-confirm-commit": confirm_commit,
    "netconf-cancel-commit": cancel_commit,
    "netconf-send-cli-lines": send_cli_lines,
    "netconf-refused-lines": refused_lines,
}


_PAYLOAD_OPS = ("netconf-preview-config", "netconf-send-config-xml", "netconf-send-command")


def _read_stdin_inventory():
    if sys.stdin.isatty():
        return None
    raw = sys.stdin.read()
    if not raw or not raw.strip():
        return None
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict) or "inventory_nodes" not in data:
        return None
    nodes = data.get("inventory_nodes") or []
    return nodes[0] if nodes else None


def _resolve_connection(args, node):
    attrs = (node or {}).get("attributes", {}) or {}

    def pick(cli_val, *attr_paths, default=None):
        if cli_val is not None:
            return cli_val
        for path in attr_paths:
            cursor = attrs
            for k in path:
                if not isinstance(cursor, dict):
                    cursor = None
                    break
                cursor = cursor.get(k)
            if cursor is not None:
                return cursor
        return default

    host = pick(args.host, ("itential_host",))
    user = pick(args.user, ("itential_user",))
    password = pick(args.password, ("itential_password",))
    port = pick(args.port, ("itential_driver_options", "netconf", "port"), default=830)
    timeout = pick(args.timeout, ("itential_driver_options", "netconf", "timeout"), default=90)
    lock_timeout = pick(args.lock_timeout, ("itential_driver_options", "netconf", "lock_timeout"), default=30)
    lock_poll_interval = pick(args.lock_poll_interval, ("itential_driver_options", "netconf", "lock_poll_interval"), default=2.0)

    missing = [name for name, val in [("host", host), ("user", user), ("password", password)] if not val]
    if missing:
        raise SystemExit(
            f"missing required connection field(s): {', '.join(missing)} "
            f"(provide via --{missing[0]} or inventory attribute itential_{missing[0]})"
        )

    return {
        "host": host,
        "port": int(port),
        "user": user,
        "password": password,
        "timeout": int(timeout),
        "lock_timeout": int(lock_timeout),
        "lock_poll_interval": float(lock_poll_interval),
        "device_name": (node or {}).get("name") or host,
    }


def _optional_int(value):
    """argparse type= for int flags that may arrive as '' — IAG5 forwards every
    decorator-declared key as a CLI flag even when the caller didn't set it,
    using '' as the unset sentinel. Plain type=int crashes on that; treat '' as
    unset so downstream default logic (_resolve_connection) applies."""
    if value is None or value == "":
        return None
    return int(value)


def _optional_float(value):
    if value is None or value == "":
        return None
    return float(value)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Cisco IOS XE NETCONF operations for IAG5")
    parser.add_argument("--op", default=os.environ.get("NETCONF_OP"),
                        choices=list(_DISPATCH.keys()),
                        help="Operation to perform. Defaults to NETCONF_OP env var.")
    parser.add_argument("--host", default=None)
    parser.add_argument("--port", type=_optional_int, default=None)
    parser.add_argument("--user", default=None)
    parser.add_argument("--password", default=None)
    parser.add_argument("--timeout", type=_optional_int, default=None)
    parser.add_argument("--lock_timeout", "--lock-timeout", dest="lock_timeout", type=_optional_int, default=None)
    parser.add_argument("--lock-poll-interval", type=_optional_float, default=None, dest="lock_poll_interval")
    parser.add_argument("--diff", nargs="?", const=True, default=None,
                        help="Default true. netconf-preview-config only — include a unified diff "
                             "(running vs candidate) in the result.")
    parser.add_argument("--force_discard", "--force-discard", dest="force_discard", nargs="?",
                        const=True, default=None,
                        help="Default false. netconf-preview-config only — if the candidate "
                             "datastore is dirty (differs from running), discard it and proceed "
                             "instead of returning error_type=DirtyCandidate.")
    parser.add_argument("--expect_running_hash", "--expect-running-hash", dest="expect_running_hash", default=None,
                        help="netconf-send-config-xml only — optional drift guard. If set, running "
                             "config is re-fingerprinted before applying; a mismatch returns "
                             "error_type=ConfigDrift instead of applying.")
    parser.add_argument("--config_xml", "--config-xml", dest="config_xml", default=None,
                        help="A complete, pre-built NETCONF <config> XML payload — pushed as-is via "
                             "edit-config. Required for netconf-preview-config and "
                             "netconf-send-config-xml.")
    parser.add_argument("--config_xml_parts", "--config-xml-parts", dest="config_xml_parts", default=None,
                        help="Optional. Number of pieces (1..40) config_xml was split into, because one "
                             "command-line argument cannot exceed 128 KiB. The pieces are config_xml, "
                             "config_xml_part_2 ... config_xml_part_N, joined in order.")
    for _n in range(2, MAX_CONFIG_XML_PARTS + 1):
        parser.add_argument(f"--config_xml_part_{_n}", f"--config-xml-part-{_n}", dest=f"config_xml_part_{_n}",
                            default=None, help=argparse.SUPPRESS)
    parser.add_argument("--payload_check_only", "--payload-check-only", dest="payload_check_only", nargs="?",
                        const=True, default=None,
                        help="Default false. Assemble and check config_xml, report its size, then stop "
                             "without connecting to the device.")
    parser.add_argument("--confirm_timeout", "--confirm-timeout", dest="confirm_timeout",
                        type=_optional_int, default=None,
                        help="netconf-send-config-xml only — seconds. If set, the commit is a persistent "
                             "confirmed commit: the device rolls the change back on its own unless "
                             "netconf-confirm-commit is called with the returned persist_id in time. "
                             "Unset = plain commit.")
    parser.add_argument("--refusal_check_seconds", "--refusal-check-seconds", dest="refusal_check_seconds",
                        type=_optional_int, default=None,
                        help="netconf-send-config-xml only — optional, seconds (default 150, 0 = skip). "
                             "When the device refuses the commit, poll running config this long to see "
                             "whether the failed undo left it partly changed (half_applied).")
    parser.add_argument("--persist_id", "--persist-id", dest="persist_id", default=None,
                        help="netconf-confirm-commit / netconf-cancel-commit — the persist_id "
                             "returned by the netconf-send-config-xml call that started the confirmed commit.")
    parser.add_argument("--check_tacacs", "--check-tacacs", dest="check_tacacs", nargs="?", const=True,
                        default=None,
                        help="Default false. netconf-is-alive only — also read the TACACS server counters "
                             "and add a tacacs result (answered, servers, reason).")
    parser.add_argument("--spare_ports", "--spare-ports", dest="spare_ports", default=None,
                        help="netconf-existing-config-check only — comma-separated interface names; adds "
                             "spare_in_use (which of them are oper-up or carry config).")
    parser.add_argument("--cli_lines", "--cli-lines", dest="cli_lines", default=None,
                        help="netconf-send-cli-lines only — one or more allow-listed CLI lines separated by "
                             "newlines (spanning-tree vlan <list> priority <n>, or its 'no ... priority' undo).")
    parser.add_argument("--window_seconds", "--window-seconds", dest="window_seconds", type=_optional_int,
                        default=None, help="netconf-refused-lines only — seconds back from the newest log "
                                           "line to look for refused lines (default 900).")
    parser.add_argument("--max_lines", "--max-lines", dest="max_lines", type=_optional_int, default=None,
                        help="netconf-refused-lines only — most refused lines to return (default 30).")
    parser.add_argument("--source", "--datastore", dest="source", default=None)
    parser.add_argument("--filter", default=None)
    return parser


def _normalize_args(args):
    for attr in ("source", "filter", "host", "user", "password", "config_xml", "expect_running_hash",
                 "persist_id", "config_xml_parts", "cli_lines",
                 *(f"config_xml_part_{n}" for n in range(2, MAX_CONFIG_XML_PARTS + 1))):
        if getattr(args, attr, None) == "":
            setattr(args, attr, None)

    if getattr(args, "confirm_timeout", None) is not None and args.confirm_timeout <= 0:
        raise SystemExit(f"--confirm_timeout must be a positive number of seconds, got {args.confirm_timeout}")

    val = getattr(args, "force_discard", None)
    if val is None or val == "":
        args.force_discard = False
    elif isinstance(val, str):
        args.force_discard = val.lower() in ("true", "1", "yes")

    val = getattr(args, "payload_check_only", None)
    if val is None or val == "":
        args.payload_check_only = False
    elif isinstance(val, str):
        args.payload_check_only = val.lower() in ("true", "1", "yes")

    # diff defaults to True (netconf-preview-config includes the unified diff
    # unless explicitly turned off) — opposite polarity from force_discard,
    # kept as its own block rather than folded into that one.
    val = getattr(args, "diff", None)
    if val is None or val == "":
        args.diff = True
    elif isinstance(val, str):
        args.diff = val.lower() in ("true", "1", "yes")

    if args.source is None:
        args.source = "running"
    if args.source not in ("running", "candidate"):
        raise SystemExit(f"--source must be 'running' or 'candidate', got {args.source!r}")


def _format_for_humans(result, op):
    if op == "netconf-get-config":
        if not result.get("success"):
            return f"ERROR: {result.get('error', 'config retrieval failed')}"
        return result.get("config", "")

    return json.dumps(result, indent=2, default=str)


def main() -> int:
    args = build_parser().parse_args()
    if not args.op:
        raise SystemExit("--op flag or NETCONF_OP env var must be set")
    _normalize_args(args)
    node = _read_stdin_inventory()
    try:
        conn = _resolve_connection(args, node)
    except SystemExit:
        # payload_check_only never opens a session, so it needs no device credentials: a call without an inventory
        # node still answers. Every other call keeps failing on missing connection fields.
        if not (args.payload_check_only and args.op in _PAYLOAD_OPS):
            raise
        conn = {"host": args.host or "(no device)", "port": 830, "user": None, "password": None, "timeout": 90,
                "lock_timeout": 30, "lock_poll_interval": 2.0, "device_name": args.host or "(payload check only)"}
    result = _DISPATCH[args.op](conn, args)
    formatted = _format_for_humans(result, args.op)
    print(formatted)
    if not result.get("success"):
        print(formatted, file=sys.stderr)
    return 0 if result.get("success") else 1


if __name__ == "__main__":
    sys.exit(main())
