#!/usr/bin/env python3
"""Offline unit tests for main.py's pure/logic functions — no device needed.

Covers: text normalization/hashing (idempotency, blank-line insensitivity),
capability parsing (including the substring false-positive the old code was
vulnerable to), the XML-diff fallback producing an empty diff for a no-op
change, and preview_mode selection choosing "xml-diff" on an unsupported
render RPC rather than failing.
"""

import json
import sys
import unittest
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import lxml.etree as etree
from ncclient.operations.rpc import RPCError

import main

_NETCONF_NS = "urn:ietf:params:xml:ns:netconf:base:1.0"


def _make_rpc_error(tag="unknown-element"):
    """Build a real RPCError (not a mock) so getattr(e, 'tag', ...) — the
    same code path main.py relies on — actually works in tests."""
    root = etree.Element(f"{{{_NETCONF_NS}}}rpc-error")
    tag_el = etree.SubElement(root, f"{{{_NETCONF_NS}}}error-tag")
    tag_el.text = tag
    return RPCError(root)


class NormalizeAndHashTests(unittest.TestCase):
    def test_normalize_drops_blank_lines_and_trailing_whitespace(self):
        text = "interface Gi1  \n\n description test\n\n\n"
        self.assertEqual(main._normalize_text(text), "interface Gi1\n description test")

    def test_normalize_idempotent(self):
        text = "a\nb  \n\nc\n"
        once = main._normalize_text(text)
        twice = main._normalize_text(once)
        self.assertEqual(once, twice)

    def test_hash_identical_for_configs_differing_only_in_blank_lines(self):
        a = "interface Gi1\ndescription test\n"
        b = "interface Gi1\n\n\ndescription test\n\n"
        self.assertEqual(main._text_hash(a), main._text_hash(b))

    def test_hash_differs_for_real_content_change(self):
        a = "interface Gi1\ndescription test\n"
        b = "interface Gi1\ndescription other\n"
        self.assertNotEqual(main._text_hash(a), main._text_hash(b))

    def test_diff_lines_preserves_blank_lines(self):
        text = "a\n\nb\n"
        self.assertEqual(main._diff_lines(text), ["a", "", "b"])


class CapabilityParsingTests(unittest.TestCase):
    def _manager(self, capabilities):
        m = MagicMock()
        m.server_capabilities = capabilities
        return m

    def test_has_candidate_true(self):
        m = self._manager(["urn:ietf:params:netconf:capability:candidate:1.0"])
        self.assertTrue(main._has_candidate(m))

    def test_has_candidate_false_when_absent(self):
        m = self._manager(["urn:ietf:params:netconf:capability:writable-running:1.0"])
        self.assertFalse(main._has_candidate(m))

    def test_has_candidate_does_not_substring_false_positive(self):
        # A capability URI that merely *contains* ":candidate" as a substring
        # (not as the actual base capability) must not match. The old
        # implementation did `":candidate" in str(m.server_capabilities)`,
        # which this would have incorrectly matched.
        m = self._manager([
            "urn:cisco:params:netconf:capability:pre-candidate-extension:1.0",
        ])
        self.assertFalse(main._has_candidate(m))

    def test_has_validate_true_for_either_version(self):
        m10 = self._manager(["urn:ietf:params:netconf:capability:validate:1.0"])
        m11 = self._manager(["urn:ietf:params:netconf:capability:validate:1.1"])
        self.assertTrue(main._has_validate(m10))
        self.assertTrue(main._has_validate(m11))

    def test_has_validate_false_when_absent(self):
        m = self._manager(["urn:ietf:params:netconf:capability:candidate:1.0"])
        self.assertFalse(main._has_validate(m))


class PreviewRenderTests(unittest.TestCase):
    def test_device_rendered_mode_when_render_rpc_available(self):
        m = MagicMock()
        m.dispatch.side_effect = [
            self._fake_reply("running config text\n"),
            self._fake_reply("candidate config text\n"),
        ]
        result = main._preview_render(m, "<running/>", "<candidate/>")
        self.assertEqual(result["preview_mode"], "device-rendered")
        self.assertTrue(result["has_changes"])
        self.assertIn("running config text", result["running_config"])

    def test_xml_diff_fallback_on_unsupported_render_rpc(self):
        m = MagicMock()
        m.dispatch.side_effect = _make_rpc_error()
        result = main._preview_render(m, "<running/>", "<candidate/>")
        self.assertEqual(result["preview_mode"], "xml-diff")
        self.assertTrue(result["has_changes"])
        self.assertEqual(result["running_config"], "<running/>")

    def test_xml_diff_no_op_change_produces_empty_diff(self):
        m = MagicMock()
        m.dispatch.side_effect = _make_rpc_error()
        same_xml = "<config><a>1</a></config>"
        result = main._preview_render(m, same_xml, same_xml)
        self.assertEqual(result["preview_mode"], "xml-diff")
        self.assertEqual(result["diff"], "")
        self.assertFalse(result["has_changes"])

    def test_xml_diff_real_change_produces_nonempty_diff(self):
        m = MagicMock()
        m.dispatch.side_effect = _make_rpc_error()
        result = main._preview_render(m, "<config><a>1</a></config>", "<config><a>2</a></config>")
        self.assertEqual(result["preview_mode"], "xml-diff")
        self.assertTrue(result["has_changes"])
        self.assertNotEqual(result["diff"], "")

    def test_candidate_xml_reader_is_not_called_when_the_device_renders(self):
        m = MagicMock()
        m.dispatch.side_effect = [
            self._fake_reply("running config text\n"),
            self._fake_reply("candidate config text\n"),
        ]
        reader = MagicMock(return_value="<candidate/>")
        result = main._preview_render(m, "<running/>", reader)
        self.assertEqual(result["preview_mode"], "device-rendered")
        reader.assert_not_called()

    def test_candidate_xml_reader_is_called_once_by_the_xml_diff_fallback(self):
        m = MagicMock()
        m.dispatch.side_effect = _make_rpc_error()
        reader = MagicMock(return_value="<config><a>2</a></config>")
        result = main._preview_render(m, "<config><a>1</a></config>", reader)
        reader.assert_called_once_with()
        self.assertEqual(result["preview_mode"], "xml-diff")
        self.assertEqual(result["candidate_config"], "<config><a>2</a></config>")
        self.assertTrue(result["has_changes"])

    @staticmethod
    def _fake_reply(cli_text):
        reply = MagicMock()
        reply.xml = (
            '<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">'
            f"<result>{cli_text}</result>"
            "</rpc-reply>"
        )
        return reply


class SideBySideRowsTests(unittest.TestCase):
    """_side_by_side_rows: the diff as plain data (old left, new right) for the approval screen."""

    @staticmethod
    def _lines(n):
        return [f"line{i}" for i in range(n)]

    def test_identical_text_has_no_rows(self):
        rows, stats = main._side_by_side_rows("a\nb\nc", "a\nb\nc")
        self.assertEqual(rows, [])
        self.assertEqual(stats, {"added": 0, "removed": 0, "truncated": False})

    def test_one_change_keeps_three_lines_of_context_and_gaps_elsewhere(self):
        old = self._lines(20)
        new = list(old)
        new[10] = "CHANGED"
        rows, stats = main._side_by_side_rows("\n".join(old), "\n".join(new))
        self.assertEqual([r["kind"] for r in rows],
                         ["gap", "same", "same", "same", "change", "same", "same", "same", "gap"])
        self.assertEqual(rows[0]["hidden"], 7)
        self.assertEqual(rows[-1]["hidden"], 6)
        change = rows[4]
        self.assertEqual((change["old_no"], change["old"], change["old_mark"]), (11, "line10", "del"))
        self.assertEqual((change["new_no"], change["new"], change["new_mark"]), (11, "CHANGED", "add"))
        self.assertEqual((rows[1]["old_no"], rows[1]["new_no"]), (8, 8))
        self.assertEqual(stats, {"added": 1, "removed": 1, "truncated": False})

    def test_added_lines_sit_opposite_an_empty_old_side(self):
        rows, stats = main._side_by_side_rows("a\nb", "a\nX\nY\nb")
        added = [r for r in rows if r["kind"] == "change"]
        self.assertEqual([r["new"] for r in added], ["X", "Y"])
        for r in added:
            self.assertIsNone(r["old_no"])
            self.assertEqual((r["old"], r["old_mark"], r["new_mark"]), ("", "", "add"))
        self.assertEqual((added[0]["new_no"], added[1]["new_no"]), (2, 3))
        self.assertEqual(stats["added"], 2)
        self.assertEqual(stats["removed"], 0)

    def test_removed_lines_sit_opposite_an_empty_new_side(self):
        rows, stats = main._side_by_side_rows("a\nX\nb", "a\nb")
        removed = [r for r in rows if r["kind"] == "change"]
        self.assertEqual(len(removed), 1)
        self.assertEqual((removed[0]["old_no"], removed[0]["old"], removed[0]["old_mark"]), (2, "X", "del"))
        self.assertIsNone(removed[0]["new_no"])
        self.assertEqual(removed[0]["new_mark"], "")
        self.assertEqual((stats["added"], stats["removed"]), (0, 1))

    def test_replaced_block_is_paired_and_the_shorter_side_is_padded(self):
        rows, _ = main._side_by_side_rows("a\nb\nc\nd", "a\nX\nd")
        changes = [r for r in rows if r["kind"] == "change"]
        self.assertEqual([(r["old"], r["new"]) for r in changes], [("b", "X"), ("c", "")])
        self.assertEqual(changes[1]["new_mark"], "")
        self.assertIsNone(changes[1]["new_no"])

    def test_text_is_returned_raw_not_html_escaped(self):
        rows, _ = main._side_by_side_rows("a", "a\n<b>&amp;</b>")
        self.assertEqual([r["new"] for r in rows if r["kind"] == "change"], ["<b>&amp;</b>"])

    def test_trailing_whitespace_is_ignored_but_blank_lines_are_kept(self):
        rows, _ = main._side_by_side_rows("a  \n\nb", "a\n\nb\nc")
        self.assertEqual([r["new"] for r in rows if r["kind"] == "change"], ["c"])
        self.assertIn("", [r["old"] for r in rows if r["kind"] == "same"])

    def test_row_cap_truncates_and_says_so(self):
        old = self._lines(40)
        new = [f"changed{i}" for i in range(40)]
        rows, stats = main._side_by_side_rows("\n".join(old), "\n".join(new), max_rows=10)
        self.assertEqual(len(rows), 11)
        self.assertEqual(rows[-1], {"kind": "gap", "hidden": 30})
        self.assertTrue(stats["truncated"])

    def test_first_build_against_an_empty_config_is_all_additions(self):
        rows, stats = main._side_by_side_rows("", "hostname x\nntp server 1.2.3.4")
        self.assertEqual([r["kind"] for r in rows], ["change", "change"])
        self.assertEqual((stats["added"], stats["removed"]), (2, 0))


class ParallelRenderTests(unittest.TestCase):
    """The running-config render overlaps the staging work in a second session."""

    @staticmethod
    def _background(result="running text\n", error=None, exc=None, seconds=1.5):
        thread = MagicMock()
        return thread, {"result": result, "error": error, "exc": exc, "seconds": seconds}

    def test_uses_the_background_running_render_and_renders_only_candidate_here(self):
        m = MagicMock()
        m.dispatch.side_effect = [PreviewRenderTests._fake_reply("candidate text\n")]
        thread, box = self._background()
        result = main._preview_render(m, "<running/>", "<candidate/>", (thread, box))
        thread.join.assert_called_once()
        self.assertEqual(m.dispatch.call_count, 1)
        self.assertEqual(result["preview_mode"], "device-rendered")
        self.assertIn("running text", result["running_config"])
        self.assertIn("candidate text", result["candidate_config"])
        self.assertTrue(result["timings"]["parallel"])
        self.assertEqual(result["timings"]["running_render_s"], 1.5)
        self.assertIn("candidate_render_s", result["timings"])
        self.assertTrue(result["diff_rows"])

    def test_falls_back_to_rendering_running_here_when_the_second_session_failed(self):
        m = MagicMock()
        m.dispatch.side_effect = [PreviewRenderTests._fake_reply("candidate text\n"),
                                  PreviewRenderTests._fake_reply("running text\n")]
        thread, box = self._background(result=None, exc=RuntimeError("too many sessions"), seconds=0.1)
        result = main._preview_render(m, "<running/>", "<candidate/>", (thread, box))
        self.assertEqual(m.dispatch.call_count, 2)
        self.assertEqual(result["preview_mode"], "device-rendered")
        self.assertIn("running text", result["running_config"])
        self.assertFalse(result["timings"]["parallel"])

    def test_unsupported_render_rpc_still_ends_in_the_xml_diff(self):
        m = MagicMock()
        m.dispatch.side_effect = _make_rpc_error()
        thread, box = self._background(result=None, error="get-modelled-config-clis RPC not supported")
        result = main._preview_render(m, "<config><a>1</a></config>", "<config><a>2</a></config>", (thread, box))
        self.assertEqual(result["preview_mode"], "xml-diff")
        self.assertTrue(result["has_changes"])
        self.assertTrue(result["diff_rows"])

    def test_without_background_the_two_renders_run_one_after_the_other(self):
        m = MagicMock()
        m.dispatch.side_effect = [PreviewRenderTests._fake_reply("running text\n"),
                                  PreviewRenderTests._fake_reply("candidate text\n")]
        result = main._preview_render(m, "<running/>", "<candidate/>")
        self.assertFalse(result["timings"]["parallel"])
        self.assertIn("running text", result["running_config"])

    def test_background_render_uses_its_own_session_and_returns_the_text(self):
        m2 = MagicMock()
        m2.dispatch.return_value = PreviewRenderTests._fake_reply("running text\n")
        session = MagicMock()
        session.__enter__.return_value = m2
        conn = {"host": "192.0.2.1"}
        with patch.object(main, "_session", return_value=session) as opened:
            thread, box = main._start_background_render(conn, "running")
            thread.join(5)
        opened.assert_called_once_with(conn)
        self.assertIsNone(box["exc"])
        self.assertIn("running text", box["result"])
        self.assertIsNotNone(box["seconds"])
        self.assertTrue(thread.daemon)

    def test_background_render_reports_a_failed_session_instead_of_raising(self):
        with patch.object(main, "_session", side_effect=RuntimeError("no session")):
            thread, box = main._start_background_render({"host": "192.0.2.1"}, "running")
            thread.join(5)
        self.assertIsInstance(box["exc"], RuntimeError)
        self.assertIsNone(box["result"])


class PreviewConfigFlowTests(unittest.TestCase):
    """preview_config end to end with a mocked manager: ordering and result shape."""

    def _run(self, diff=True, render_supported=True, reads=None, lock=None, force_discard=False,
             edit_error=None, version="17.15.4", validate_error=None, candidate_render="hostname a\ndescription new\n",
             caps=None):
        """version: what the mocked version read returns (an Exception instance makes the read fail); the
        default is on the allow-listed train, so the fast flow runs. reads: values for the mocked
        _get_config_xml; the default answers by source (running "<a>1</a>"; candidate "<a>1</a>" before the
        edit and "<a>2</a>" after it). lock: side_effect for _acquire_candidate_lock."""
        m = MagicMock()
        m.server_capabilities = caps if caps is not None else [
            "urn:ietf:params:netconf:capability:candidate:1.0", IOSXE_CAP,
            "urn:ietf:params:netconf:capability:validate:1.1"]
        if edit_error is not None:
            m.edit_config.side_effect = edit_error
        if validate_error is not None:
            m.validate.side_effect = validate_error
        order = MagicMock()
        thread = MagicMock()
        if render_supported:
            m.dispatch.side_effect = [PreviewRenderTests._fake_reply(candidate_render)]
            box = {"result": "hostname a\ndescription old\n", "error": None, "exc": None, "seconds": 2.0}
        else:
            m.dispatch.side_effect = _make_rpc_error()
            box = {"result": None, "error": "get-modelled-config-clis RPC not supported", "exc": None,
                   "seconds": 0.1}
        session = MagicMock()
        session.__enter__.return_value = m
        order.start.return_value = (thread, box)
        order.lock.return_value = 0.0
        if lock is not None:
            order.lock.side_effect = lock
        if reads is not None:
            order.read.side_effect = reads
        else:
            def read(mm, source, *a):
                if source == "running":
                    return "<a>1</a>"
                return "<a>2</a>" if m.edit_config.called else "<a>1</a>"
            order.read.side_effect = read
        conn = {"host": "192.0.2.1", "lock_timeout": 1, "lock_poll_interval": 0.1}
        args = MagicMock(config_xml="<config/>", force_discard=force_discard, diff=diff)
        version_read = MagicMock(side_effect=version if isinstance(version, Exception) else None,
                                 return_value=version)
        with patch.object(main, "_session", return_value=session), \
             patch.object(main, "_start_background_render", order.start), \
             patch.object(main, "_acquire_candidate_lock", order.lock), \
             patch.object(main, "_read_version", version_read), \
             patch.object(main, "_get_config_xml", order.read):
            result = main.preview_config(conn, args)
        return result, order, m

    def test_background_render_starts_before_the_candidate_lock(self):
        result, order, _ = self._run()
        self.assertTrue(result["success"])
        names = [c[0] for c in order.mock_calls if c[0] in ("start", "lock")]
        self.assertEqual(names, ["start", "lock"])
        order.start.assert_called_once_with({"host": "192.0.2.1", "lock_timeout": 1, "lock_poll_interval": 0.1},
                                            "running")

    def test_lock_ok_skips_both_pre_edit_xml_reads(self):
        # CHANGED on purpose (was: background render starts before the two slow XML reads): a granted lock
        # proves the candidate is clean (RFC 6241 section 7.5), so there are no pre-edit reads at all.
        result, order, m = self._run()
        self.assertTrue(result["success"], result)
        names = [c[0] for c in order.mock_calls if c[0] in ("start", "read", "lock")]
        self.assertEqual(names, ["start", "lock"])
        self.assertEqual(order.read.call_count, 0)
        self.assertEqual(result["preview_mode"], "device-rendered")

    def test_lock_ok_running_hash_is_the_cli_hash_of_the_running_render(self):
        result, order, _ = self._run()
        self.assertEqual(result["running_hash"], main._cli_hash("hostname a\ndescription old\n"))
        self.assertTrue(result["running_hash"].startswith("cli-sha256:"))
        self.assertEqual(order.read.call_count, 0)

    def test_device_rendered_mode_never_reads_any_xml(self):
        # CHANGED on purpose (was: reads running + candidate before the edit): now no XML read at all.
        result, order, _ = self._run()
        self.assertEqual(result["preview_mode"], "device-rendered")
        self.assertEqual(order.read.call_args_list, [])
        self.assertNotIn("get_candidate_xml_after_edit", result["timings"]["steps"])
        self.assertNotIn("get_running_xml_after_edit", result["timings"]["steps"])

    def test_xml_diff_fallback_reads_xml_only_after_the_edit_and_hashes_the_xml(self):
        # CHANGED on purpose (was: running, candidate, candidate): the pre-edit reads are gone.
        result, order, m = self._run(render_supported=False)
        self.assertTrue(result["success"])
        self.assertEqual(result["preview_mode"], "xml-diff")
        self.assertEqual([c.args[1] for c in order.read.call_args_list], ["running", "candidate"])
        self.assertIn("get_running_xml_after_edit", result["timings"]["steps"])
        self.assertIn("get_candidate_xml_after_edit", result["timings"]["steps"])
        self.assertEqual(result["running_hash"], main._text_hash("<a>1</a>"))
        self.assertFalse(result["running_hash"].startswith("cli-sha256:"))
        self.assertTrue(result["has_changes"])
        self.assertTrue(result["diff_rows"])
        m.discard_changes.assert_called()
        m.unlock.assert_called_once_with(target="candidate")

    def test_lock_refused_and_dirty_returns_the_dirty_candidate_result(self):
        result, order, m = self._run(lock=_make_rpc_error("operation-failed"), reads=["<a>1</a>", "<a>9</a>"])
        self.assertFalse(result["success"])
        self.assertEqual(result["error_type"], "DirtyCandidate")
        self.assertIn("-<a>1</a>", result["dirty_diff"])
        self.assertIn("+<a>9</a>", result["dirty_diff"])
        self.assertFalse(result["committed"])
        self.assertNotIn("lock_wait_seconds", result)
        self.assertEqual([c.args[1] for c in order.read.call_args_list], ["running", "candidate"])
        m.discard_changes.assert_not_called()
        m.edit_config.assert_not_called()

    def test_lock_refused_dirty_with_force_discard_discards_relocks_and_continues(self):
        result, order, m = self._run(lock=[_make_rpc_error("operation-failed"), 0.5],
                                     reads=["<a>1</a>", "<a>9</a>"], force_discard=True)
        self.assertTrue(result["success"], result)
        self.assertEqual(order.lock.call_count, 2)
        names = [c[0] for c in m.mock_calls if c[0] in ("discard_changes", "edit_config", "unlock")]
        self.assertEqual(names[:2], ["discard_changes", "edit_config"])
        self.assertEqual(result["lock_wait_seconds"], 0.5)
        self.assertEqual(result["preview_mode"], "device-rendered")
        self.assertTrue(result["running_hash"].startswith("cli-sha256:"))
        m.unlock.assert_called_once_with(target="candidate")
        self.assertFalse(result["committed"])

    def test_force_discard_but_relock_fails_returns_candidate_locked_and_edits_nothing(self):
        result, _, m = self._run(lock=[_make_rpc_error("operation-failed"), _make_rpc_error("lock-denied")],
                                 reads=["<a>1</a>", "<a>9</a>"], force_discard=True)
        self.assertEqual(result["error_type"], "CandidateLocked")
        m.edit_config.assert_not_called()

    def test_lock_refused_and_clean_returns_candidate_locked(self):
        result, order, m = self._run(lock=_make_rpc_error("operation-failed"), reads=["<a>1</a>", "<a>1</a>"])
        self.assertFalse(result["success"])
        self.assertEqual(result["error_type"], "CandidateLocked")
        self.assertEqual(result["rpc_tag"], "operation-failed")
        self.assertIn("lock_wait_seconds", result)
        self.assertFalse(result["committed"])
        m.edit_config.assert_not_called()
        m.discard_changes.assert_not_called()

    def test_lock_denied_returns_candidate_locked_without_any_read(self):
        result, order, m = self._run(lock=_make_rpc_error("lock-denied"))
        self.assertEqual(result["error_type"], "CandidateLocked")
        self.assertEqual(result["rpc_tag"], "lock-denied")
        self.assertEqual(order.read.call_count, 0)
        self.assertFalse(result["committed"])
        m.edit_config.assert_not_called()
        m.discard_changes.assert_not_called()

    def test_edit_failure_still_discards_and_unlocks(self):
        result, _, m = self._run(edit_error=_make_rpc_error("operation-failed"))
        self.assertFalse(result["success"])
        self.assertEqual(result["error_type"], "RPCError")
        m.discard_changes.assert_called()
        m.unlock.assert_called_once_with(target="candidate")
        m.commit.assert_not_called()

    def test_preview_and_push_hash_the_same_render_text_the_same_way(self):
        text = "hostname a\ndescription old\n"
        result, _, _ = self._run()
        self.assertEqual(result["running_hash"], main._cli_hash(text))
        # blank-line / trailing-space noise does not change it, a real change does
        self.assertEqual(main._cli_hash(text), main._cli_hash("hostname a  \n\ndescription old\n\n"))
        self.assertNotEqual(main._cli_hash(text), main._cli_hash("hostname b\ndescription old\n"))

    def test_result_carries_side_by_side_rows_stats_and_timings(self):
        result, _, m = self._run()
        self.assertEqual(result["preview_mode"], "device-rendered")
        self.assertTrue(result["has_changes"])
        changes = [r for r in result["diff_rows"] if r["kind"] == "change"]
        self.assertEqual([(r["old"], r["new"]) for r in changes], [("description old", "description new")])
        self.assertEqual(result["diff_stats"]["added"], 1)
        self.assertTrue(result["timings"]["parallel"])
        steps = result["timings"]["steps"]
        # CHANGED on purpose: get_running_xml / get_candidate_xml are gone from the lock-first (IOS XE) flow
        for name in ("connect", "lock", "edit_config", "validate", "render", "discard_unlock"):
            self.assertIn(name, steps)
        self.assertNotIn("get_running_xml", steps)
        self.assertNotIn("get_candidate_xml", steps)
        self.assertGreaterEqual(result["timings"]["driver_total_s"], 0)
        self.assertFalse(result["committed"])
        m.discard_changes.assert_called()
        m.unlock.assert_called_once_with(target="candidate")

    def test_diff_false_drops_every_form_of_the_diff(self):
        result, _, _ = self._run(diff=False)
        self.assertIsNone(result["diff"])
        self.assertIsNone(result["diff_rows"])
        self.assertIsNone(result["diff_stats"])


class FastPreviewGateTests(unittest.TestCase):
    """The lock-first preview runs only on IOS XE on an allow-listed train; everything else is today's flow."""

    @staticmethod
    def _names(order):
        return [c[0] for c in order.mock_calls if c[0] in ("start", "read", "lock")]

    def test_allow_list_is_exactly_the_proven_train(self):
        self.assertEqual(main.FAST_PREVIEW_IOSXE_TRAINS, ("17.15",))

    def test_gate_matches_major_minor_only(self):
        m = MagicMock()
        for version, expected in (("17.15.4", True), ("17.15.5a", True), ("17.15", True), ("17.12.4", False),
                                  ("17.150.1", False), ("117.15.1", False), ("", False), ("garbage", False),
                                  (None, False)):
            with patch.object(main, "_read_version", return_value=version):
                self.assertEqual(main._fast_preview_allowed(m, "iosxe"), expected, version)

    def test_gate_is_false_for_nxos_without_reading_the_version(self):
        for platform in ("nxos", "other"):
            with patch.object(main, "_read_version") as read:
                self.assertFalse(main._fast_preview_allowed(MagicMock(), platform))
            read.assert_not_called()

    def test_gate_for_unknown_platform_uses_the_iosxe_version_read(self):
        m = MagicMock()
        for version, expected in (("17.15.5", True), ("17.12.4", False), ("", False)):
            with patch.object(main, "_read_version", return_value=version) as read:
                self.assertEqual(main._fast_preview_allowed(m, "unknown"), expected, version)
            read.assert_called_once_with(m, "iosxe")
        with patch.object(main, "_read_version", side_effect=RuntimeError("unknown-namespace")):
            self.assertFalse(main._fast_preview_allowed(m, "unknown"))

    def test_gate_is_false_when_the_version_read_fails(self):
        with patch.object(main, "_read_version", side_effect=RuntimeError("boom")):
            self.assertFalse(main._fast_preview_allowed(MagicMock(), "iosxe"))

    def test_17_15_takes_the_fast_path(self):
        result, order, _ = PreviewConfigFlowTests()._run(version="17.15.4")
        self.assertEqual(self._names(order), ["start", "lock"])
        self.assertEqual(result["dirty_check"], "lock-first")
        self.assertEqual(result["fingerprint"], "cli")

    def test_another_train_runs_todays_flow_call_for_call(self):
        result, order, m = PreviewConfigFlowTests()._run(version="17.12.4")
        self.assertTrue(result["success"], result)
        self.assertEqual(self._names(order), ["start", "read", "read", "lock"])
        self.assertEqual([c.args[1] for c in order.read.call_args_list], ["running", "candidate"])
        self.assertEqual(result["dirty_check"], "full-read")
        self.assertEqual(result["fingerprint"], "xml")
        self.assertEqual(result["running_hash"], main._text_hash("<a>1</a>"))
        self.assertEqual(result["preview_mode"], "device-rendered")
        for name in ("get_running_xml", "get_candidate_xml"):
            self.assertIn(name, result["timings"]["steps"])

    def test_another_train_with_xml_diff_reads_three_times_as_before(self):
        result, order, _ = PreviewConfigFlowTests()._run(version="17.12.4", render_supported=False)
        self.assertEqual([c.args[1] for c in order.read.call_args_list], ["running", "candidate", "candidate"])
        self.assertEqual(result["running_hash"], main._text_hash("<a>1</a>"))

    def test_another_train_dirty_candidate_is_refused_before_the_lock(self):
        result, order, _ = PreviewConfigFlowTests()._run(version="17.12.4", reads=["<a>1</a>", "<a>9</a>"])
        self.assertEqual(result["error_type"], "DirtyCandidate")
        self.assertEqual(self._names(order), ["start", "read", "read"])
        order.lock.assert_not_called()

    def test_version_read_error_runs_todays_flow(self):
        result, order, _ = PreviewConfigFlowTests()._run(version=RuntimeError("read failed"))
        self.assertTrue(result["success"], result)
        self.assertEqual(self._names(order), ["start", "read", "read", "lock"])
        self.assertEqual(result["dirty_check"], "full-read")
        self.assertEqual(result["fingerprint"], "xml")

    def test_unparsable_version_runs_todays_flow(self):
        result, order, _ = PreviewConfigFlowTests()._run(version="")
        self.assertEqual(self._names(order), ["start", "read", "read", "lock"])

    # A Catalyst 9500 stack (IOS XE 17.15) lists no YANG module in its hello, only yang-library: platform
    # "unknown" (seen live via netconf-is-alive: platform unknown, output 17.15).
    HELLO_WITHOUT_MODULES = ["urn:ietf:params:netconf:base:1.1", "urn:ietf:params:netconf:capability:candidate:1.0",
                             "urn:ietf:params:netconf:capability:validate:1.1",
                             "urn:ietf:params:netconf:capability:confirmed-commit:1.1",
                             "urn:ietf:params:netconf:capability:yang-library:1.1?revision=2019-01-04&content-id=x"]

    def test_hello_without_modules_on_17_15_takes_the_fast_path(self):
        m = MagicMock()
        m.server_capabilities = self.HELLO_WITHOUT_MODULES
        self.assertEqual(main._detect_platform(m), "unknown")
        result, order, _ = PreviewConfigFlowTests()._run(version="17.15.5", caps=self.HELLO_WITHOUT_MODULES)
        self.assertTrue(result["success"], result)
        self.assertEqual(self._names(order), ["start", "lock"])
        self.assertEqual(result["dirty_check"], "lock-first")
        self.assertEqual(result["fingerprint"], "cli")
        self.assertIn("version_read", result["timings"]["steps"])

    def test_hello_without_modules_and_a_failed_version_read_runs_todays_flow(self):
        result, order, _ = PreviewConfigFlowTests()._run(version=RuntimeError("unknown-namespace"),
                                                         caps=self.HELLO_WITHOUT_MODULES)
        self.assertTrue(result["success"], result)
        self.assertEqual(self._names(order), ["start", "read", "read", "lock"])
        self.assertEqual(result["dirty_check"], "full-read")
        self.assertEqual(result["fingerprint"], "xml")

    def test_hello_without_modules_on_another_train_runs_todays_flow(self):
        result, order, _ = PreviewConfigFlowTests()._run(version="17.12.4", caps=self.HELLO_WITHOUT_MODULES)
        self.assertEqual(self._names(order), ["start", "read", "read", "lock"])
        self.assertEqual(result["dirty_check"], "full-read")

    def test_hello_without_modules_fast_and_todays_flow_agree_for_the_operator(self):
        fast, _, _ = PreviewConfigFlowTests()._run(version="17.15.5", caps=self.HELLO_WITHOUT_MODULES)
        slow, _, _ = PreviewConfigFlowTests()._run(version="17.12.4", caps=self.HELLO_WITHOUT_MODULES)
        for key in FastVersusTodaysFlowEquivalenceTests.SAME:
            self.assertEqual(fast.get(key), slow.get(key), key)

    def test_nxos_never_reads_the_version_and_runs_todays_flow(self):
        order = NxosPreviewOrderTests()
        with patch.object(main, "_read_version") as read:
            result, _ = order._run(["<a>1</a>", "<a>1</a>", "<a>2</a>"])
        read.assert_not_called()
        self.assertEqual(result["dirty_check"], "full-read")
        self.assertEqual(result["fingerprint"], "xml")


class FastVersusTodaysFlowEquivalenceTests(unittest.TestCase):
    """For the same mocked device and config_xml the fast flow and today's flow must agree on everything the
    operator sees; only running_hash, timings and the two path labels may differ."""

    SAME = ("success", "valid", "validate", "has_changes", "diff", "diff_rows", "diff_stats", "preview_mode",
            "candidate_config", "running_config", "warning", "committed")

    def _both(self, **kw):
        fast, _, mf = PreviewConfigFlowTests()._run(version="17.15.4", **kw)
        slow, _, ms = PreviewConfigFlowTests()._run(version="17.12.4", **kw)
        self.assertEqual(fast["dirty_check"], "lock-first")
        self.assertEqual(slow["dirty_check"], "full-read")
        for result, mm in ((fast, mf), (slow, ms)):
            mm.commit.assert_not_called()
            mm.unlock.assert_called_once_with(target="candidate")
            mm.discard_changes.assert_called()
        return fast, slow

    def _assert_equivalent(self, fast, slow, hash_differs=True):
        for key in self.SAME:
            self.assertEqual(fast[key], slow[key], key)
        self.assertEqual(set(fast) - {"timings"}, set(slow) - {"timings"})
        if hash_differs:
            self.assertNotEqual(fast["running_hash"], slow["running_hash"])

    def test_changes_present(self):
        fast, slow = self._both()
        self._assert_equivalent(fast, slow)
        self.assertTrue(fast["has_changes"])
        self.assertEqual(fast["validate"], "valid")

    def test_no_changes(self):
        fast, slow = self._both(candidate_render="hostname a\ndescription old\n")
        self._assert_equivalent(fast, slow)
        self.assertFalse(fast["has_changes"])
        self.assertEqual(fast["diff"], "")

    def test_validation_failure(self):
        fast, slow = self._both(validate_error=_make_rpc_error("invalid-value"))
        self._assert_equivalent(fast, slow)
        self.assertFalse(fast["valid"])

    def test_xml_diff_mode(self):
        fast, slow = self._both(render_supported=False)
        self._assert_equivalent(fast, slow, hash_differs=False)
        self.assertEqual(fast["preview_mode"], "xml-diff")
        # without a CLI render both flows fingerprint the running XML the same way
        self.assertEqual(fast["running_hash"], slow["running_hash"])


class GetConfigXmlPlatformFilterTests(unittest.TestCase):
    """An unfiltered read gets the NX-OS root filter on NX-OS only."""

    def _call(self, caps, filter_xml=None):
        m = MagicMock()
        m.server_capabilities = caps
        m.get_config.return_value.data_xml = "<data/>"
        main._get_config_xml(m, "running", filter_xml)
        return m.get_config.call_args.kwargs["filter"]

    def test_nxos_without_filter_uses_system_subtree(self):
        self.assertEqual(self._call([NXOS_CAP]), ("subtree", main._NXOS_ROOT_FILTER))
        self.assertEqual(main._NXOS_ROOT_FILTER,
                         '<System xmlns="http://cisco.com/ns/yang/cisco-nx-os-device"/>')

    def test_iosxe_without_filter_stays_unfiltered(self):
        self.assertIsNone(self._call([IOSXE_CAP]))

    def test_unknown_platform_without_filter_stays_unfiltered(self):
        self.assertIsNone(self._call(["urn:ietf:params:netconf:base:1.0"]))

    def test_explicit_filter_wins_on_nxos(self):
        self.assertEqual(self._call([NXOS_CAP], "<x/>"), ("subtree", "<x/>"))


class NxosPreviewFlowTests(unittest.TestCase):
    def test_nxos_preview_reads_with_filter_edits_and_falls_back_to_xml_diff(self):
        m = MagicMock()
        m.server_capabilities = ["urn:ietf:params:netconf:capability:candidate:1.0", NXOS_CAP]
        m.get_config.side_effect = [MagicMock(data_xml="<data><a>1</a></data>"),
                                    MagicMock(data_xml="<data><a>1</a></data>"),
                                    MagicMock(data_xml="<data><a>2</a></data>")]
        # a non-unknown-element error: if the render were attempted the preview would fail
        m.dispatch.side_effect = _make_rpc_error("operation-not-supported")
        session = MagicMock()
        session.__enter__.return_value = m
        conn = {"host": "192.0.2.1", "lock_timeout": 1, "lock_poll_interval": 0.1}
        args = MagicMock(config_xml="<config/>", force_discard=False, diff=True)
        with patch.object(main, "_session", return_value=session), \
             patch.object(main, "_start_background_render") as background, \
             patch.object(main, "_get_modelled_config_clis") as render, \
             patch.object(main, "_acquire_candidate_lock", return_value=0.0):
            result = main.preview_config(conn, args)
        background.assert_not_called()
        render.assert_not_called()
        m.dispatch.assert_not_called()
        self.assertTrue(result["success"], result)
        self.assertEqual(result["preview_mode"], "xml-diff")
        m.edit_config.assert_called_once()
        for c in m.get_config.call_args_list:
            self.assertEqual(c.kwargs["filter"], ("subtree", main._NXOS_ROOT_FILTER))


class NxosPreviewOrderTests(unittest.TestCase):
    """NX-OS keeps the old order: dirty check (XML reads) first, then lock; plain XML hash."""

    def _run(self, reads, lock=0.0, force_discard=False):
        order = MagicMock()
        m = order.m
        m.server_capabilities = ["urn:ietf:params:netconf:capability:candidate:1.0", NXOS_CAP]
        m.dispatch.side_effect = _make_rpc_error("operation-not-supported")
        order.read.side_effect = reads
        order.lock.side_effect = lock if isinstance(lock, (list, Exception)) else None
        if not isinstance(lock, (list, Exception)):
            order.lock.return_value = lock
        session = MagicMock()
        session.__enter__.return_value = m
        conn = {"host": "192.0.2.1", "lock_timeout": 1, "lock_poll_interval": 0.1}
        args = MagicMock(config_xml="<config/>", force_discard=force_discard, diff=True)
        with patch.object(main, "_session", return_value=session), \
             patch.object(main, "_start_background_render") as background, \
             patch.object(main, "_acquire_candidate_lock", order.lock), \
             patch.object(main, "_get_config_xml", order.read):
            result = main.preview_config(conn, args)
        background.assert_not_called()
        return result, order

    @staticmethod
    def _names(order):
        out = []
        for c in order.mock_calls:
            if c[0] == "read":
                out.append("read:" + c.args[1])
            elif c[0] in ("lock", "m.discard_changes", "m.edit_config", "m.unlock"):
                out.append(c[0].replace("m.", ""))
        return out

    def test_call_sequence_is_reads_then_lock_then_edit_then_one_more_read(self):
        result, order = self._run(["<a>1</a>", "<a>1</a>", "<a>2</a>"])
        self.assertTrue(result["success"], result)
        self.assertEqual(self._names(order), ["read:running", "read:candidate", "lock", "edit_config",
                                              "read:candidate", "discard_changes", "unlock"])
        self.assertEqual(result["running_hash"], main._text_hash("<a>1</a>"))
        self.assertIn("get_running_xml", result["timings"]["steps"])
        self.assertIn("get_candidate_xml", result["timings"]["steps"])

    def test_dirty_candidate_is_refused_before_any_lock(self):
        result, order = self._run(["<a>1</a>", "<a>9</a>"])
        self.assertEqual(result["error_type"], "DirtyCandidate")
        self.assertNotIn("lock_wait_seconds", result)
        self.assertEqual(self._names(order), ["read:running", "read:candidate"])

    def test_force_discard_discards_before_the_lock(self):
        result, order = self._run(["<a>1</a>", "<a>9</a>", "<a>2</a>"], force_discard=True)
        self.assertTrue(result["success"], result)
        self.assertEqual(self._names(order)[:5], ["read:running", "read:candidate", "discard_changes", "lock",
                                                  "edit_config"])

    def test_lock_failure_is_candidate_locked_after_the_reads(self):
        result, order = self._run(["<a>1</a>", "<a>1</a>"], lock=_make_rpc_error("lock-denied"))
        self.assertEqual(result["error_type"], "CandidateLocked")
        self.assertEqual(result["rpc_tag"], "lock-denied")
        self.assertFalse(result["committed"])
        self.assertEqual(self._names(order), ["read:running", "read:candidate", "lock"])


class PushDriftGuardTests(unittest.TestCase):
    """send_config_xml's expect_running_hash guard and lock labelling, mocked manager."""

    RENDER = "hostname a\ndescription old\n"

    def _run(self, expect, render=None, render_exc=None, xml="<a>1</a>", lock=0.0, caps=None):
        order = MagicMock()
        m = order.m
        m.server_capabilities = ["urn:ietf:params:netconf:capability:candidate:1.0", IOSXE_CAP] + (caps or [])
        order.render.side_effect = render_exc
        if render_exc is None:
            order.render.return_value = render if render is not None else (self.RENDER, None)
        order.read.return_value = xml
        order.lock.side_effect = lock if isinstance(lock, Exception) else None
        if not isinstance(lock, Exception):
            order.lock.return_value = lock
        session = MagicMock()
        session.__enter__.return_value = m
        conn = {"host": "192.0.2.1", "lock_timeout": 1, "lock_poll_interval": 0.1}
        args = MagicMock(config_xml="<config/>", expect_running_hash=expect, confirm_timeout=None)
        with patch.object(main, "_session", return_value=session), \
             patch.object(main, "_get_modelled_config_clis", order.render), \
             patch.object(main, "_get_config_xml", order.read), \
             patch.object(main, "_acquire_candidate_lock", order.lock):
            return main.send_config_xml(conn, args), order, m

    def test_drift_check_label(self):
        self.assertEqual(self._run(main._cli_hash(self.RENDER))[0]["drift_check"], "cli")
        self.assertEqual(self._run(main._text_hash("<a>1</a>"))[0]["drift_check"], "xml")
        self.assertEqual(self._run(None)[0]["drift_check"], "none")
        self.assertEqual(self._run("0123456789abcdef")[0]["drift_check"], "xml")
        self.assertEqual(self._run(main._cli_hash("x"))[0]["drift_check"], "cli")
        self.assertEqual(self._run(main._cli_hash(self.RENDER), render_exc=RuntimeError("x"))[0]["drift_check"], "cli")
        self.assertEqual(self._run(None, lock=_make_rpc_error("lock-denied"))[0]["drift_check"], "none")

    def test_matching_cli_hash_proceeds_and_commits(self):
        result, order, m = self._run(main._cli_hash(self.RENDER))
        self.assertTrue(result["success"], result)
        order.render.assert_called_once_with(m, "running")
        # the only XML read is the refused-commit baseline, taken after the lock (not a drift check)
        self.assertEqual(order.read.call_count, 1)
        m.commit.assert_called_once()

    def test_cli_hash_check_happens_before_the_lock(self):
        _, order, _ = self._run(main._cli_hash(self.RENDER))
        names = [c[0] for c in order.mock_calls if c[0] in ("render", "lock")]
        self.assertEqual(names, ["render", "lock"])

    def test_cli_hash_mismatch_is_config_drift_with_no_lock_or_edit(self):
        expected = main._cli_hash("hostname other\n")
        result, order, m = self._run(expected)
        self.assertFalse(result["success"])
        self.assertEqual(result["error_type"], "ConfigDrift")
        self.assertEqual(result["expected_running_hash"], expected)
        self.assertEqual(result["actual_running_hash"], main._cli_hash(self.RENDER))
        order.lock.assert_not_called()
        m.edit_config.assert_not_called()
        m.commit.assert_not_called()

    def test_render_exception_fails_closed(self):
        result, order, m = self._run(main._cli_hash(self.RENDER), render_exc=_make_rpc_error("operation-failed"))
        self.assertFalse(result["success"])
        self.assertEqual(result["error_type"], "DriftCheckUnavailable")
        self.assertFalse(result["committed"])
        order.lock.assert_not_called()
        m.edit_config.assert_not_called()
        m.commit.assert_not_called()

    def test_unsupported_or_empty_render_fails_closed(self):
        for render in ((None, "get-modelled-config-clis RPC not supported on this device"), (None, None)):
            result, order, m = self._run(main._cli_hash(self.RENDER), render=render)
            self.assertEqual(result["error_type"], "DriftCheckUnavailable")
            order.lock.assert_not_called()
            m.commit.assert_not_called()

    def test_render_with_a_warning_but_text_still_checks_the_hash(self):
        result, _, m = self._run(main._cli_hash(self.RENDER), render=(self.RENDER, "partial render"))
        self.assertTrue(result["success"], result)
        m.commit.assert_called_once()

    def test_unprefixed_hash_uses_the_xml_path_as_before(self):
        result, order, m = self._run(main._text_hash("<a>1</a>"))
        self.assertTrue(result["success"], result)
        order.render.assert_not_called()
        order.read.assert_called_once_with(m, "running")
        m.commit.assert_called_once()

    def test_unprefixed_hash_mismatch_is_config_drift(self):
        result, order, m = self._run("0123456789abcdef")
        self.assertEqual(result["error_type"], "ConfigDrift")
        order.render.assert_not_called()
        order.lock.assert_not_called()
        m.commit.assert_not_called()

    def test_no_expect_hash_reads_nothing_before_the_lock(self):
        result, order, m = self._run(None)
        self.assertTrue(result["success"], result)
        order.render.assert_not_called()
        # the one running read is the refused-commit baseline: after the lock, never before it
        names = [c[0] for c in order.mock_calls if c[0] in ("read", "lock")]
        self.assertEqual(names, ["lock", "read"])

    def test_nxos_push_with_unprefixed_hash_is_unchanged(self):
        result, order, m = self._run(main._text_hash("<a>1</a>"), caps=[NXOS_CAP])
        self.assertTrue(result["success"], result)
        order.render.assert_not_called()
        order.read.assert_called_once_with(m, "running")

    def test_lock_failure_is_candidate_locked_and_nothing_is_committed(self):
        for tag in ("lock-denied", "operation-failed"):
            result, _, m = self._run(None, lock=_make_rpc_error(tag))
            self.assertFalse(result["success"])
            self.assertEqual(result["error_type"], "CandidateLocked")
            self.assertEqual(result["rpc_tag"], tag)
            self.assertFalse(result["committed"])
            m.discard_changes.assert_not_called()
            m.edit_config.assert_not_called()
            m.commit.assert_not_called()


class SendConfigXmlTests(unittest.TestCase):
    """send_config_xml's push path, with a mocked ncclient manager."""

    CANDIDATE = "urn:ietf:params:netconf:capability:candidate:1.0"
    VALIDATE = "urn:ietf:params:netconf:capability:validate:1.1"
    CONFIRMED_1_0 = "urn:ietf:params:netconf:capability:confirmed-commit:1.0"
    CONFIRMED_1_1 = "urn:ietf:params:netconf:capability:confirmed-commit:1.1"

    def _run(self, capabilities, validate_error=None, confirm_timeout=None, commit_error=None):
        # refusal_check_seconds=0: this class tests the plain push paths; the refused-commit
        # polling has its own class (RefusedCommitCheckTests)
        m = MagicMock()
        m.server_capabilities = capabilities
        if validate_error is not None:
            m.validate.side_effect = validate_error
        if commit_error is not None:
            m.commit.side_effect = commit_error
        session = MagicMock()
        session.__enter__.return_value = m
        conn = {"host": "192.0.2.1", "lock_timeout": 1, "lock_poll_interval": 0.1}
        args = MagicMock(config_xml="<config/>", expect_running_hash=None, confirm_timeout=confirm_timeout,
                         refusal_check_seconds=0)
        with patch.object(main, "_session", return_value=session), \
             patch.object(main, "_acquire_candidate_lock", return_value=0.0):
            return main.send_config_xml(conn, args), m

    def test_refuses_without_candidate_and_never_edits_running(self):
        result, m = self._run([])
        self.assertFalse(result["success"])
        self.assertEqual(result["error_type"], "NoCandidate")
        m.edit_config.assert_not_called()

    def test_commits_after_successful_validate(self):
        result, m = self._run([self.CANDIDATE, self.VALIDATE])
        self.assertTrue(result["success"])
        self.assertEqual(result["validate"], "valid")
        m.commit.assert_called_once()

    def test_validation_failure_discards_and_does_not_commit(self):
        result, m = self._run([self.CANDIDATE, self.VALIDATE], validate_error=_make_rpc_error("invalid-value"))
        self.assertFalse(result["success"])
        self.assertEqual(result["error_type"], "ValidationFailed")
        m.commit.assert_not_called()
        m.discard_changes.assert_called()
        m.unlock.assert_called_once_with(target="candidate")

    def test_commits_when_validate_unsupported(self):
        result, m = self._run([self.CANDIDATE])
        self.assertTrue(result["success"])
        self.assertEqual(result["validate"], "unsupported")
        m.commit.assert_called_once()

    def test_plain_commit_when_no_confirm_timeout(self):
        result, m = self._run([self.CANDIDATE, self.CONFIRMED_1_1])
        self.assertTrue(result["success"])
        self.assertFalse(result["confirmed_commit"])
        self.assertNotIn("persist_id", result)
        m.commit.assert_called_once_with()

    def test_confirmed_commit_uses_persist_and_returns_id_and_deadline(self):
        result, m = self._run([self.CANDIDATE, self.VALIDATE, self.CONFIRMED_1_1], confirm_timeout=600)
        self.assertTrue(result["success"])
        self.assertTrue(result["confirmed_commit"])
        self.assertEqual(result["confirm_timeout"], 600)
        self.assertTrue(result["persist_id"])
        m.commit.assert_called_once_with(confirmed=True, timeout="600", persist=result["persist_id"])
        # deadline is 'now + timeout' computed before the commit, never later than the device's own
        deadline = datetime.strptime(result["confirm_deadline_utc"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        remaining = (deadline - datetime.now(timezone.utc)).total_seconds()
        self.assertTrue(590 <= remaining <= 600, remaining)
        m.unlock.assert_called_once_with(target="candidate")

    def test_confirmed_commit_persist_ids_are_unique(self):
        first, _ = self._run([self.CANDIDATE, self.CONFIRMED_1_1], confirm_timeout=60)
        second, _ = self._run([self.CANDIDATE, self.CONFIRMED_1_1], confirm_timeout=60)
        self.assertNotEqual(first["persist_id"], second["persist_id"])

    def test_confirm_timeout_refused_without_confirmed_commit_and_never_edits(self):
        result, m = self._run([self.CANDIDATE, self.VALIDATE], confirm_timeout=600)
        self.assertFalse(result["success"])
        self.assertEqual(result["error_type"], "NoConfirmedCommit")
        self.assertFalse(result["committed"])
        m.edit_config.assert_not_called()
        m.commit.assert_not_called()

    def test_confirmed_commit_1_0_is_not_enough(self):
        # 1.0's confirmed commit reverts as soon as the pushing session closes
        result, m = self._run([self.CANDIDATE, self.CONFIRMED_1_0], confirm_timeout=600)
        self.assertFalse(result["success"])
        self.assertEqual(result["error_type"], "NoConfirmedCommit")
        m.edit_config.assert_not_called()
        m.commit.assert_not_called()

    def test_commit_failure_in_confirm_mode_returns_persist_id_and_unknown_state(self):
        result, m = self._run([self.CANDIDATE, self.CONFIRMED_1_1], confirm_timeout=600,
                              commit_error=_make_rpc_error("operation-failed"))
        self.assertFalse(result["success"])
        self.assertTrue(result["persist_id"])
        self.assertEqual(result["confirmed_commit_state"], "unknown")
        m.discard_changes.assert_called()
        m.unlock.assert_called_once_with(target="candidate")


class RefusedCommitCheckTests(unittest.TestCase):
    """_send_config_xml when the device refuses lines at apply time: m.commit() raises RPCError, then
    running is polled for a half-applied change. Clock and sleep are faked so nothing waits."""

    CAPS = ["urn:ietf:params:netconf:capability:candidate:1.0",
            "urn:ietf:params:netconf:capability:validate:1.1"]
    NATIVE_NS = "http://cisco.com/ns/yang/Cisco-IOS-XE-native"
    SECRET = "SECRETMARKER-9f3a"

    @classmethod
    def running(cls, aaa="old", logging="on", snmp="public", extra=""):
        return (f'<data xmlns="{_NETCONF_NS}"><native xmlns="{cls.NATIVE_NS}">'
                f'<hostname>sw1</hostname><aaa>{aaa}</aaa><logging>{logging}</logging>'
                f'<snmp-server>{snmp}</snmp-server></native>{extra}</data>')

    def _run(self, reads, commit_error=None, validate_error=None, refusal_check_seconds=150, confirm_timeout=None,
             expect_hash=None):
        """reads: list of get_config texts (or Exceptions) handed out in order, last one repeated."""
        m = MagicMock()
        m.server_capabilities = self.CAPS + (["urn:ietf:params:netconf:capability:confirmed-commit:1.1"]
                                             if confirm_timeout else [])
        if commit_error is not None:
            m.commit.side_effect = commit_error
        if validate_error is not None:
            m.validate.side_effect = validate_error
        session = MagicMock()
        session.__enter__.return_value = m
        clock = {"t": 1000.0}
        sleeps = []
        queue = list(reads)
        read_calls = []

        def fake_read(mgr, source, filter_xml=None):
            read_calls.append(clock["t"])
            item = queue.pop(0) if len(queue) > 1 else queue[0]
            if isinstance(item, Exception):
                raise item
            return item

        def fake_sleep(sec):
            sleeps.append(sec)
            clock["t"] += sec

        conn = {"host": "192.0.2.1", "lock_timeout": 1, "lock_poll_interval": 0.1}
        args = MagicMock(config_xml="<config/>", expect_running_hash=expect_hash, confirm_timeout=confirm_timeout,
                         refusal_check_seconds=refusal_check_seconds)
        with patch.object(main, "_session", return_value=session), \
             patch.object(main, "_acquire_candidate_lock", return_value=0.0), \
             patch.object(main, "_get_config_xml", side_effect=fake_read), \
             patch.object(main.time, "sleep", side_effect=fake_sleep), \
             patch.object(main.time, "monotonic", side_effect=lambda: clock["t"]):
            result = main.send_config_xml(conn, args)
        return result, m, sleeps, read_calls

    def test_running_changes_on_second_poll_reports_half_applied_with_names_only(self):
        base = self.running(aaa=self.SECRET)
        changed = self.running(aaa="new", logging="off", extra=f'<tacacs xmlns="urn:x">{self.SECRET}</tacacs>')
        # baseline, poll 1 unchanged, poll 2 changed
        result, m, sleeps, _ = self._run([base, base, changed], commit_error=_make_rpc_error("operation-failed"))
        self.assertFalse(result["success"])
        self.assertTrue(result["apply_refused"])
        self.assertIs(result["half_applied"], True)
        self.assertEqual(result["changed_sections"], ["aaa", "logging", "tacacs"])
        self.assertEqual(result["refusal_check_seconds"], 150)
        self.assertEqual(result["error_type"], "RPCError")
        self.assertEqual(sleeps, [10, 10])
        # names only: the marker present in the fake XML never reaches the result
        self.assertNotIn(self.SECRET, json.dumps(result))
        m.discard_changes.assert_called()
        m.unlock.assert_called_once_with(target="candidate")

    def test_section_present_on_one_side_only_counts(self):
        base = self.running()
        gone = base.replace("<snmp-server>public</snmp-server>", "")
        result, *_ = self._run([base, gone], commit_error=_make_rpc_error())
        self.assertEqual(result["changed_sections"], ["snmp-server"])

    def test_running_never_changes_is_unknown_and_polling_stops_at_the_window(self):
        base = self.running()
        result, m, sleeps, reads = self._run([base], commit_error=_make_rpc_error(), refusal_check_seconds=35)
        self.assertEqual(result["half_applied"], "unknown")
        self.assertNotIn("changed_sections", result)
        self.assertEqual(result["refusal_check_seconds"], 35)
        self.assertTrue(result["apply_refused"])
        self.assertEqual(sleeps, [10, 10, 10, 5])
        self.assertEqual(len(reads), 1 + 4)

    def test_read_errors_while_polling_mean_not_yet(self):
        base = self.running()
        changed = self.running(aaa="new")
        result, *_ = self._run([base, RuntimeError("boom"), changed], commit_error=_make_rpc_error())
        self.assertIs(result["half_applied"], True)
        self.assertEqual(result["changed_sections"], ["aaa"])

    def test_baseline_read_failure_still_pushes_and_is_unknown(self):
        result, m, sleeps, _ = self._run([RuntimeError("no read")], commit_error=_make_rpc_error())
        m.edit_config.assert_called_once()
        m.commit.assert_called_once()
        self.assertEqual(result["half_applied"], "unknown")
        self.assertTrue(result["apply_refused"])
        self.assertEqual(sleeps, [])

    def test_baseline_read_failure_does_not_stop_a_good_push(self):
        result, m, _, _ = self._run([RuntimeError("no read")])
        self.assertTrue(result["success"], result)
        m.commit.assert_called_once()

    def test_zero_skips_polling(self):
        result, m, sleeps, reads = self._run([self.running()], commit_error=_make_rpc_error(), refusal_check_seconds=0)
        self.assertEqual(result["half_applied"], "unknown")
        self.assertEqual(result["refusal_check_seconds"], 0)
        self.assertEqual(sleeps, [])
        self.assertEqual(len(reads), 1)
        self.assertTrue(result["apply_refused"])

    def test_xml_drift_guard_read_is_reused_as_baseline(self):
        base = self.running()
        result, m, sleeps, reads = self._run([base, self.running(aaa="new")], commit_error=_make_rpc_error(),
                                             expect_hash=main._text_hash(base))
        # one read for the drift guard (reused as baseline) + one poll
        self.assertEqual(len(reads), 2)
        self.assertIs(result["half_applied"], True)
        self.assertEqual(result["drift_check"], "xml")

    def test_validate_failure_has_no_polling_and_old_shape(self):
        result, m, sleeps, reads = self._run([self.running()], validate_error=_make_rpc_error("invalid-value"))
        self.assertEqual(result["error_type"], "ValidationFailed")
        self.assertNotIn("apply_refused", result)
        self.assertNotIn("half_applied", result)
        self.assertEqual(sleeps, [])
        m.commit.assert_not_called()

    def test_edit_config_rpc_error_has_no_polling(self):
        m = MagicMock()
        m.server_capabilities = self.CAPS
        m.edit_config.side_effect = _make_rpc_error("invalid-value")
        session = MagicMock()
        session.__enter__.return_value = m
        args = MagicMock(config_xml="<config/>", expect_running_hash=None, confirm_timeout=None,
                         refusal_check_seconds=150)
        with patch.object(main, "_session", return_value=session), \
             patch.object(main, "_acquire_candidate_lock", return_value=0.0), \
             patch.object(main, "_get_config_xml", return_value=self.running()), \
             patch.object(main.time, "sleep") as sleep:
            result = main.send_config_xml({"host": "h"}, args)
        self.assertFalse(result["success"])
        self.assertNotIn("apply_refused", result)
        sleep.assert_not_called()

    def test_commit_timeout_has_no_polling_and_old_shape(self):
        from ncclient.operations import TimeoutExpiredError
        with patch.object(main, "_kill_stuck_session", return_value=(False, None)):
            result, m, sleeps, reads = self._run([self.running()], commit_error=TimeoutExpiredError("slow"))
        self.assertEqual(result["error_type"], "TimeoutExpiredError")
        # old keys unchanged; the timeout path adds only the stuck-session fields (CommitTimeoutTests)
        self.assertEqual(set(result) - {"payload"}, {"success", "host", "device_name", "error", "error_type", "drift_check",
                                                      "commit_timed_out", "session_freed", "netconf_restart_needed"})
        self.assertEqual(sleeps, [])

    def test_success_result_is_unchanged(self):
        result, *_ = self._run([self.running()])
        self.assertTrue(result["success"])
        self.assertEqual(set(result) - {"payload"}, {"success", "host", "device_name", "lock_wait_seconds", "datastore",
                                       "validate", "commit", "confirmed_commit", "drift_check"})

    def test_rpc_details_are_present_and_json_serialisable(self):
        err = _make_rpc_error("operation-failed")
        err._info = etree.fromstring("<bad-element>x</bad-element>")
        err._path = "/native/aaa"
        result, *_ = self._run([self.running()], commit_error=err, refusal_check_seconds=0)
        for key in ("rpc_tag", "rpc_type", "rpc_severity", "rpc_info", "rpc_path", "rpc_message"):
            self.assertIn(key, result)
        self.assertEqual(result["rpc_tag"], "operation-failed")
        self.assertIsInstance(result["rpc_info"], str)
        json.dumps(result)

    def test_rpc_info_element_and_odd_types_are_stringified(self):
        self.assertIsNone(main._json_safe(None))
        self.assertEqual(main._json_safe(5), 5)
        self.assertIsInstance(main._json_safe({"a": 1}), str)
        self.assertIn("<a", main._json_safe(etree.Element("a")))

    def test_confirmed_commit_refusal_keeps_persist_id(self):
        result, *_ = self._run([self.running()], commit_error=_make_rpc_error(), confirm_timeout=600,
                               refusal_check_seconds=0)
        self.assertTrue(result["persist_id"])
        self.assertEqual(result["confirmed_commit_state"], "unknown")
        self.assertTrue(result["apply_refused"])

    def test_nxos_takes_no_baseline_and_a_refusal_is_unknown_without_polling(self):
        NX = "http://cisco.com/ns/yang/cisco-nx-os-device?module=cisco-nx-os-device"
        m = MagicMock()
        m.server_capabilities = self.CAPS + [NX]
        m.commit.side_effect = _make_rpc_error("operation-failed")
        session = MagicMock()
        session.__enter__.return_value = m
        args = MagicMock(config_xml="<config/>", expect_running_hash=None, confirm_timeout=None,
                         refusal_check_seconds=150)
        with patch.object(main, "_session", return_value=session), \
             patch.object(main, "_acquire_candidate_lock", return_value=0.0), \
             patch.object(main, "_get_config_xml") as read, \
             patch.object(main.time, "sleep") as sleep:
            result = main.send_config_xml({"host": "h", "lock_timeout": 1, "lock_poll_interval": 0.1}, args)
        read.assert_not_called()
        m.get_config.assert_not_called()
        sleep.assert_not_called()
        self.assertTrue(result["apply_refused"])
        self.assertEqual(result["half_applied"], "unknown")
        self.assertEqual(result["refusal_check_seconds"], 0)
        self.assertEqual(result["rpc_tag"], "operation-failed")

    def test_cli_option_parses_and_defaults_unset(self):
        p = main.build_parser()
        self.assertIsNone(p.parse_args([]).refusal_check_seconds)
        self.assertEqual(p.parse_args(["--refusal-check-seconds", "0"]).refusal_check_seconds, 0)
        self.assertEqual(p.parse_args(["--refusal_check_seconds", "20"]).refusal_check_seconds, 20)
        self.assertIsNone(p.parse_args(["--refusal_check_seconds", ""]).refusal_check_seconds)


class UnresolvedSecretPlaceholderTests(unittest.TestCase):
    """The gateway swaps $GATEWAYSECRET_(name) for the real value before the driver runs. A placeholder that
    still reaches the driver was not swapped: it must never be sent on, where it would become the literal
    password or key on the device."""

    XML = "<config><key>$GATEWAYSECRET_(example-name)</key><other>keep-out-of-errors</other></config>"
    CONN = {"host": "192.0.2.1", "lock_timeout": 1, "lock_poll_interval": 0.1}

    def test_preview_refuses_before_opening_a_session(self):
        args = MagicMock(config_xml=self.XML, force_discard=False, diff=True)
        with patch.object(main, "_session") as session:
            result = main.preview_config(self.CONN, args)
        session.assert_not_called()
        self.assertFalse(result["success"])
        self.assertEqual(result["error_type"], "UnresolvedSecretPlaceholder")
        self.assertFalse(result["committed"])

    def test_push_refuses_before_opening_a_session(self):
        args = MagicMock(config_xml=self.XML, expect_running_hash=None, confirm_timeout=600)
        with patch.object(main, "_session") as session:
            result = main.send_config_xml(self.CONN, args)
        session.assert_not_called()
        self.assertFalse(result["success"])
        self.assertEqual(result["error_type"], "UnresolvedSecretPlaceholder")
        self.assertFalse(result["committed"])

    def test_the_error_does_not_echo_the_config(self):
        args = MagicMock(config_xml=self.XML, force_discard=False, diff=True)
        with patch.object(main, "_session"):
            result = main.preview_config(self.CONN, args)
        text = json.dumps(result)
        self.assertNotIn("example-name", text)
        self.assertNotIn("keep-out-of-errors", text)

    def test_a_config_without_a_placeholder_is_not_refused(self):
        self.assertIsNone(main._unresolved_secret_placeholder("<config><a>1</a></config>", self.CONN, "dev"))


class ConfirmAndCancelCommitTests(unittest.TestCase):
    CONFIRMED_1_1 = "urn:ietf:params:netconf:capability:confirmed-commit:1.1"

    def _run(self, op, capabilities, persist_id="abc123", error=None):
        m = MagicMock()
        m.server_capabilities = capabilities
        if error is not None:
            m.commit.side_effect = error
            m.cancel_commit.side_effect = error
        session = MagicMock()
        session.__enter__.return_value = m
        args = MagicMock(persist_id=persist_id)
        with patch.object(main, "_session", return_value=session):
            return op({"host": "192.0.2.1"}, args), m

    def test_confirm_sends_confirming_commit_with_persist_id(self):
        result, m = self._run(main.confirm_commit, [self.CONFIRMED_1_1])
        self.assertTrue(result["success"])
        self.assertTrue(result["confirmed"])
        m.commit.assert_called_once_with(persist_id="abc123")

    def test_confirm_requires_persist_id(self):
        result, m = self._run(main.confirm_commit, [self.CONFIRMED_1_1], persist_id=None)
        self.assertFalse(result["success"])
        self.assertFalse(result["confirmed"])
        m.commit.assert_not_called()

    def test_confirm_refused_without_confirmed_commit_1_1(self):
        result, m = self._run(main.confirm_commit, [])
        self.assertFalse(result["success"])
        self.assertEqual(result["error_type"], "NoConfirmedCommit")
        m.commit.assert_not_called()

    def test_confirm_after_device_already_rolled_back_reports_not_confirmed(self):
        result, _ = self._run(main.confirm_commit, [self.CONFIRMED_1_1], error=_make_rpc_error("operation-failed"))
        self.assertFalse(result["success"])
        self.assertFalse(result["confirmed"])
        self.assertEqual(result["error_type"], "RPCError")
        self.assertEqual(result["rpc_tag"], "operation-failed")

    def test_cancel_sends_cancel_commit_with_persist_id(self):
        result, m = self._run(main.cancel_commit, [self.CONFIRMED_1_1])
        self.assertTrue(result["success"])
        self.assertTrue(result["rolled_back"])
        m.cancel_commit.assert_called_once_with(persist_id="abc123")

    def test_cancel_requires_persist_id(self):
        result, m = self._run(main.cancel_commit, [self.CONFIRMED_1_1], persist_id="")
        self.assertFalse(result["success"])
        self.assertFalse(result["rolled_back"])
        m.cancel_commit.assert_not_called()

    def test_cancel_failure_reports_not_rolled_back(self):
        result, _ = self._run(main.cancel_commit, [self.CONFIRMED_1_1], error=_make_rpc_error("operation-failed"))
        self.assertFalse(result["success"])
        self.assertFalse(result["rolled_back"])


class StuckSessionCleanupTests(unittest.TestCase):
    """12-08 live: a timed-out push left its NETCONF session open on the device holding the
    candidate lock; every later run timed out behind it. _session() now kills a session whose
    graceful close failed, from a fresh session."""

    CONN = {"host": "192.0.2.1", "port": 830, "user": "u", "password": "p", "timeout": 300}

    def _mgr(self, session_id, connected=True, close_error=None):
        m = MagicMock()
        m.session_id = session_id
        m.connected = connected
        m.timeout = 300
        if close_error is not None:
            m.close_session.side_effect = close_error
        return m

    def test_failed_close_kills_the_old_session_from_a_new_one(self):
        from ncclient.operations.errors import TimeoutExpiredError
        stuck = self._mgr("70", close_error=TimeoutExpiredError("busy"))
        killer = self._mgr("90")
        with patch.object(main, "_connect", side_effect=[stuck, killer]) as connect:
            with self.assertRaises(TimeoutExpiredError):
                with main._session(self.CONN):
                    raise TimeoutExpiredError("ncclient timed out while waiting for an rpc reply")
        stuck._session.close.assert_called_once()
        killer.kill_session.assert_called_once_with("70")
        killer.close_session.assert_called_once()
        self.assertEqual(connect.call_args_list[1][0][0]["timeout"], 30)

    def test_clean_close_never_opens_a_second_session(self):
        ok = self._mgr("71")
        with patch.object(main, "_connect", side_effect=[ok]) as connect:
            with main._session(self.CONN):
                pass
        ok.close_session.assert_called_once()
        self.assertEqual(connect.call_count, 1)

    def test_device_already_dropped_the_connection_no_kill(self):
        gone = self._mgr("72", connected=False)
        with patch.object(main, "_connect", side_effect=[gone]) as connect:
            with main._session(self.CONN):
                pass
        gone.close_session.assert_not_called()
        self.assertEqual(connect.call_count, 1)

    def test_kill_problems_never_raise_and_never_replace_the_result(self):
        stuck = self._mgr("73", close_error=RuntimeError("busy"))
        killer = self._mgr("91")
        killer.kill_session.side_effect = RPCError(etree.fromstring(
            "<rpc-error xmlns='urn:ietf:params:xml:ns:netconf:base:1.0'><error-type>protocol</error-type>"
            "<error-tag>invalid-value</error-tag><error-severity>error</error-severity></rpc-error>"))
        with patch.object(main, "_connect", side_effect=[stuck, killer]):
            with main._session(self.CONN) as m:
                result = {"success": True, "session": m.session_id}
        self.assertEqual(result, {"success": True, "session": "73"})
        with patch.object(main, "_connect", side_effect=[self._mgr("74", close_error=RuntimeError("busy")),
                                                         OSError("no route")]):
            with main._session(self.CONN):
                pass

    def test_never_kills_its_own_new_session(self):
        stuck = self._mgr("75", close_error=RuntimeError("busy"))
        same = self._mgr("75")
        with patch.object(main, "_connect", side_effect=[stuck, same]):
            with main._session(self.CONN):
                pass
        same.kill_session.assert_not_called()

    def test_no_session_id_no_second_connect(self):
        stuck = self._mgr(None, close_error=RuntimeError("busy"))
        with patch.object(main, "_connect", side_effect=[stuck]) as connect:
            with main._session(self.CONN):
                pass
        self.assertEqual(connect.call_count, 1)


IOSXE_CAP = "http://cisco.com/ns/yang/Cisco-IOS-XE-native?module=Cisco-IOS-XE-native&revision=2024-01-01"
NXOS_CAP = "http://cisco.com/ns/yang/cisco-nx-os-device?module=cisco-nx-os-device&revision=2024-01-01"


class IsAliveCapabilityTests(unittest.TestCase):
    def _run(self, capabilities):
        m = MagicMock()
        m.server_capabilities = capabilities
        m.get.return_value.data_xml = (
            '<data><native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native"><version>17.15</version></native></data>')
        session = MagicMock()
        session.__enter__.return_value = m
        with patch.object(main, "_session", return_value=session):
            return main.is_alive({"host": "192.0.2.1"}, MagicMock())

    def test_reports_persistent_confirmed_commit_when_advertised(self):
        result = self._run(["urn:ietf:params:netconf:capability:confirmed-commit:1.1"])
        self.assertTrue(result["alive"])
        self.assertEqual(result["output"], "17.15")
        self.assertTrue(result["persist_confirmed_commit"])

    def test_reports_false_for_1_0_only_or_absent(self):
        self.assertFalse(self._run(["urn:ietf:params:netconf:capability:confirmed-commit:1.0"])["persist_confirmed_commit"])
        self.assertFalse(self._run([])["persist_confirmed_commit"])


class IsAlivePlatformTests(unittest.TestCase):
    NXOS_REPLY = ('<data><System xmlns="http://cisco.com/ns/yang/cisco-nx-os-device"><showversion-items>'
                  '<nxosVersion>10.5(5)</nxosVersion></showversion-items></System></data>')
    IOSXE_REPLY = ('<data><native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native">'
                   '<version>17.15</version></native></data>')

    def _run(self, capabilities, reply=None, error=None):
        m = MagicMock()
        m.server_capabilities = capabilities
        if error is not None:
            m.get.side_effect = error
        else:
            m.get.return_value.data_xml = reply
        session = MagicMock()
        session.__enter__.return_value = m
        with patch.object(main, "_session", return_value=session):
            return main.is_alive({"host": "192.0.2.1"}, MagicMock()), m

    def test_nxos_reads_version_from_showversion(self):
        result, m = self._run([NXOS_CAP], self.NXOS_REPLY)
        self.assertTrue(result["success"])
        self.assertEqual(result["platform"], "nxos")
        self.assertEqual(result["output"], "10.5(5)")
        self.assertNotIn("version_error", result)
        self.assertIn("nxosVersion", m.get.call_args.kwargs["filter"][1])

    def test_iosxe_platform_and_version(self):
        result, _ = self._run([IOSXE_CAP], self.IOSXE_REPLY)
        self.assertEqual(result["platform"], "iosxe")
        self.assertEqual(result["output"], "17.15")

    def test_unknown_platform_uses_iosxe_read(self):
        result, m = self._run(["urn:ietf:params:netconf:base:1.1"], self.IOSXE_REPLY)
        self.assertTrue(result["alive"])
        self.assertEqual(result["platform"], "unknown")
        self.assertEqual(result["output"], "17.15")
        self.assertIn("Cisco-IOS-XE-native", m.get.call_args.kwargs["filter"][1])

    def test_unknown_platform_read_failure_only_adds_version_error(self):
        result, _ = self._run([], error=_make_rpc_error("unknown-namespace"))
        self.assertTrue(result["alive"])
        self.assertEqual(result["platform"], "unknown")
        self.assertIn("version_error", result)

    def test_version_rpc_error_still_alive_on_both_platforms(self):
        for cap, platform in ((IOSXE_CAP, "iosxe"), (NXOS_CAP, "nxos")):
            result, _ = self._run([cap], error=_make_rpc_error("unknown-namespace"))
            self.assertTrue(result["success"])
            self.assertTrue(result["alive"])
            self.assertEqual(result["platform"], platform)
            self.assertEqual(result["output"], "")
            self.assertIn("version_error", result)

    def test_version_parse_error_still_alive(self):
        result, _ = self._run([NXOS_CAP], "not xml")
        self.assertTrue(result["alive"])
        self.assertIn("version_error", result)

    def test_capabilities_and_base_capabilities(self):
        base = "urn:ietf:params:netconf:base:1.1"
        caps = [NXOS_CAP, "urn:ietf:params:netconf:capability:validate:1.1",
                "urn:ietf:params:netconf:capability:candidate:1.0",
                "urn:ietf:params:netconf:capability:confirmed-commit:1.0",
                "urn:ietf:params:netconf:capability:startup:1.0", base]
        result, _ = self._run(caps, self.NXOS_REPLY)
        self.assertEqual(result["capabilities"], {
            "candidate": True, "validate": True,
            "confirmed_commit_1_0": True, "confirmed_commit_1_1": False,
            "writable_running": False, "rollback_on_error": False, "startup": True})
        self.assertFalse(result["persist_confirmed_commit"])
        self.assertEqual(result["base_capabilities"], sorted(c for c in caps if c.startswith("urn:")))
        self.assertNotIn(NXOS_CAP, result["base_capabilities"])

    def test_capabilities_confirmed_1_1_matches_persist(self):
        result, _ = self._run(["urn:ietf:params:netconf:capability:confirmed-commit:1.1"])
        self.assertTrue(result["capabilities"]["confirmed_commit_1_1"])
        self.assertTrue(result["persist_confirmed_commit"])
        self.assertFalse(result["capabilities"]["confirmed_commit_1_0"])


class OpNameTests(unittest.TestCase):
    def test_old_and_new_op_names_reach_the_same_function(self):
        self.assertIs(main._DISPATCH["netconf-send-config-xml"], main.send_config_xml)
        self.assertIs(main._DISPATCH["netconf-send-command"], main.send_config_xml)

    def test_removed_ops_are_gone(self):
        for op in ("netconf-get-config-clis", "netconf-discard"):
            self.assertNotIn(op, main._DISPATCH)

    def test_save_config_has_no_backup_flag(self):
        with self.assertRaises(SystemExit):
            main.build_parser().parse_args(["--op", "netconf-save-config", "--backup_filesystem", "flash"])


class NormalizeArgsTests(unittest.TestCase):
    def _parse(self, *argv):
        args = main.build_parser().parse_args(["--op", "netconf-send-config-xml", *argv])
        main._normalize_args(args)
        return args

    def test_confirm_timeout_unset_or_empty_is_none(self):
        self.assertIsNone(self._parse().confirm_timeout)
        self.assertIsNone(self._parse("--confirm_timeout", "").confirm_timeout)

    def test_confirm_timeout_parses_int(self):
        self.assertEqual(self._parse("--confirm-timeout", "600").confirm_timeout, 600)

    def test_confirm_timeout_must_be_positive(self):
        with self.assertRaises(SystemExit):
            self._parse("--confirm_timeout", "0")

    def test_persist_id_empty_string_is_none(self):
        self.assertIsNone(self._parse("--persist_id", "").persist_id)


class SaveConfigTests(unittest.TestCase):
    """save_config tries cisco-ia first, then falls back to Cisco-IOS-XE-rpc copy."""

    def _run(self, dispatch_side_effect, capabilities=None):
        m = MagicMock()
        if capabilities is not None:
            m.server_capabilities = capabilities
        m.dispatch.side_effect = dispatch_side_effect
        session = MagicMock()
        session.__enter__.return_value = m
        with patch.object(main, "_session", return_value=session):
            return main.save_config({"host": "192.0.2.1"}, MagicMock()), m

    @staticmethod
    def _reply(text):
        r = MagicMock()
        r.xml = ('<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">'
                 f'<result xmlns="http://cisco.com/yang/cisco-ia">{text}</result></rpc-reply>')
        return r

    def test_uses_cisco_ia_when_available(self):
        result, m = self._run([self._reply("Save running-config successful")])
        self.assertTrue(result["success"])
        self.assertEqual(result["method"], "cisco-ia:save-config")
        self.assertEqual(result["result"], "Save running-config successful")
        self.assertEqual(m.dispatch.call_count, 1)

    def test_falls_back_to_copy_rpc(self):
        result, m = self._run([_make_rpc_error("unknown-element"), self._reply("[OK]")])
        self.assertTrue(result["success"])
        self.assertEqual(result["method"], "Cisco-IOS-XE-rpc:copy")
        self.assertEqual(len(result["failed_attempts"]), 1)

    def test_reports_unsupported_when_both_fail(self):
        result, _ = self._run([_make_rpc_error("unknown-element"), _make_rpc_error("unknown-element")])
        self.assertFalse(result["success"])
        self.assertEqual(result["error_type"], "SaveUnsupported")
        self.assertEqual(len(result["failed_attempts"]), 2)


    def test_iosxe_still_uses_cisco_ia_first(self):
        result, m = self._run([self._reply("Save running-config successful")], [IOSXE_CAP])
        self.assertEqual(result["method"], "cisco-ia:save-config")
        self.assertIn("cisco-ia", m.dispatch.call_args.args[0].tag)

    def test_nxos_uses_the_device_model_copy_rpc_only(self):
        ok = MagicMock()
        ok.xml = '<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><ok/></rpc-reply>'
        result, m = self._run([ok], [NXOS_CAP])
        self.assertTrue(result["success"])
        self.assertEqual(result["method"], "cisco-nx-os-device:copy_running_config_src")
        self.assertIsNone(result["result"])
        self.assertEqual(m.dispatch.call_count, 1)
        sent = m.dispatch.call_args.args[0]
        self.assertEqual(sent.tag, "{http://cisco.com/ns/yang/cisco-nx-os-device}copy_running_config_src")
        self.assertEqual(sent[0].tag, "{http://cisco.com/ns/yang/cisco-nx-os-device}startup-config")

    def test_nxos_refusal_is_reported_without_trying_ios_xe_rpcs(self):
        result, m = self._run([_make_rpc_error("operation-not-supported")], [NXOS_CAP])
        self.assertFalse(result["success"])
        self.assertEqual(result["error_type"], "SaveUnsupported")
        self.assertEqual(m.dispatch.call_count, 1)


# Synthetic fixtures only: documentation addresses, invented names, a planted fake key.
FAKE_KEY = "FAKE-KEY-0123456789-DO-NOT-LEAK"
_NATIVE = "http://cisco.com/ns/yang/Cisco-IOS-XE-native"
_SW = "http://cisco.com/ns/yang/Cisco-IOS-XE-switch"


def _native(interfaces="", extra=""):
    return ('<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">'
            f'<native xmlns="{_NATIVE}"><interface>{interfaces}</interface>{extra}</native></data>')


_ETH = "http://cisco.com/ns/yang/Cisco-IOS-XE-ethernet"
_AAA = "http://cisco.com/ns/yang/Cisco-IOS-XE-aaa"


def _port(kind, num, switchport="", extra=""):
    sp = f'<switchport-config><switchport>{switchport}</switchport></switchport-config>' if switchport else ""
    return f"<{kind}><name>{num}</name>{sp}{extra}</{kind}>"


def _access(vlan):
    return (f'<access xmlns="{_SW}"><vlan><vlan>{vlan}</vlan></vlan></access>'
            f'<mode xmlns="{_SW}"><access/></mode>')


class ExistingConfigCheckTests(unittest.TestCase):
    def _check(self, data_xml, capabilities=None):
        m = MagicMock()
        m.server_capabilities = capabilities if capabilities is not None else [IOSXE_CAP]
        m.get_config.return_value = MagicMock(data_xml=data_xml)
        session = MagicMock()
        session.__enter__.return_value = m
        with patch.object(main, "_session", return_value=session):
            return main.existing_config_check({"host": "192.0.2.1", "device_name": "sw-test-01"}, MagicMock()), m

    def test_clean_device_not_found(self):
        mgmt = _port("GigabitEthernet", "0/0", extra='<vrf><forwarding>Mgmt-vrf</forwarding></vrf>')
        shut = _port("FortyGigabitEthernet", "1/0/1", extra="<description>spare</description>")
        result, m = self._check(_native(mgmt + shut))
        self.assertTrue(result["success"])
        self.assertFalse(result["found"])
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["findings_total"], 0)

    def test_empty_native_not_found(self):
        result, _ = self._check('<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"/>')
        self.assertFalse(result["found"])

    def test_read_only_single_filtered_get_config_of_running(self):
        _, m = self._check(_native())
        self.assertEqual(m.get_config.call_count, 1)
        kwargs = m.get_config.call_args.kwargs
        self.assertEqual(kwargs["source"], "running")
        self.assertEqual(kwargs["filter"][0], "subtree")
        for name in ("lock", "edit_config", "commit", "discard_changes", "dispatch"):
            getattr(m, name).assert_not_called()
        etree.fromstring(kwargs["filter"][1])
        self.assertNotIn("<key", kwargs["filter"][1])
        self.assertNotIn("Vlan", kwargs["filter"][1])
        self.assertNotIn("Loopback", kwargs["filter"][1])

    def test_access_vlan_30_found(self):
        result, _ = self._check(_native(_port("FortyGigabitEthernet", "1/0/5", _access(30))))
        self.assertTrue(result["found"])
        self.assertIn("FortyGigabitEthernet1/0/5: access VLAN 30", result["findings"][0])

    def test_new_and_legacy_switchport_trees_give_one_finding(self):
        new = f'<switchport-config><switchport>{_access(999)}</switchport-config>'.replace("</switchport-config>", "</switchport></switchport-config>")
        legacy = f'<switchport><access xmlns="{_SW}"><vlan><vlan>999</vlan></vlan></access></switchport>'
        port = f"<FortyGigabitEthernet><name>1/0/7</name>{new}{legacy}<shutdown/></FortyGigabitEthernet>"
        result, _ = self._check(_native(port))
        self.assertEqual(result["findings"], ["FortyGigabitEthernet1/0/7: access VLAN 999, mode access"])

    def test_app_gigabit_port_counts(self):
        result, _ = self._check(_native(_port("AppGigabitEthernet", "1/0/1", _access(30))))
        self.assertTrue(result["found"])

    def test_vlan_1_only_not_found(self):
        sp = f'<access xmlns="{_SW}"><vlan><vlan>1</vlan></vlan></access>'
        result, _ = self._check(_native(_port("GigabitEthernet", "1/0/2", sp)))
        self.assertFalse(result["found"])

    def test_mode_access_alone_found(self):
        sp = f'<mode xmlns="{_SW}"><access/></mode>'
        result, _ = self._check(_native(_port("GigabitEthernet", "1/0/3", sp)))
        self.assertTrue(result["found"])
        self.assertIn("mode access", result["findings"][0])

    def test_trunk_found(self):
        sp = (f'<mode xmlns="{_SW}"><trunk/></mode>'
              f'<trunk xmlns="{_SW}"><allowed><vlan-v2><vlan-choices><vlans>10,20</vlans></vlan-choices></vlan-v2></allowed></trunk>')
        result, _ = self._check(_native(_port("TenGigabitEthernet", "1/1/1", sp)))
        self.assertTrue(result["found"])
        self.assertIn("mode trunk", result["findings"][0])
        self.assertIn("trunk allowed VLANs 10,20", result["findings"][0])

    def test_trunk_allowed_list_alone_found(self):
        sp = f'<trunk xmlns="{_SW}"><allowed><vlan><vlans>10</vlans></vlan></allowed></trunk>'
        result, _ = self._check(_native(_port("TenGigabitEthernet", "1/1/2", sp)))
        self.assertTrue(result["found"])

    def test_channel_group_found(self):
        cg = (f'<channel-group xmlns="{_ETH}">'
              "<number>5</number><mode>active</mode></channel-group>")
        result, _ = self._check(_native(_port("TenGigabitEthernet", "1/1/3", extra=cg)))
        self.assertTrue(result["found"])
        self.assertEqual(result["findings"], ["TenGigabitEthernet1/1/3: channel-group 5"])

    def test_port_channel_found(self):
        result, _ = self._check(_native(_port("Port-channel", "5")))
        self.assertTrue(result["found"])
        self.assertEqual(result["findings"], ["Port-channel5"])

    def test_mgmt_port_ignored_by_vrf_and_by_name(self):
        by_vrf = _port("GigabitEthernet", "1/0/9", _access(30),
                       extra='<vrf><forwarding>Mgmt-vrf</forwarding></vrf>')
        by_name = _port("GigabitEthernet", "0/0", _access(30))
        result, _ = self._check(_native(by_vrf + by_name))
        self.assertFalse(result["found"])

    def test_description_alone_does_not_count(self):
        result, _ = self._check(_native(_port("GigabitEthernet", "1/0/4", extra="<description>uplink</description>")))
        self.assertFalse(result["found"])

    def test_svi_and_loopback_ignored(self):
        extra = _port("Vlan", "10", _access(30)) + _port("Loopback", "0", _access(30))
        result, _ = self._check(_native(extra))
        self.assertFalse(result["found"])

    def test_aaa_new_model_found(self):
        aaa = '<aaa><new-model xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-aaa"/></aaa>'
        result, _ = self._check(_native(extra=aaa))
        self.assertTrue(result["found"])
        self.assertEqual(result["findings"], ["AAA: aaa new-model"])

    def test_aaa_entries_found(self):
        ns = "http://cisco.com/ns/yang/Cisco-IOS-XE-aaa"
        aaa = (f'<aaa><authentication xmlns="{ns}"><login><name>default</name></login></authentication>'
               f'<authorization xmlns="{ns}"><exec><name>default</name></exec></authorization>'
               f'<accounting xmlns="{ns}"><exec><name>default</name></exec></accounting>'
               f'<group xmlns="{ns}"><server><tacacs-plus><name>grp</name></tacacs-plus></server></group>'
               f'<session-id xmlns="{ns}">common</session-id></aaa>')
        result, _ = self._check(_native(extra=aaa))
        self.assertEqual(result["findings"], ["AAA: authentication", "AAA: authorization",
                                              "AAA: accounting", "AAA: group server"])

    def test_aaa_session_id_alone_not_found(self):
        aaa = '<aaa><session-id xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-aaa">common</session-id></aaa>'
        result, _ = self._check(_native(extra=aaa))
        self.assertFalse(result["found"])

    def test_tacacs_server_found_count_only(self):
        servers = "".join(f'<server xmlns="{_AAA}"><name>tac{i}</name></server>' for i in range(3))
        result, _ = self._check(_native(extra=f'<tacacs>{servers}</tacacs>'))
        self.assertTrue(result["found"])
        self.assertEqual(result["findings"], ["TACACS servers: 3"])
        self.assertNotIn("tac0", json.dumps(result))

    def test_output_never_contains_key_text(self):
        servers = (f'<server xmlns="{_AAA}"><name>tac1</name><address><ipv4>192.0.2.10</ipv4></address>'
                   f"<key><key>{FAKE_KEY}</key><key-type>7</key-type></key></server>")
        aaa = (f'<aaa><new-model xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-aaa"/>'
               f'<group xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-aaa"><server><tacacs-plus><name>g</name>'
               f'<key>{FAKE_KEY}</key></tacacs-plus></server></group></aaa>')
        port = _port("GigabitEthernet", "1/0/6", _access(30), extra=f"<description>{FAKE_KEY}</description>")
        result, _ = self._check(_native(port, f'<tacacs>{servers}</tacacs>{aaa}'))
        self.assertTrue(result["found"])
        out = json.dumps(result)
        self.assertNotIn(FAKE_KEY, out)
        self.assertNotIn("192.0.2.10", out)
        self.assertEqual(set(result), {"success", "host", "device_name", "found", "findings", "findings_total"})

    def test_findings_capped_with_full_total(self):
        ports = "".join(_port("GigabitEthernet", f"1/0/{i}", _access(30)) for i in range(1, 31))
        result, _ = self._check(_native(ports))
        self.assertEqual(len(result["findings"]), 20)
        self.assertEqual(result["findings_total"], 30)

    def test_cap_keeps_aaa_and_tacacs_first(self):
        ports = "".join(_port("GigabitEthernet", f"1/0/{i}", _access(30)) for i in range(1, 26))
        extra = ('<aaa><new-model xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-aaa"/></aaa>'
                 f'<tacacs><server xmlns="{_AAA}"><name>t1</name></server></tacacs>')
        result, _ = self._check(_native(_port("Port-channel", "5") + ports, extra))
        self.assertEqual(result["findings_total"], 28)
        self.assertEqual(len(result["findings"]), 20)
        self.assertEqual(result["findings"][:3], ["AAA: aaa new-model", "TACACS servers: 1", "Port-channel5"])
        self.assertTrue(result["found"])

    def test_natural_order(self):
        ports = "".join(_port("FortyGigabitEthernet", n, _access(30)) for n in ("1/0/10", "1/0/2", "1/0/1"))
        pcs = _port("Port-channel", "10") + _port("Port-channel", "5")
        result, _ = self._check(_native(ports + pcs))
        names = [f.split(":")[0] for f in result["findings"]]
        self.assertEqual(names, ["Port-channel5", "Port-channel10", "FortyGigabitEthernet1/0/1",
                                 "FortyGigabitEthernet1/0/2", "FortyGigabitEthernet1/0/10"])

    def test_nxos_not_supported(self):
        result, m = self._check(_native(), [NXOS_CAP])
        self.assertFalse(result["success"])
        self.assertEqual(result["error_type"], "NotSupported")
        m.get_config.assert_not_called()

    def test_rpc_error_fails_closed(self):
        m = MagicMock()
        m.server_capabilities = [IOSXE_CAP]
        m.get_config.side_effect = _make_rpc_error("operation-failed")
        session = MagicMock()
        session.__enter__.return_value = m
        with patch.object(main, "_session", return_value=session):
            result = main.existing_config_check({"host": "192.0.2.1"}, MagicMock())
        self.assertFalse(result["success"])
        self.assertNotIn("found", result)

    def test_unparsable_reply_fails_closed(self):
        result, _ = self._check("not xml")
        self.assertFalse(result["success"])
        self.assertNotIn("found", result)

    def test_filter_namespaces(self):
        root = etree.fromstring(main._EXISTING_CONFIG_FILTER)
        ns = lambda name: {etree.QName(e).namespace for e in root.iter() if etree.QName(e).localname == name}
        native = {_NATIVE}
        self.assertEqual(ns("channel-group"), {_ETH})
        self.assertEqual(ns("tacacs"), {_NATIVE})
        for name in ("native", "interface", "aaa", "switchport-config", "vrf", "Port-channel", "GigabitEthernet"):
            self.assertTrue(ns(name) <= native | {None} and ns(name), name)
        self.assertEqual(ns("server"), {_AAA})

    def test_registered_in_dispatch(self):
        self.assertIs(main._DISPATCH["netconf-existing-config-check"], main.existing_config_check)


class ChunkedPayloadTests(unittest.TestCase):
    """config_xml split over config_xml_part_2..40 (one command-line argument cannot exceed 128 KiB) and the
    payload_check_only mode. Everything is decided before any device connection."""

    CONN = {"host": "192.0.2.1", "lock_timeout": 1, "lock_poll_interval": 0.1, "device_name": "dev1"}

    @staticmethod
    def _args(parts=None, check_only=None, **kw):
        """A Namespace like main() builds (parts = list of strings: config_xml, part_2, ...)."""
        import argparse
        ns = argparse.Namespace(config_xml=None, config_xml_parts=None, payload_check_only=check_only,
                                expect_running_hash=None, confirm_timeout=None, force_discard=False, diff=True)
        for n in range(2, 41):
            setattr(ns, f"config_xml_part_{n}", None)
        for i, part in enumerate(parts or [], start=1):
            setattr(ns, "config_xml" if i == 1 else f"config_xml_part_{i}", part)
        for k, v in kw.items():
            setattr(ns, k, v)
        return ns

    XML = "<config><a>1</a><b>2</b><c>3</c></config>"
    PARTS = ["<config><a>1</a>", "<b>2</b>", "<c>3</c></config>"]

    # ---- assembly
    def test_legacy_mode_returns_config_xml_exactly_and_does_not_parse_it(self):
        for text in (self.XML, "not xml at all", "  <config/>\n"):
            self.assertEqual(main._assemble_config_xml(self._args([text])), (text, 1))
        self.assertEqual(main._assemble_config_xml(self._args()), ("", 1))

    def test_part_without_count_fails_closed(self):
        with self.assertRaises(main.PayloadAssemblyError) as cm:
            main._assemble_config_xml(self._args([self.XML, "<b/>"]))
        self.assertIn("config_xml_part_2", str(cm.exception))

    def test_parts_are_joined_in_order(self):
        self.assertEqual(main._assemble_config_xml(self._args(self.PARTS, config_xml_parts="3")), (self.XML, 3))
        self.assertEqual(main._assemble_config_xml(self._args(self.PARTS, config_xml_parts=3)), (self.XML, 3))
        self.assertEqual(main._assemble_config_xml(self._args([self.XML], config_xml_parts="1")), (self.XML, 1))

    def test_count_must_be_an_integer_between_1_and_40(self):
        for bad in ("0", "41", "-1", "abc", "2.5", True, 0, 41):
            with self.assertRaises(main.PayloadAssemblyError, msg=repr(bad)):
                main._assemble_config_xml(self._args(self.PARTS, config_xml_parts=bad))

    def test_missing_or_empty_part_is_named(self):
        for parts, which in (([self.PARTS[0], "", self.PARTS[2]], "part 2 of 3"), ([self.PARTS[0], self.PARTS[1]], "part 3 of 3"),
                             ([None, self.PARTS[1], self.PARTS[2]], "part 1 of 3")):
            with self.assertRaises(main.PayloadAssemblyError) as cm:
                main._assemble_config_xml(self._args(parts, config_xml_parts="3"))
            self.assertIn(which, str(cm.exception))

    def test_part_beyond_the_count_fails(self):
        args = self._args(self.PARTS, config_xml_parts="3", config_xml_part_7="<x/>")
        with self.assertRaises(main.PayloadAssemblyError) as cm:
            main._assemble_config_xml(args)
        self.assertIn("config_xml_part_7", str(cm.exception))

    def test_part_not_ending_with_gt_fails(self):
        with self.assertRaises(main.PayloadAssemblyError) as cm:
            main._assemble_config_xml(self._args(["<config><a>1</a", "><b/></config>"], config_xml_parts="2"))
        self.assertIn("part 1 of 2", str(cm.exception))

    def test_joined_must_be_wellformed_xml_with_config_root(self):
        for parts in (["<config><a>", "</config>"], ["<root><a/>", "</root>"], ["<config><a/>", "<b/></config>trailing"]):
            with self.assertRaises(main.PayloadAssemblyError, msg=parts):
                main._assemble_config_xml(self._args(parts, config_xml_parts="2"))
        ns = ["<config xmlns=\"urn:x\"><a/>", "</config>"]
        self.assertEqual(main._assemble_config_xml(self._args(ns, config_xml_parts="2"))[1], 2)

    def test_damaged_character_fails_closed_in_parts_mode_only(self):
        with self.assertRaises(main.PayloadAssemblyError) as cm:
            main._assemble_config_xml(self._args(["<config><a>caf\ufffd</a>", "</config>"], config_xml_parts="2"))
        self.assertIn("U+FFFD", str(cm.exception))
        # legacy mode is exactly as before: config_xml is passed on untouched
        legacy = "<config><a>caf\ufffd</a></config>"
        self.assertEqual(main._assemble_config_xml(self._args([legacy])), (legacy, 1))

    def test_error_text_never_carries_config_content(self):
        secret = "SECRET-VALUE-123"
        with self.assertRaises(main.PayloadAssemblyError) as cm:
            main._assemble_config_xml(self._args([f"<config><k>{secret}</k>", "</oops>"], config_xml_parts="2"))
        self.assertNotIn(secret, str(cm.exception))

    # ---- both ops: failure before any connection
    def _no_device(self):
        return patch.object(main, "_session"), patch.object(main.manager, "connect")

    def test_bad_assembly_fails_without_connecting_on_both_ops(self):
        for op in (main.preview_config, main.send_config_xml):
            for check_only in (None, True):
                args = self._args([self.PARTS[0], "", self.PARTS[2]], config_xml_parts="3", check_only=check_only)
                sess, conn = self._no_device()
                with sess as s, conn as c:
                    r = op(self.CONN, args)
                s.assert_not_called()
                c.assert_not_called()
                self.assertFalse(r["success"])
                self.assertEqual(r["error_type"], "PayloadAssemblyError")
                self.assertFalse(r["committed"])
                self.assertIn("part 2 of 3", r["error"])
                self.assertEqual(r["host"], "192.0.2.1")

    # ---- payload_check_only
    def test_check_only_answers_without_connecting_and_echoes_nothing(self):
        text = "<config><k>$GATEWAYSECRET_(one)</k></config>"
        for op, has_hash in ((main.preview_config, True), (main.send_config_xml, False)):
            args = self._args(["<config>", "<k>$GATEWAYSECRET_(one)</k>", "</config>"], config_xml_parts=3, check_only=True)
            sess, conn = self._no_device()
            with sess as s, conn as c:
                r = op(self.CONN, args)
            s.assert_not_called()
            c.assert_not_called()
            self.assertEqual(set(r), {"success", "payload_check_only", "payload", "unresolved_placeholders"})
            self.assertTrue(r["success"] and r["payload_check_only"] is True)
            self.assertEqual(r["unresolved_placeholders"], 1)
            self.assertEqual(r["payload"]["parts"], 3)
            self.assertEqual(r["payload"]["length"], len(text))
            self.assertEqual("sha256" in r["payload"], has_hash)
            if has_hash:
                import hashlib
                self.assertEqual(r["payload"]["sha256"], hashlib.sha256(text.encode()).hexdigest())
            self.assertNotIn("GATEWAYSECRET", json.dumps(r))

    def test_check_only_legacy_mode_and_empty_config(self):
        r = main.preview_config(self.CONN, self._args([self.XML], check_only=True))
        self.assertEqual((r["success"], r["payload"]["parts"], r["payload"]["length"], r["unresolved_placeholders"]),
                         (True, 1, len(self.XML), 0))
        r = main.send_config_xml(self.CONN, self._args([], check_only=True))
        self.assertFalse(r["success"])
        self.assertIn("config_xml is required", r["error"])

    def test_check_only_counts_resolved_secret_as_zero(self):
        r = main.send_config_xml(self.CONN, self._args(self.PARTS, config_xml_parts=3, check_only=True))
        self.assertEqual(r["unresolved_placeholders"], 0)

    # ---- the ops get the joined text; legacy is untouched
    def test_ops_receive_exactly_the_assembled_text(self):
        for name, op, has_hash in (("_preview_config", main.preview_config, True), ("_send_config_xml", main.send_config_xml, False)):
            with patch.object(main, name, return_value={"success": True, "x": 1}) as inner:
                r = op(self.CONN, self._args(self.PARTS, config_xml_parts="3"))
            self.assertEqual(inner.call_args[0][2], self.XML)
            self.assertEqual(r["payload"]["parts"], 3)
            self.assertEqual(r["payload"]["length"], len(self.XML))
            self.assertEqual("sha256" in r["payload"], has_hash)
            self.assertEqual(r["x"], 1)

    def test_legacy_single_config_xml_reaches_the_op_unchanged(self):
        odd = "<config>\n  <a>  é中文 -x </a>\n</config>\n"
        for name, op in (("_preview_config", main.preview_config), ("_send_config_xml", main.send_config_xml)):
            args = self._args([odd])
            with patch.object(main, name, return_value={"success": True}) as inner:
                r = op(self.CONN, args)
            self.assertIs(inner.call_args[0][2], odd)
            self.assertEqual(r["payload"], dict(parts=1, length=len(odd), **({"sha256": r["payload"]["sha256"]} if "sha256" in r["payload"] else {})))

    def test_push_sends_the_same_bytes_to_the_device_in_legacy_and_parts_mode(self):
        sent = []
        for args in (self._args([self.XML]), self._args(self.PARTS, config_xml_parts="3")):
            m = MagicMock()
            m.server_capabilities = ["urn:ietf:params:netconf:capability:candidate:1.0"]
            session = MagicMock()
            session.__enter__.return_value = m
            with patch.object(main, "_session", return_value=session), \
                 patch.object(main, "_acquire_candidate_lock", return_value=0.0):
                r = main.send_config_xml(self.CONN, args)
            self.assertTrue(r["success"], r)
            self.assertNotIn("sha256", r["payload"])
            sent.append(m.edit_config.call_args.kwargs["config"])
        self.assertEqual(sent[0], self.XML)
        self.assertEqual(sent[0], sent[1])

    def test_unresolved_placeholder_guard_runs_on_the_joined_text(self):
        # the placeholder straddles nothing here, but it is only in part 2: the guard must still see it
        args = self._args(["<config><a/>", "<k>$GATEWAYSECRET_(x)</k></config>"], config_xml_parts=2)
        sess, conn = self._no_device()
        with sess as s, conn as c:
            r = main.send_config_xml(self.CONN, args)
        s.assert_not_called()
        self.assertEqual(r["error_type"], "UnresolvedSecretPlaceholder")
        self.assertEqual(r["payload"]["parts"], 2)
        self.assertNotIn("sha256", r["payload"])

    def test_failure_results_from_the_op_carry_payload(self):
        with patch.object(main, "_send_config_xml", return_value={"success": False, "error": "boom"}):
            r = main.send_config_xml(self.CONN, self._args([self.XML]))
        self.assertEqual(r["payload"], {"parts": 1, "length": len(self.XML)})

    # ---- argparse
    def test_argparse_takes_the_new_flags_and_normalizes_them(self):
        argv = ["--op", "netconf-send-config-xml", "--config_xml", "<config><a/>", "--config_xml_part_2", "</config>",
                "--config_xml_parts", "2", "--payload_check_only", "true"]
        args = main.build_parser().parse_args(argv)
        main._normalize_args(args)
        self.assertEqual(main._assemble_config_xml(args), ("<config><a/></config>", 2))
        self.assertIs(args.payload_check_only, True)
        empty = main.build_parser().parse_args(["--op", "netconf-send-config-xml", "--config_xml_parts", "",
                                                "--config_xml_part_9", "", "--payload_check_only", "false"])
        main._normalize_args(empty)
        self.assertIsNone(empty.config_xml_parts)
        self.assertIsNone(empty.config_xml_part_9)
        self.assertIs(empty.payload_check_only, False)
        bare = main.build_parser().parse_args(["--op", "netconf-send-config-xml", "--payload_check_only"])
        main._normalize_args(bare)
        self.assertIs(bare.payload_check_only, True)
        default = main.build_parser().parse_args(["--op", "netconf-send-config-xml"])
        main._normalize_args(default)
        self.assertIs(default.payload_check_only, False)

    def test_main_answers_payload_check_only_without_device_credentials(self):
        import io
        import contextlib
        argv = ["main.py", "--op", "netconf-preview-config", "--config_xml", "<config/>", "--payload_check_only", "true"]
        for op, argv_op in (("netconf-preview-config", None), ("netconf-send-config-xml", "netconf-send-config-xml")):
            a = list(argv)
            if argv_op:
                a[2] = argv_op
            buf = io.StringIO()
            with patch.object(sys, "argv", a), patch.object(main, "_read_stdin_inventory", return_value=None), \
                 patch.object(main, "_session") as session, contextlib.redirect_stdout(buf):
                code = main.main()
            session.assert_not_called()
            out = json.loads(buf.getvalue())
            self.assertEqual((code, out["success"], out["payload_check_only"], out["payload"]["length"]), (0, True, True, 9))
        # without payload_check_only the missing credentials still stop the call
        with patch.object(sys, "argv", ["main.py", "--op", "netconf-preview-config", "--config_xml", "<config/>"]), \
             patch.object(main, "_read_stdin_inventory", return_value=None):
            with self.assertRaises(SystemExit):
                main.main()

    def test_services_yml_declares_the_new_params_on_both_services(self):
        import pathlib
        try:
            import yaml
        except ImportError:
            self.skipTest('PyYAML not installed')
        doc = yaml.safe_load((pathlib.Path(__file__).parent / "services.yml").read_text())
        decos = {d["name"]: d["schema"]["properties"] for d in doc["decorators"]}
        for name in ("netconf-preview-config-input", "netconf-send-config-xml-input"):
            props = decos[name]
            self.assertEqual(props["config_xml_parts"]["type"], "integer")
            self.assertEqual(props["payload_check_only"]["type"], "string")
            self.assertEqual(props["payload_check_only"]["enum"], ["", "true", "false"])
            self.assertNotIn("default", props["payload_check_only"])
            for n in range(2, 41):
                self.assertEqual(props[f"config_xml_part_{n}"]["type"], "string")
            self.assertNotIn("config_xml_part_41", props)

    def test_services_yml_names_no_repository_of_its_own(self):
        """services.yml carries no repositories block: every service names the gateway's own repository entry and a
        working-directory, every service has its decorator, and every op name maps to a driver operation."""
        import pathlib
        try:
            import yaml
        except ImportError:
            self.skipTest('PyYAML not installed')
        doc = yaml.safe_load((pathlib.Path(__file__).parent / "services.yml").read_text())
        self.assertNotIn("repositories", doc)
        decos = {d["name"] for d in doc["decorators"]}
        self.assertEqual(len(doc["services"]), 10)
        self.assertEqual(len(decos), 10)
        for s in doc["services"]:
            self.assertEqual(s["repository"], "YOUR-GATEWAY-REPOSITORY")
            self.assertIn("working-directory", s)
            self.assertEqual(s["filename"], "main.py")
            self.assertIn(s["decorator"], decos)
            self.assertEqual(s["runtime"]["env"]["NETCONF_OP"], s["name"])
            self.assertIn(s["name"], main._DISPATCH)


class StackwiseVirtualGuardTests(unittest.TestCase):
    """StackWise Virtual ports (running carries native/interface/<Type>/stackwise-virtual) are never touched. The shape is an
    example StackWise Virtual pair: FortyGigabitEthernet 1/0/24 (link), 1/0/23 and 1/0/13 (dual-active-detection)."""

    NS = "http://cisco.com/ns/yang/Cisco-IOS-XE-native"
    RUNNING = f"""<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><native xmlns="{NS}"><interface>
      <FortyGigabitEthernet><name>1/0/24</name><stackwise-virtual><link>1</link></stackwise-virtual></FortyGigabitEthernet>
      <FortyGigabitEthernet><name>1/0/23</name><stackwise-virtual><dual-active-detection/></stackwise-virtual></FortyGigabitEthernet>
      <FortyGigabitEthernet><name>1/0/13</name><stackwise-virtual><dual-active-detection/></stackwise-virtual></FortyGigabitEthernet>
      <FortyGigabitEthernet><name>1/0/5</name><description>x</description></FortyGigabitEthernet>
      </interface></native></data>"""
    CONN = {"host": "192.0.2.1", "lock_timeout": 1, "lock_poll_interval": 0.1, "device_name": "dev1"}

    @staticmethod
    def cfg(*entries):
        body = "".join(f"<{k}><name>{n}</name><description>d</description></{k}>" for k, n in entries)
        return f'<config><native xmlns="{StackwiseVirtualGuardTests.NS}"><interface>{body}</interface></native></config>'

    def session(self, running=None, error=None):
        m = MagicMock()
        m.server_capabilities = ["urn:ietf:params:netconf:capability:candidate:1.0"]
        if error is not None:
            m.get_config.side_effect = error
        else:
            m.get_config.return_value = MagicMock(data_xml=self.RUNNING if running is None else running)
        s = MagicMock()
        s.__enter__.return_value = m
        return m, s

    def run_op(self, op, config, parts=None, **kw):
        m, s = self.session(**kw)
        args = ChunkedPayloadTests._args(parts or [config], config_xml_parts=len(parts) if parts else None,
                                         expect_running_hash=None, confirm_timeout=None)
        with patch.object(main, "_session", return_value=s), \
             patch.object(main, "_acquire_candidate_lock", return_value=0.0) as lock, \
             patch.object(main, "_start_background_render") as render:
            return op(self.CONN, args), m, lock, render

    def assert_refused(self, r, m, lock, render, ports):
        self.assertFalse(r["success"])
        self.assertEqual(r["error_type"], "StackwiseVirtualPort")
        self.assertFalse(r["committed"])
        self.assertEqual(r["protected_ports"], ports)
        for p in ports:
            self.assertIn(p, r["error"])
        self.assertIn("excludeConfig", r["error"])
        self.assertIn("Nothing was staged or committed.", r["error"])
        lock.assert_not_called()
        render.assert_not_called()
        m.edit_config.assert_not_called()
        m.lock.assert_not_called()
        m.commit.assert_not_called()

    def test_touching_a_stackwise_port_is_refused_before_lock_and_edit(self):
        for op in (main.preview_config, main.send_config_xml):
            r, m, lock, render = self.run_op(op, self.cfg(("FortyGigabitEthernet", "1/0/24")))
            self.assert_refused(r, m, lock, render, ["FortyGigabitEthernet1/0/24"])
            self.assertEqual(r["payload"]["parts"], 1)

    def test_all_six_kinds_listed_in_payload_order(self):
        cfg = self.cfg(("FortyGigabitEthernet", "1/0/5"), ("FortyGigabitEthernet", "1/0/23"), ("FortyGigabitEthernet", "1/0/24"),
                       ("FortyGigabitEthernet", "1/0/13"))
        r, m, lock, render = self.run_op(main.send_config_xml, cfg)
        self.assert_refused(r, m, lock, render, ["FortyGigabitEthernet1/0/23", "FortyGigabitEthernet1/0/24", "FortyGigabitEthernet1/0/13"])

    def test_filter_is_the_proven_name_selection_form_built_from_the_payload(self):
        cfg = self.cfg(("FortyGigabitEthernet", "1/0/5"), ("Port-channel", "5"), ("Vlan", "40"))
        m, s = self.session()
        self.assertIsNone(main._stackwise_guard(m, self.CONN, "d", cfg))
        kw = m.get_config.call_args.kwargs
        self.assertEqual(kw["source"], "running")
        self.assertEqual(kw["filter"], ("subtree", f'<native xmlns="{self.NS}"><interface><FortyGigabitEthernet><name>1/0/5</name>'
                                        '</FortyGigabitEthernet><Port-channel><name>5</name></Port-channel><Vlan><name>40</name></Vlan>'
                                        '</interface></native>'))
        self.assertNotIn("stackwise-virtual", kw["filter"][1])

    def test_only_non_stackwise_ports_proceed_exactly_as_before(self):
        cfg = self.cfg(("FortyGigabitEthernet", "1/0/5"), ("FortyGigabitEthernet", "2/0/1"))
        m, s = self.session()
        with patch.object(main, "_session", return_value=s), patch.object(main, "_acquire_candidate_lock", return_value=0.0):
            r = main.send_config_xml(self.CONN, ChunkedPayloadTests._args([cfg], expect_running_hash=None, confirm_timeout=None))
        self.assertTrue(r["success"], r)
        self.assertEqual(m.edit_config.call_args.kwargs["config"], cfg)
        # two reads: the guard's filtered one, then the unfiltered refused-commit baseline
        self.assertEqual(m.get_config.call_count, 2)

    def test_mix_of_types_only_the_stackwise_one_is_named(self):
        cfg = self.cfg(("Port-channel", "5"), ("FortyGigabitEthernet", "1/0/24"), ("Vlan", "40"), ("TenGigabitEthernet", "1/0/1"))
        r, m, lock, render = self.run_op(main.preview_config, cfg)
        self.assert_refused(r, m, lock, render, ["FortyGigabitEthernet1/0/24"])

    def test_stackwise_on_another_type_is_found_too(self):
        running = f'<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><native xmlns="{self.NS}"><interface><TenGigabitEthernet><name>1/0/1</name><stackwise-virtual><link>2</link></stackwise-virtual></TenGigabitEthernet></interface></native></data>'
        r, m, lock, render = self.run_op(main.send_config_xml, self.cfg(("TenGigabitEthernet", "1/0/1")), running=running)
        self.assert_refused(r, m, lock, render, ["TenGigabitEthernet1/0/1"])

    def test_parts_mode_is_checked_on_the_joined_config(self):
        cfg = self.cfg(("FortyGigabitEthernet", "1/0/5"), ("FortyGigabitEthernet", "1/0/24"))
        cut = cfg.index("<FortyGigabitEthernet><name>1/0/24")
        for op in (main.preview_config, main.send_config_xml):
            r, m, lock, render = self.run_op(op, cfg, parts=[cfg[:cut], cfg[cut:]])
            self.assert_refused(r, m, lock, render, ["FortyGigabitEthernet1/0/24"])
            self.assertEqual(r["payload"]["parts"], 2)

    def test_a_failed_or_unparseable_running_read_refuses(self):
        for kw in (dict(error=RuntimeError("rpc timeout")), dict(running="not xml"), dict(running="")):
            for op in (main.preview_config, main.send_config_xml):
                r, m, lock, render = self.run_op(op, self.cfg(("FortyGigabitEthernet", "1/0/5")), **kw)
                self.assertFalse(r["success"])
                self.assertEqual((r["error_type"], r["committed"]), ("StackwiseVirtualPort", False))
                self.assertNotIn("protected_ports", r)
                self.assertIn("refusing", r["error"])
                lock.assert_not_called()
                m.edit_config.assert_not_called()

    def test_nxos_and_legacy_payloads_do_no_read(self):
        nx = '<config><System xmlns="http://cisco.com/ns/nxos"><name>sw</name></System></config>'
        for cfg in (nx, "<config/>", "<a>1</a>"):
            m, s = self.session()
            self.assertIsNone(main._stackwise_guard(m, self.CONN, "d", cfg))
            m.get_config.assert_not_called()

    def test_entries_of_the_native_namespace_only(self):
        other = '<config><interface xmlns="urn:other"><FortyGigabitEthernet><name>1/0/24</name></FortyGigabitEthernet></interface></config>'
        self.assertEqual(main._payload_interfaces(other), [])
        self.assertEqual(main._payload_interfaces(self.cfg(("A", "1"), ("A", "1"), ("B", "2"))), [("A", "1"), ("B", "2")])

    def test_preview_timings_name_the_step(self):
        m, s = self.session()
        args = ChunkedPayloadTests._args([self.cfg(("FortyGigabitEthernet", "1/0/24"))], force_discard=False, diff=True)
        seen = []
        real = main._Steps.lap
        with patch.object(main, "_session", return_value=s), patch.object(main._Steps, "lap", lambda self_, n: (seen.append(n), real(self_, n))[1]):
            main.preview_config(self.CONN, args)
        self.assertIn("stackwise_guard", seen)


class FormatForHumansTests(unittest.TestCase):
    def test_is_alive_returns_full_json_including_version(self):
        result = {"success": True, "alive": True, "host": "192.0.2.1", "output": "17.15"}
        self.assertEqual(json.loads(main._format_for_humans(result, "netconf-is-alive")), result)


# ---------------------------------------------------------------------------
# Optional read-only features: check_tacacs (is-alive) and spare_ports (existing-config-check)
# ---------------------------------------------------------------------------
import argparse as _argparse

_AAA_OPER = "http://cisco.com/ns/yang/Cisco-IOS-XE-aaa-oper"
_IF_OPER = "http://cisco.com/ns/yang/Cisco-IOS-XE-interfaces-oper"
_VERSION_REPLY = ('<data><native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native">'
                  '<version>17.15</version></native></data>')


def _tacacs_entry(group="grp1", addr="192.0.2.10", port=49, sent=5, recv=5, timeouts=0, failures=0):
    return (f"<aaa-tacacs-stats><group-name>{group}</group-name><tacacs-server-address>{addr}</tacacs-server-address>"
            f"<port>{port}</port><messages-sent>{sent}</messages-sent><messages-received>{recv}</messages-received>"
            f"<connection-timeouts>{timeouts}</connection-timeouts><connection-failures>{failures}</connection-failures>"
            "</aaa-tacacs-stats>")


def _tacacs_reply(*entries):
    return f'<data><aaa-data xmlns="{_AAA_OPER}">{"".join(entries)}</aaa-data></data>'


class IsAliveTacacsTests(unittest.TestCase):
    def _run(self, args, tacacs_reply=None, tacacs_error=None, caps=None, version_reply=_VERSION_REPLY):
        m = MagicMock()
        m.server_capabilities = caps if caps is not None else [IOSXE_CAP]

        def fake_get(filter=None):
            if "aaa-oper" in filter[1]:
                if tacacs_error is not None:
                    raise tacacs_error
                return MagicMock(data_xml=tacacs_reply)
            return MagicMock(data_xml=version_reply)
        m.get.side_effect = fake_get
        session = MagicMock()
        session.__enter__.return_value = m
        with patch.object(main, "_session", return_value=session):
            return main.is_alive({"host": "192.0.2.1", "device_name": "sw-test-01"}, args), m

    def test_default_off_result_identical_and_no_extra_read(self):
        reference, m = self._run(MagicMock())
        self.assertEqual(m.get.call_count, 1)
        for args in (_argparse.Namespace(), _argparse.Namespace(check_tacacs=None),
                     _argparse.Namespace(check_tacacs=""), _argparse.Namespace(check_tacacs="false"),
                     _argparse.Namespace(check_tacacs="0"), _argparse.Namespace(check_tacacs=False)):
            result, m = self._run(args)
            self.assertEqual(result, reference)
            self.assertNotIn("tacacs", result)
            self.assertEqual(m.get.call_count, 1)
        self.assertEqual(set(reference), {"success", "alive", "host", "device_name", "output",
                                          "persist_confirmed_commit", "platform", "capabilities",
                                          "base_capabilities"})

    def test_on_values_parse_like_force_discard(self):
        for val in ("true", "True", "1", "yes", True):
            result, _ = self._run(_argparse.Namespace(check_tacacs=val), _tacacs_reply(_tacacs_entry()))
            self.assertIn("tacacs", result)

    def test_answered_and_only_tacacs_key_added(self):
        off, _ = self._run(_argparse.Namespace())
        result, m = self._run(_argparse.Namespace(check_tacacs="true"),
                              _tacacs_reply(_tacacs_entry(recv=0, timeouts=3), _tacacs_entry(addr="192.0.2.11", recv=7)))
        self.assertEqual({k: v for k, v in result.items() if k != "tacacs"}, off)
        self.assertEqual(result["tacacs"]["answered"], True)
        self.assertIsNone(result["tacacs"]["reason"])
        self.assertEqual(result["tacacs"]["servers"][1], {
            "group": "grp1", "address": "192.0.2.11", "port": 49, "messages_sent": 5,
            "messages_received": 7, "connection_timeouts": 0, "connection_failures": 0})
        flt = m.get.call_args.kwargs["filter"]
        self.assertEqual(flt[0], "subtree")
        root = etree.fromstring(flt[1])
        self.assertEqual(etree.QName(root).namespace, _AAA_OPER)
        self.assertEqual(etree.QName(root[0]).localname, "aaa-tacacs-stats")

    def test_none_answered_reports_timeouts(self):
        result, _ = self._run(_argparse.Namespace(check_tacacs="yes"),
                              _tacacs_reply(_tacacs_entry(recv=0, timeouts=2), _tacacs_entry(addr="198.51.100.5", recv=0, timeouts=4)))
        t = result["tacacs"]
        self.assertTrue(result["success"] and result["alive"])
        self.assertFalse(t["answered"])
        self.assertEqual(len(t["servers"]), 2)
        self.assertEqual(t["reason"], "the switch has TACACS servers but none answered (timeouts: 6)")

    def test_rpc_error_fails_closed_and_keeps_alive(self):
        result, _ = self._run(_argparse.Namespace(check_tacacs="true"), tacacs_error=_make_rpc_error("unknown-namespace"))
        self.assertTrue(result["success"] and result["alive"])
        self.assertFalse(result["tacacs"]["answered"])
        self.assertEqual(result["tacacs"]["servers"], [])
        self.assertTrue(result["tacacs"]["reason"])

    def test_generic_error_fails_closed(self):
        result, _ = self._run(_argparse.Namespace(check_tacacs="true"), tacacs_error=OSError("boom"))
        self.assertTrue(result["alive"])
        self.assertFalse(result["tacacs"]["answered"])

    def test_empty_reply_fails_closed(self):
        for reply in (_tacacs_reply(), "<data/>"):
            result, _ = self._run(_argparse.Namespace(check_tacacs="true"), reply)
            self.assertFalse(result["tacacs"]["answered"])
            self.assertEqual(result["tacacs"]["reason"], "no TACACS statistics returned by the device")

    def test_unparsable_reply_fails_closed(self):
        result, _ = self._run(_argparse.Namespace(check_tacacs="true"), "not xml")
        self.assertTrue(result["alive"])
        self.assertFalse(result["tacacs"]["answered"])
        self.assertTrue(result["tacacs"]["reason"])

    def test_nxos_not_attempted(self):
        reply = ('<data><System xmlns="http://cisco.com/ns/yang/cisco-nx-os-device"><showversion-items>'
                 '<nxosVersion>10.5(5)</nxosVersion></showversion-items></System></data>')
        result, m = self._run(_argparse.Namespace(check_tacacs="true"), caps=[NXOS_CAP], version_reply=reply)
        self.assertTrue(result["alive"])
        self.assertFalse(result["tacacs"]["answered"])
        self.assertIn("NX-OS", result["tacacs"]["reason"])
        self.assertEqual(m.get.call_count, 1)

    def test_login_failure_has_no_tacacs_key_and_no_read(self):
        with patch.object(main, "_session", side_effect=main.AuthenticationError("denied")):
            result = main.is_alive({"host": "192.0.2.1"}, _argparse.Namespace(check_tacacs="true"))
        self.assertFalse(result["success"])
        self.assertFalse(result["alive"])
        self.assertNotIn("tacacs", result)

    def test_parser_accepts_flag(self):
        args = main.build_parser().parse_args(["--op", "netconf-is-alive", "--check_tacacs", "true"])
        self.assertTrue(main._flag_on(args, "check_tacacs"))
        self.assertFalse(main._flag_on(main.build_parser().parse_args(["--op", "netconf-is-alive"]), "check_tacacs"))


def _oper(*pairs):
    items = "".join(f"<interface><name>{n}</name><oper-status>{s}</oper-status></interface>" for n, s in pairs)
    return f'<data><interfaces xmlns="{_IF_OPER}">{items}</interfaces></data>'


class SparePortsTests(unittest.TestCase):
    def _check(self, spare, config_xml=None, oper_xml=None, oper_error=None, config_error=None, args=None):
        m = MagicMock()
        m.server_capabilities = [IOSXE_CAP]
        if config_error is not None:
            m.get_config.side_effect = config_error
        else:
            m.get_config.return_value = MagicMock(data_xml=config_xml if config_xml is not None else _native())
        if oper_error is not None:
            m.get.side_effect = oper_error
        else:
            m.get.return_value = MagicMock(data_xml=oper_xml if oper_xml is not None else _oper())
        session = MagicMock()
        session.__enter__.return_value = m
        if args is None:
            args = _argparse.Namespace(spare_ports=spare)
        with patch.object(main, "_session", return_value=session):
            return main.existing_config_check({"host": "192.0.2.1", "device_name": "sw-test-01"}, args), m

    def test_default_off_equivalence(self):
        cfg = _native(_port("FortyGigabitEthernet", "1/0/5", _access(30)))
        reference, m0 = self._check(None, cfg, args=MagicMock())
        for spare in (None, "", " , "):
            result, m = self._check(spare, cfg)
            self.assertEqual(result, reference)
            self.assertNotIn("spare_in_use", result)
            m.get.assert_not_called()
            self.assertEqual(m.get_config.call_args.kwargs["filter"][1], main._EXISTING_CONFIG_FILTER)
        self.assertEqual(set(reference), {"success", "host", "device_name", "found", "findings", "findings_total"})

    def test_findings_unchanged_when_spare_given(self):
        cfg = _native(_port("FortyGigabitEthernet", "1/0/5", _access(30)))
        off, _ = self._check(None, cfg)
        on, _ = self._check("GigabitEthernet1/0/3", cfg)
        self.assertEqual({k: v for k, v in on.items() if k != "spare_in_use"}, off)
        self.assertEqual(on["spare_in_use"], [])

    def test_oper_up_only(self):
        cfg = _native(_port("GigabitEthernet", "1/3"))
        result, m = self._check("GigabitEthernet1/3,GigabitEthernet1/4", cfg,
                                _oper(("GigabitEthernet1/3", "if-oper-state-ready"), ("GigabitEthernet1/4", "if-oper-state-no-pass")))
        self.assertTrue(result["success"])
        self.assertEqual(result["spare_in_use"], [{"name": "GigabitEthernet1/3", "reasons": ["oper up"]}])
        names = [e.text for e in etree.fromstring(m.get.call_args.kwargs["filter"][1]).iter() if etree.QName(e).localname == "name"]
        self.assertEqual(names, ["GigabitEthernet1/3", "GigabitEthernet1/4"])
        self.assertEqual(etree.QName(etree.fromstring(m.get.call_args.kwargs["filter"][1])).namespace, _IF_OPER)

    def test_config_only_each_reason(self):
        cases = [
            ("description", "<description>uplink</description>", "description"),
            ("access", _access(40), None),
            ("trunk", f'<mode xmlns="{_SW}"><trunk/></mode><trunk xmlns="{_SW}"><allowed><vlan><vlans>10,20</vlans></vlan></allowed></trunk>', None),
            ("channel", '<channel-group xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-ethernet"><number>5</number></channel-group>', "channel-group 5"),
            ("ip", "<ip><address><primary><address>192.0.2.9</address><mask>255.255.255.0</mask></primary></address></ip>", "IP address"),
        ]
        expected = {
            "description": ["description"],
            "access": ["access VLAN 40", "mode access"],
            "trunk": ["mode trunk", "trunk allowed VLANs 10,20"],
            "channel": ["channel-group 5"],
            "ip": ["IP address"],
        }
        for label, extra, _ in cases:
            if label in ("access", "trunk"):
                port = _port("GigabitEthernet", "1/4", extra)
            else:
                port = _port("GigabitEthernet", "1/4", extra=extra)
            result, _m = self._check("GigabitEthernet1/4", _native(port), _oper(("GigabitEthernet1/4", "if-oper-state-no-pass")))
            self.assertEqual(result["spare_in_use"], [{"name": "GigabitEthernet1/4", "reasons": expected[label]}], label)

    def test_description_text_never_returned_and_empty_description_ignored(self):
        result, _ = self._check("GigabitEthernet1/4", _native(_port("GigabitEthernet", "1/4", extra="<description>secret-ish text</description>")))
        self.assertNotIn("secret-ish", json.dumps(result))
        result, _ = self._check("GigabitEthernet1/4", _native(_port("GigabitEthernet", "1/4", extra="<description/>")))
        self.assertEqual(result["spare_in_use"], [])

    def test_access_vlan_1_is_not_in_use(self):
        sp = f'<access xmlns="{_SW}"><vlan><vlan>1</vlan></vlan></access>'
        result, _ = self._check("GigabitEthernet1/4", _native(_port("GigabitEthernet", "1/4", sp)))
        self.assertEqual(result["spare_in_use"], [])

    def test_oper_up_and_config_combine_in_order(self):
        cfg = _native(_port("GigabitEthernet", "1/4", _access(40), extra="<description>x</description>"))
        result, _ = self._check("GigabitEthernet1/4", cfg, _oper(("GigabitEthernet1/4", "if-oper-state-ready")))
        self.assertEqual(result["spare_in_use"][0]["reasons"], ["oper up", "description", "access VLAN 40", "mode access"])

    def test_clean_port(self):
        cfg = _native(_port("GigabitEthernet", "1/4"))
        result, _ = self._check("GigabitEthernet1/4", cfg, _oper(("GigabitEthernet1/4", "if-oper-state-no-pass")))
        self.assertTrue(result["success"])
        self.assertEqual(result["spare_in_use"], [])

    def test_two_and_three_part_and_other_types(self):
        cfg = _native(_port("GigabitEthernet", "1/3", extra="<description>a</description>")
                      + _port("GigabitEthernet", "1/0/3", extra="<description>b</description>")
                      + _port("TenGigabitEthernet", "1/1/1", extra="<description>c</description>")
                      + _port("TwentyFiveGigE", "1/0/2", extra="<description>d</description>")
                      + _port("GigabitEthernet", "1/0/30", extra="<description>e</description>"))
        spare = "GigabitEthernet1/3, GigabitEthernet1/0/3,TenGigabitEthernet1/1/1,TwentyFiveGigE1/0/2,GigabitEthernet1/0/4"
        result, _ = self._check(spare, cfg)
        self.assertEqual([p["name"] for p in result["spare_in_use"]],
                         ["GigabitEthernet1/3", "GigabitEthernet1/0/3", "TenGigabitEthernet1/1/1", "TwentyFiveGigE1/0/2"])

    def test_port_absent_from_device_is_not_in_use(self):
        result, _ = self._check("GigabitEthernet9/9/9", _native(_port("GigabitEthernet", "1/0/1", extra="<description>a</description>")))
        self.assertTrue(result["success"])
        self.assertEqual(result["spare_in_use"], [])

    def test_oper_read_failure_fails_closed(self):
        for err in (_make_rpc_error("unknown-namespace"), OSError("boom")):
            result, _ = self._check("GigabitEthernet1/4", oper_error=err)
            self.assertFalse(result["success"])
            self.assertNotIn("spare_in_use", result)
            self.assertNotIn("found", result)

    def test_oper_unparsable_fails_closed(self):
        result, _ = self._check("GigabitEthernet1/4", oper_xml="not xml")
        self.assertFalse(result["success"])
        self.assertNotIn("spare_in_use", result)

    def test_config_read_failure_fails_closed(self):
        result, _ = self._check("GigabitEthernet1/4", config_error=_make_rpc_error("access-denied"))
        self.assertFalse(result["success"])
        self.assertNotIn("spare_in_use", result)

    def test_bad_name_fails_closed_without_connecting(self):
        with patch.object(main, "_session") as sess:
            result = main.existing_config_check({"host": "192.0.2.1"}, _argparse.Namespace(spare_ports="GigabitEthernet1/3,<x/>"))
        self.assertFalse(result["success"])
        sess.assert_not_called()

    def test_extended_filter_is_valid_and_keeps_secrets_out(self):
        _, m = self._check("GigabitEthernet1/4")
        flt = m.get_config.call_args.kwargs["filter"][1]
        root = etree.fromstring(flt)
        names = {etree.QName(e).localname for e in root.iter()}
        self.assertTrue({"description", "ip", "address"} <= names)
        self.assertNotIn("<key", flt)
        self.assertNotIn("password", flt)
        for name in ("lock", "edit_config", "commit"):
            getattr(m, name).assert_not_called()

    def test_parser_accepts_spare_ports(self):
        args = main.build_parser().parse_args(["--op", "netconf-existing-config-check", "--spare_ports", "GigabitEthernet1/3,GigabitEthernet1/4"])
        self.assertEqual(main._parse_spare_ports(args), ["GigabitEthernet1/3", "GigabitEthernet1/4"])


class CommitTimeoutTests(unittest.TestCase):
    """IE3500 live: a commit hung, then discard + unlock on the SAME stuck session each waited the
    full timeout (931 s instead of ~300 s). After a timeout nothing more is sent on that session;
    one kill-session from a fresh session decides session_freed."""

    CAPS = ["urn:ietf:params:netconf:capability:candidate:1.0",
            "urn:ietf:params:netconf:capability:validate:1.0"]
    CONN = {"host": "192.0.2.1", "port": 830, "user": "u", "password": "p", "timeout": 300,
            "lock_timeout": 1, "lock_poll_interval": 0.1}

    def _run(self, commit_error=None, edit_error=None, validate_error=None, confirm_timeout=None,
             kill=(True, None)):
        m = MagicMock()
        m.session_id = "70"
        m.server_capabilities = self.CAPS + (["urn:ietf:params:netconf:capability:confirmed-commit:1.1"]
                                             if confirm_timeout else [])
        if commit_error is not None:
            m.commit.side_effect = commit_error
        if edit_error is not None:
            m.edit_config.side_effect = edit_error
        if validate_error is not None:
            m.validate.side_effect = validate_error
        session = MagicMock()
        session.__enter__.return_value = m
        args = MagicMock(config_xml="<config><secret-payload/></config>", expect_running_hash=None,
                         confirm_timeout=confirm_timeout, refusal_check_seconds=0)
        with patch.object(main, "_session", return_value=session), \
             patch.object(main, "_acquire_candidate_lock", return_value=0.0), \
             patch.object(main, "_get_config_xml", return_value="<data/>"), \
             patch.object(main.time, "sleep") as sleep, \
             patch.object(main, "_kill_stuck_session", return_value=kill) as killer:
            result = main.send_config_xml(self.CONN, args)
        return result, m, killer, sleep

    def test_commit_timeout_sends_nothing_more_on_the_stuck_session(self):
        from ncclient.operations import TimeoutExpiredError
        result, m, killer, sleep = self._run(commit_error=TimeoutExpiredError("slow"))
        # discard once at the start (before the edit), never again; no unlock at all
        self.assertEqual(m.discard_changes.call_count, 1)
        m.unlock.assert_not_called()
        m._session.close.assert_called_once()
        killer.assert_called_once_with(self.CONN, "70", verify_lock=True)
        sleep.assert_not_called()

    def test_freed_session_fields(self):
        from ncclient.operations import TimeoutExpiredError
        result, *_ = self._run(commit_error=TimeoutExpiredError("slow"), kill=(True, None))
        self.assertFalse(result["success"])
        self.assertIs(result["commit_timed_out"], True)
        self.assertIs(result["session_freed"], True)
        self.assertNotIn("netconf_restart_needed", result)
        self.assertEqual(result["error_type"], "TimeoutExpiredError")
        self.assertEqual(result["error"], main.COMMIT_TIMEOUT_FREED_ERROR)

    def test_not_freed_session_fields_and_exact_text(self):
        from ncclient.operations import TimeoutExpiredError
        result, *_ = self._run(commit_error=TimeoutExpiredError("slow"), kill=(False, "70"))
        self.assertIs(result["commit_timed_out"], True)
        self.assertIs(result["session_freed"], False)
        self.assertIs(result["netconf_restart_needed"], True)
        self.assertEqual(result["candidate_lock_holder_session"], "70")
        self.assertEqual(result["error"],
                         "The switch did not finish the commit in time and its NETCONF session is stuck; "
                         "NETCONF must be restarted on the switch (netconf-yang off, wait a few minutes, on) "
                         "before the next run.")
        json.dumps(result)
        self.assertNotIn("secret-payload", json.dumps(result))

    def test_confirmed_commit_timeout_keeps_persist_id(self):
        from ncclient.operations import TimeoutExpiredError
        result, *_ = self._run(commit_error=TimeoutExpiredError("slow"), confirm_timeout=600)
        self.assertTrue(result["persist_id"])
        self.assertEqual(result["confirmed_commit_state"], "unknown")

    def test_timeout_before_commit_is_also_handled_without_unlock(self):
        from ncclient.operations import TimeoutExpiredError
        result, m, killer, _ = self._run(edit_error=TimeoutExpiredError("slow"), kill=(False, None))
        m.unlock.assert_not_called()
        m.commit.assert_not_called()
        self.assertIs(result["commit_timed_out"], False)
        self.assertIs(result["netconf_restart_needed"], True)
        self.assertEqual(result["error"], main.RPC_STUCK_ERROR)

    def test_lock_held_by_another_session(self):
        from ncclient.operations import TimeoutExpiredError
        result, *_ = self._run(commit_error=TimeoutExpiredError("slow"), kill=(False, "99"))
        self.assertIs(result["session_freed"], True)
        self.assertIs(result["candidate_locked_by_other"], True)
        self.assertEqual(result["candidate_lock_holder_session"], "99")
        self.assertNotIn("netconf_restart_needed", result)
        self.assertNotIn("restarted", result["error"])
        self.assertEqual(result["error"],
                         "The switch did not finish the commit in time. Our stuck NETCONF session was cleared, "
                         "but another NETCONF session (id 99) now holds the candidate lock; wait until it is "
                         "finished before the next run.")

    def test_lock_held_by_another_session_rpc_variant(self):
        from ncclient.operations import TimeoutExpiredError
        result, *_ = self._run(edit_error=TimeoutExpiredError("slow"), kill=(False, "99"))
        self.assertIn("did not answer in time", result["error"])
        self.assertIs(result["candidate_locked_by_other"], True)
        self.assertNotIn("netconf_restart_needed", result)

    def test_holder_is_the_stuck_session_or_unknown_means_restart(self):
        from ncclient.operations import TimeoutExpiredError
        for holder in ("70", None):
            result, *_ = self._run(commit_error=TimeoutExpiredError("slow"), kill=(False, holder))
            self.assertIs(result["session_freed"], False)
            self.assertIs(result["netconf_restart_needed"], True)
            self.assertNotIn("candidate_locked_by_other", result)
            self.assertEqual(result["error"], main.COMMIT_STUCK_ERROR)

    def test_confirmed_commit_texts_get_the_self_revert_note(self):
        from ncclient.operations import TimeoutExpiredError
        note = " If the switch did apply it, it removes it by itself at the confirm deadline."
        for kill, base in (((False, None), main.COMMIT_STUCK_ERROR), ((True, None), main.COMMIT_TIMEOUT_FREED_ERROR)):
            result, *_ = self._run(commit_error=TimeoutExpiredError("slow"), confirm_timeout=600, kill=kill)
            self.assertEqual(result["error"], base + note)
            plain, *_ = self._run(commit_error=TimeoutExpiredError("slow"), kill=kill)
            self.assertEqual(plain["error"], base)
        result, *_ = self._run(edit_error=TimeoutExpiredError("slow"), confirm_timeout=600, kill=(False, None))
        self.assertEqual(result["error"], main.RPC_STUCK_ERROR)

    def test_non_timeout_failure_still_discards_and_unlocks(self):
        result, m, killer, _ = self._run(commit_error=RuntimeError("boom"))
        self.assertEqual(result["error"], "boom")
        self.assertNotIn("commit_timed_out", result)
        self.assertEqual(m.discard_changes.call_count, 2)  # start + failure clean-up
        m.unlock.assert_called_once_with(target="candidate")
        killer.assert_not_called()

    def test_refused_commit_unchanged_and_not_a_timeout(self):
        result, m, killer, _ = self._run(commit_error=_make_rpc_error("operation-failed"))
        self.assertTrue(result["apply_refused"])
        self.assertNotIn("commit_timed_out", result)
        m.unlock.assert_called_once_with(target="candidate")
        killer.assert_not_called()

    def test_validation_error_keeps_rpc_info(self):
        err = _make_rpc_error("invalid-value")
        err._info = etree.fromstring("<bad-element>x</bad-element>")
        err._path = "/native/aaa"
        result, *_ = self._run(validate_error=err)
        self.assertEqual(result["error_type"], "ValidationFailed")
        self.assertIn("bad-element", result["rpc_info"])
        self.assertEqual(result["rpc_path"], "/native/aaa")
        self.assertNotIn("secret-payload", json.dumps(result))

    def test_commit_rpc_error_keeps_rpc_info(self):
        err = _make_rpc_error("operation-failed")
        err._info = etree.fromstring("<bad-element>x</bad-element>")
        result, *_ = self._run(commit_error=err)
        self.assertIn("bad-element", result["rpc_info"])
        self.assertEqual(result["rpc_tag"], "operation-failed")


class KillStuckSessionVerifyTests(unittest.TestCase):
    CONN = {"host": "192.0.2.1", "port": 830, "user": "u", "password": "p", "timeout": 300}

    def _killer(self, lock_error=None):
        k = MagicMock()
        k.session_id = "90"
        k.connected = True
        if lock_error is not None:
            k.lock.side_effect = lock_error
        return k

    def test_kill_ok_and_lock_taken_is_freed(self):
        k = self._killer()
        with patch.object(main, "_connect", return_value=k):
            self.assertEqual(main._kill_stuck_session(self.CONN, "70", verify_lock=True), (True, None))
        k.kill_session.assert_called_once_with("70")
        k.lock.assert_called_once_with(target="candidate")
        k.unlock.assert_called_once_with(target="candidate")

    def test_lock_still_held_is_not_freed_and_names_the_holder(self):
        err = _make_rpc_error("lock-denied")
        err._info = etree.fromstring("<error-info xmlns='urn:ietf:params:xml:ns:netconf:base:1.0'>"
                                     "<session-id>70</session-id></error-info>")
        k = self._killer(lock_error=err)
        with patch.object(main, "_connect", return_value=k):
            self.assertEqual(main._kill_stuck_session(self.CONN, "70", verify_lock=True), (False, "70"))

    def test_kill_failure_is_not_freed(self):
        k = self._killer()
        k.kill_session.side_effect = RuntimeError("x")
        with patch.object(main, "_connect", return_value=k):
            self.assertEqual(main._kill_stuck_session(self.CONN, "70", verify_lock=True), (False, None))

    def test_no_verify_keeps_old_behaviour(self):
        k = self._killer()
        with patch.object(main, "_connect", return_value=k):
            self.assertEqual(main._kill_stuck_session(self.CONN, "70"), (True, None))
        k.lock.assert_not_called()

    def test_no_connect_is_not_freed(self):
        with patch.object(main, "_connect", side_effect=OSError("no route")):
            self.assertEqual(main._kill_stuck_session(self.CONN, "70", verify_lock=True), (False, None))

    def test_session_skips_its_own_close_when_already_handled(self):
        m = MagicMock()
        m.session_id = "70"
        m._stuck_handled = True
        with patch.object(main, "_connect", return_value=m) as connect:
            with main._session(self.CONN):
                pass
        m.close_session.assert_not_called()
        self.assertEqual(connect.call_count, 1)


if __name__ == "__main__":
    unittest.main()


class VlanRangesTests(unittest.TestCase):
    def test_ranges(self):
        self.assertEqual(main._vlan_ranges({1, 40, 998, 999}), "1,40,998-999")
        self.assertEqual(main._vlan_ranges(set(range(1, 4095)) - {1}), "2-4094")
        self.assertEqual(main._vlan_ranges(set(range(1, 4095)) - {40}), "1-39,41-4094")
        self.assertEqual(main._vlan_ranges({5}), "5")
        self.assertEqual(main._vlan_ranges(set()), "")


class CliLineAllowListTests(unittest.TestCase):
    def _ok(self, text):
        return main._validate_cli_lines(text)

    def test_accepts(self):
        for text in ("spanning-tree vlan 1-4094 priority 28672",
                     "spanning-tree vlan 1,40,999 priority 24576",
                     "spanning-tree vlan 5 priority 0",
                     "spanning-tree vlan 1 priority 61440",
                     "no spanning-tree vlan 1-4094 priority"):
            self.assertTrue(self._ok(text)[0], text)

    def test_normalizes_whitespace_and_crlf(self):
        ok, lines, _p, mode, _o = self._ok("  spanning-tree   vlan 1-10  priority  4096 \r\n\r\nspanning-tree vlan 20 priority 8192\r\n")
        self.assertTrue(ok)
        self.assertEqual(lines, ["spanning-tree vlan 1-10 priority 4096", "spanning-tree vlan 20 priority 8192"])
        self.assertEqual(mode, "apply")

    def test_refuses(self):
        bad = ["spanning-tree vlan 0 priority 4096", "spanning-tree vlan 4095 priority 4096",
               "spanning-tree vlan 01 priority 4096", "spanning-tree vlan 10-5 priority 4096",
               "spanning-tree vlan 1-4095 priority 4096",
               "spanning-tree vlan 1 priority 28000", "spanning-tree vlan 1 priority 65536",
               "spanning-tree vlan 1 priority -4096", "spanning-tree vlan 1 priority 04096",
               "spanning-tree vlan 1 priority",
               "no spanning-tree vlan 1 priority 28672",
               "spanning-tree vlan-deprecated 1 priority 28672",
               "spanning-tree vlan 1 priority 28672 extra",
               "spanning-tree vlan 1 priority 28672;",
               "spanning-tree vlan 1 priority 28672; reload",
               "spanning-tree vlan 1, 2 priority 4096",
               "spanning-tree mode rapid-pvst", "reload"]
        for text in bad:
            self.assertFalse(self._ok(text)[0], text)

    def test_whole_request_refused_when_one_line_bad(self):
        ok, _l, _p, _m, off = self._ok("spanning-tree vlan 1 priority 4096\nreload")
        self.assertFalse(ok)
        self.assertEqual(off, ["reload"])

    def test_empty_too_many_too_long_mixed(self):
        self.assertFalse(self._ok("  \n \r\n")[0])
        self.assertFalse(self._ok("\n".join(f"spanning-tree vlan {i} priority 4096" for i in range(1, 22)))[0])
        self.assertTrue(self._ok("\n".join(f"spanning-tree vlan {i} priority 4096" for i in range(1, 21)))[0])
        self.assertFalse(self._ok("spanning-tree vlan " + ",".join(["1"] * 100) + " priority 4096")[0])
        self.assertFalse(self._ok("spanning-tree vlan 1 priority 4096\nno spanning-tree vlan 1 priority")[0])


class SendCliLinesTests(unittest.TestCase):
    CONN = {"host": "192.0.2.10", "device_name": "sw-test", "port": 830, "user": "u", "password": "p",
            "timeout": 120, "lock_timeout": 0, "lock_poll_interval": 0.0}
    LINE = "spanning-tree vlan 1-3 priority 28672"
    UNDO = "no spanning-tree vlan 1-3 priority"

    @staticmethod
    def _stp(pairs):
        body = "".join(f"<stp-detail><instance>{n}</instance><bridge-priority>{p}</bridge-priority></stp-detail>"
                       for n, p in pairs)
        r = MagicMock()
        r.data_xml = ('<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">'
                      f'<stp-details xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-spanning-tree-oper">{body}</stp-details></data>')
        return r

    @staticmethod
    def _rpc_reply(result="", error_string=None, error_tag=None, error_code=None, lineno=None):
        extra = "".join(f"<{k}>{v}</{k}>" for k, v in (("error-string", error_string), ("error-tag", error_tag),
                                                       ("error-code", error_code), ("lineno", lineno))
                        if v is not None)
        r = MagicMock()
        r.xml = ('<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">'
                 f'<result xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-cli-rpc">{result}</result>{extra}</rpc-reply>')
        return r

    def _mgr(self, gets=(), dispatch=None, caps=None, lock_error=None):
        m = MagicMock()
        m.server_capabilities = caps if caps is not None else [IOSXE_CAP]
        m.get.side_effect = list(gets)
        m.dispatch.side_effect = dispatch if dispatch is not None else [self._rpc_reply("")]
        if lock_error:
            m.lock.side_effect = lock_error
        return m

    def _run(self, lines, m1, m2=None, conn=None, sleeps=None):
        sessions = []
        for m in (m1, m2):
            if m is not None:
                s = MagicMock()
                s.__enter__.return_value = m
                sessions.append(s)
        args = MagicMock()
        args.cli_lines = lines
        with patch.object(main, "_session", side_effect=sessions) as sess, \
                patch.object(main.time, "sleep") as slp:
            result = main.send_cli_lines(conn or dict(self.CONN), args)
        return result, sess, slp

    def _sent_xml(self, m):
        return etree.tostring(m.dispatch.call_args[0][0]).decode()

    # --- refusals before connecting
    def test_not_allowed_never_connects(self):
        args = MagicMock()
        args.cli_lines = "no spanning-tree vlan 1 priority 28672"
        with patch.object(main, "_session") as sess, patch.object(main, "_connect") as conn:
            result = main.send_cli_lines(dict(self.CONN), args)
        self.assertFalse(result["success"])
        self.assertEqual(result["error_type"], "LineNotAllowed")
        self.assertFalse(result["sent"])
        self.assertEqual(result["offending_lines"], ["no spanning-tree vlan 1 priority 28672"])
        sess.assert_not_called()
        conn.assert_not_called()

    def test_mixed_apply_and_undo_refused(self):
        m = self._mgr()
        result, sess, _ = self._run(self.LINE + "\n" + self.UNDO, m)
        self.assertEqual(result["error_type"], "LineNotAllowed")
        sess.assert_not_called()

    def test_nxos_refused(self):
        m = self._mgr(caps=["http://cisco.com/ns/yang/cisco-nx-os-device?module=x"])
        result, _, _ = self._run(self.LINE, m)
        self.assertEqual(result["error_type"], "CliRpcUnsupported")
        self.assertFalse(result["sent"])
        m.dispatch.assert_not_called()

    def test_rpc_unknown_element_means_unsupported_not_sent(self):
        m = self._mgr(gets=[self._stp([])], dispatch=[_make_rpc_error("unknown-element")])
        result, _, _ = self._run(self.LINE, m)
        self.assertEqual(result["error_type"], "CliRpcUnsupported")
        self.assertFalse(result["sent"])

    def test_lock_denied_refuses(self):
        m = self._mgr(lock_error=_make_rpc_error("lock-denied"))
        result, _, _ = self._run(self.LINE, m)
        self.assertFalse(result["success"])
        self.assertEqual(result["error_type"], "CandidateLocked")
        self.assertFalse(result["sent"])
        m.dispatch.assert_not_called()
        m.get.assert_not_called()

    # --- apply flow
    def _apply_ok(self, before, after, lines=None, **kw):
        m1 = self._mgr(gets=[self._stp(before)], **kw)
        m2 = self._mgr(gets=[self._stp(after)] if not isinstance(after, list) or not after or
                       not isinstance(after[0], MagicMock) else after)
        return m1, m2

    def test_unrecognized_instance_names_are_reported_not_silently_skipped(self):
        m1, m2 = self._apply_ok([("MST0000", "32768")], [("MST0000", "32768"), ("VLAN0001", "28673")])
        result, _, _ = self._run(self.LINE, m1, m2)
        self.assertTrue(result["success"], result)
        self.assertEqual(result["unrecognized_instances"], ["MST0000"])
        self.assertEqual(result["checked_instances"], 1)

    def test_unrecognized_names_only_gives_verify_note_and_names(self):
        m1, m2 = self._apply_ok([("vlan1", "32769")], [("vlan1", "28673")])
        result, _, _ = self._run(self.LINE, m1, m2)
        self.assertTrue(result["success"], result)
        self.assertFalse(result["verified"])
        self.assertEqual(result["checked_instances"], 0)
        self.assertIn("verify_note", result)
        self.assertEqual(result["unrecognized_instances"], ["vlan1"])

    def test_lock_released_before_rpc_and_xml_exact(self):
        m1, m2 = self._apply_ok([("VLAN0001", "32769")], [("VLAN0001", "28673")])
        result, _, _ = self._run("spanning-tree vlan 1-3 priority 28672\r\n", m1, m2)
        self.assertTrue(result["success"], result)
        names = [c[0] for c in m1.mock_calls if c[0] in ("lock", "unlock", "dispatch", "get")]
        self.assertEqual(names, ["lock", "unlock", "get", "dispatch"])
        xml = self._sent_xml(m1)
        self.assertIn("<config-clis>spanning-tree vlan 1-3 priority 28672</config-clis>", xml)
        self.assertIn("<timeout>120</timeout>", xml)
        self.assertIn("http://cisco.com/ns/yang/Cisco-IOS-XE-cli-rpc", xml)
        self.assertEqual(result["mode"], "apply")
        self.assertTrue(result["sent"])
        self.assertEqual(result["lines_sent"], [self.LINE])
        self.assertEqual(result["undo_lines"], [self.UNDO])
        self.assertEqual(result["before"], {"checked_instances": 1, "wanted": "", "default": "1"})
        self.assertTrue(result["verified"])
        for k in ("lock_check_s", "send_s", "verify_s", "before_s", "fresh_session_s"):
            self.assertIn(k, result["timings"])

    def test_timeout_clamped(self):
        for given, expect in ((5, 10), (5000, 1800), (300, 300)):
            m1, m2 = self._apply_ok([], [])
            self._run(self.LINE, m1, m2, conn=dict(self.CONN, timeout=given))
            self.assertIn(f"<timeout>{expect}</timeout>", self._sent_xml(m1))

    def test_multiple_lines_joined_with_newline(self):
        m1, m2 = self._apply_ok([], [])
        self._run("spanning-tree vlan 1 priority 4096\nspanning-tree vlan 2 priority 8192", m1, m2)
        self.assertIn("<config-clis>spanning-tree vlan 1 priority 4096\nspanning-tree vlan 2 priority 8192</config-clis>",
                      self._sent_xml(m1))

    def test_parser_percent_line_is_refused(self):
        m1 = self._mgr(gets=[self._stp([])], dispatch=[self._rpc_reply("ok\n% Invalid input detected")])
        result, _, _ = self._run(self.LINE, m1)
        self.assertEqual(result["error_type"], "CliLineRefused")
        self.assertTrue(result["sent"])
        self.assertTrue(result["may_be_partly_applied"])
        self.assertEqual(result["undo_lines"], [self.UNDO])

    def test_error_string_tag_code_refused(self):
        for kw in ({"error_string": "bad"}, {"error_tag": "x"}, {"error_code": "3"}):
            m1 = self._mgr(gets=[self._stp([])], dispatch=[self._rpc_reply("", lineno="1", **kw)])
            result, _, _ = self._run(self.LINE, m1)
            self.assertEqual(result["error_type"], "CliLineRefused", kw)
            self.assertEqual(result["lineno"], "1")
        m1, m2 = self._apply_ok([], [])
        m1.dispatch.side_effect = [self._rpc_reply("", error_code="0")]
        self.assertTrue(self._run(self.LINE, m1, m2)[0]["success"])

    def test_device_result_truncated(self):
        m1, m2 = self._apply_ok([], [])
        m1.dispatch.side_effect = [self._rpc_reply("a" * 5000)]
        self.assertEqual(len(self._run(self.LINE, m1, m2)[0]["device_result"]), 2000)

    def test_rpc_error_failure_sent_true(self):
        m1 = self._mgr(gets=[self._stp([])], dispatch=[_make_rpc_error("operation-failed")])
        result, _, _ = self._run(self.LINE, m1)
        self.assertFalse(result["success"])
        self.assertEqual(result["error_type"], "RPCError")
        self.assertTrue(result["sent"])
        self.assertTrue(result["may_be_partly_applied"])
        self.assertEqual(result["undo_lines"], [self.UNDO])

    def test_other_exception_sent_flag(self):
        m1 = self._mgr(gets=[self._stp([])], dispatch=[OSError("boom")])
        result, _, _ = self._run(self.LINE, m1)
        self.assertEqual(result["error_type"], "OSError")
        self.assertTrue(result["sent"])
        m1 = self._mgr()
        m1.lock.side_effect = OSError("down")
        result, _, _ = self._run(self.LINE, m1)
        self.assertFalse(result["sent"])

    # --- before state
    def test_before_custom_refused(self):
        m1 = self._mgr(gets=[self._stp([("VLAN0001", "4097"), ("VLAN0002", "32770")])])
        result, _, _ = self._run(self.LINE, m1)
        self.assertEqual(result["error_type"], "StpPriorityAlreadyCustom")
        self.assertFalse(result["sent"])
        self.assertEqual(result["instances"], [{"vlan": 1, "reported": "4097"}])
        m1.dispatch.assert_not_called()

    def test_before_unreadable_refused(self):
        m1 = self._mgr(gets=[_make_rpc_error("operation-failed")])
        result, _, _ = self._run(self.LINE, m1)
        self.assertEqual(result["error_type"], "StpBeforeStateUnreadable")
        self.assertFalse(result["sent"])
        m1.dispatch.assert_not_called()

    def test_already_applied_sends_nothing(self):
        m1 = self._mgr(gets=[self._stp([("VLAN0001", "28673"), ("VLAN0002", "28672"), ("VLAN0099", "32867")])])
        result, sess, _ = self._run(self.LINE, m1)
        self.assertTrue(result["success"])
        self.assertTrue(result["already_applied"])
        self.assertFalse(result["sent"])
        self.assertEqual(result["undo_lines"], [])
        self.assertEqual(result["before"]["wanted"], "1-2")
        m1.dispatch.assert_not_called()
        self.assertEqual(sess.call_count, 1)

    def test_undo_lines_skip_already_wanted(self):
        m1, m2 = self._apply_ok([("VLAN0002", "28674"), ("VLAN0003", "32771")],
                                [("VLAN0002", "28674"), ("VLAN0003", "28675")])
        result, _, _ = self._run(self.LINE, m1, m2)
        self.assertTrue(result["success"], result)
        self.assertEqual(result["undo_lines"], ["no spanning-tree vlan 1,3 priority"])
        self.assertEqual(result["before"]["wanted"], "2")
        self.assertEqual(result["before"]["default"], "3")

    def test_undo_lines_last_line_wins(self):
        m1, m2 = self._apply_ok([], [])
        result, _, _ = self._run("spanning-tree vlan 1-4 priority 4096\nspanning-tree vlan 3-6 priority 8192", m1, m2)
        self.assertEqual(result["undo_lines"], ["no spanning-tree vlan 1-2 priority", "no spanning-tree vlan 3-6 priority"])

    def test_last_line_wins_in_verify(self):
        text = "spanning-tree vlan 1-2 priority 4096\nspanning-tree vlan 2 priority 8192"
        m1, m2 = self._apply_ok([], [("VLAN0001", "4097"), ("VLAN0002", "8194")])
        result, _, _ = self._run(text, m1, m2)
        self.assertTrue(result["success"], result)
        self.assertEqual(result["checked_instances"], 2)
        m1 = self._mgr(gets=[self._stp([])])
        bad = self._stp([("VLAN0001", "4097"), ("VLAN0002", "4098")])
        m2 = self._mgr(gets=[bad, bad, bad])
        result, _, _ = self._run(text, m1, m2)
        self.assertEqual(result["error_type"], "StpPriorityNotApplied")

    # --- verify
    def test_verify_accepts_p_and_p_plus_vid(self):
        m1, m2 = self._apply_ok([], [("VLAN0001", "28672"), ("VLAN0002", "28674"), ("VLAN0500", "1")])
        result, _, _ = self._run(self.LINE, m1, m2)
        self.assertTrue(result["success"], result)
        self.assertTrue(result["verified"])
        self.assertEqual(result["checked_instances"], 2)

    def test_verify_mismatch_retries_then_fails(self):
        m1 = self._mgr(gets=[self._stp([])])
        bad = self._stp([("VLAN0001", "32769")])
        m2 = self._mgr(gets=[bad, bad, bad])
        result, _, slp = self._run(self.LINE, m1, m2)
        self.assertFalse(result["success"])
        self.assertEqual(result["error_type"], "StpPriorityNotApplied")
        self.assertTrue(result["sent"])
        self.assertEqual(m2.get.call_count, 3)
        self.assertEqual(slp.call_count, 2)
        self.assertEqual(result["mismatches"], [{"vlan": 1, "reported": "32769", "expected": 28672}])
        self.assertEqual(result["undo_lines"], [self.UNDO])

    def test_verify_settles_on_retry(self):
        m1 = self._mgr(gets=[self._stp([])])
        m2 = self._mgr(gets=[self._stp([("VLAN0001", "32769")]), self._stp([("VLAN0001", "28673")])])
        result, _, slp = self._run(self.LINE, m1, m2)
        self.assertTrue(result["success"])
        self.assertEqual(slp.call_count, 1)

    def test_zero_instances(self):
        m1, m2 = self._apply_ok([], [("VLAN0900", "32768")])
        result, _, _ = self._run(self.LINE, m1, m2)
        self.assertTrue(result["success"])
        self.assertEqual(result["checked_instances"], 0)
        self.assertFalse(result["verified"])
        self.assertEqual(result["verify_note"], "no active STP instance in the sent VLAN range to check")

    def test_oper_read_error_keeps_success(self):
        m1 = self._mgr(gets=[self._stp([])])
        m2 = self._mgr(gets=[_make_rpc_error("operation-failed")])
        result, _, _ = self._run(self.LINE, m1, m2)
        self.assertTrue(result["success"])
        self.assertFalse(result["verified"])
        self.assertIn("verify_error", result)

    def test_fresh_session_opened_twice_via_manager_connect(self):
        def mk(gets):
            m = self._mgr(gets=gets)
            m.timeout = 90
            m.connected = True
            return m
        m1, m2 = mk([self._stp([])]), mk([self._stp([("VLAN0001", "28673")])])
        args = MagicMock()
        args.cli_lines = self.LINE
        with patch.object(main.manager, "connect", side_effect=[m1, m2]) as c:
            result = main.send_cli_lines(dict(self.CONN), args)
        self.assertEqual(c.call_count, 2)
        self.assertTrue(result["success"], result)

    def test_fresh_connect_failure(self):
        m1 = self._mgr(gets=[self._stp([])])
        s1 = MagicMock()
        s1.__enter__.return_value = m1
        s2 = MagicMock()
        s2.__enter__.side_effect = OSError("unreachable")
        args = MagicMock()
        args.cli_lines = self.LINE
        with patch.object(main, "_session", side_effect=[s1, s2]):
            result = main.send_cli_lines(dict(self.CONN), args)
        self.assertFalse(result["success"])
        self.assertEqual(result["error_type"], "DeviceUnreachableAfterChange")
        self.assertTrue(result["sent"])
        self.assertEqual(result["undo_lines"], [self.UNDO])

    # --- undo mode
    def test_undo_mode_verify_default(self):
        m1 = self._mgr()
        m2 = self._mgr(gets=[self._stp([("VLAN0001", "32768"), ("VLAN0002", "32770")])])
        result, _, _ = self._run(self.UNDO, m1, m2)
        self.assertTrue(result["success"], result)
        self.assertEqual(result["mode"], "undo")
        self.assertNotIn("undo_lines", result)
        m1.get.assert_not_called()
        self.assertIn(f"<config-clis>{self.UNDO}</config-clis>", self._sent_xml(m1))
        self.assertEqual(result["checked_instances"], 2)
        self.assertTrue(result["verified"])

    def test_undo_mode_not_restored(self):
        bad = self._stp([("VLAN0001", "28673")])
        m1 = self._mgr()
        m2 = self._mgr(gets=[bad, bad, bad])
        result, _, _ = self._run(self.UNDO, m1, m2)
        self.assertEqual(result["error_type"], "StpPriorityNotRestored")
        self.assertTrue(result["sent"])


# ---------------------------------------------------------------------------------------------------------------
# netconf-refused-lines (read-only SSH read of `show logging profile netconf-yang`)
# ---------------------------------------------------------------------------------------------------------------
import socket as _socket

import paramiko as _paramiko

# Real log format of the IE3500 / 17.18 evidence (bare time of day), documentation hostnames only.
_BARE_LOG = """\
14:03:41.488 cmd: 'spanning-tree vlan 1 priority 28672' SUCCESS
14:03:41.489 cmd: 'spanning-tree vlan 40 priority 28672' SUCCESS
14:03:41.492 cmd: 'spanning-tree vlan-deprecated 1 priority 28672' FAILURE
14:03:41.494 cmd: 'spanning-tree vlan-deprecated 40 priority 28672' FAILURE
14:03:41.653 cmd: 'no spanning-tree vlan 1 priority 28672' SUCCESS
14:03:41.658 cmd: 'no spanning-tree vlan-deprecated 1 priority 28672' FAILURE
14:03:41.668 %SYS-5-CONFIG_P: Configured programmatically by process IOSP-Server VTY Process from console as admin on vty62
"""

# Full-date format as the device prints it in the raw log (C9500 / 17.15 capture).
_FULL_LOG = (
    "2026/12/10 15:13:29.056675638 {iosrp_R0-0}{2}: [parser_cmd] [7776]: (note): id= no ip address@vty0:user= "
    "cmd: 'memory free low-watermark IO 6700' SUCCESS 2026/12/10 15:13:29.055 UTC\n"
    "2026/12/10 15:13:29.059422358 {iosrp_R0-0}{1}: [parser_cmd] [7790]: (note): id= no ip address@vty63:user=admin "
    "cmd: 'memory free low-watermark IO 6700' FAILURE 2026/12/10 15:13:29.055 UTC\n"
    "2026/12/10 15:13:29.060532217 {iosrp_R0-0}{1}: [parser_cmd] [7790]: (note): id= no ip address@vty63:user=admin "
    "cmd: 'ntp update-calendar' FAILURE 2026/12/10 15:13:29.059 UTC\n"
)


class RefusedLinesParseTests(unittest.TestCase):
    def test_bare_time_lines(self):
        p = main._parse_netconf_log(_BARE_LOG, 900)
        self.assertEqual(p["failures"], [
            "spanning-tree vlan-deprecated 1 priority 28672",
            "spanning-tree vlan-deprecated 40 priority 28672",
            "no spanning-tree vlan-deprecated 1 priority 28672"])
        self.assertEqual(p["success_count"], 3)

    def test_full_date_lines(self):
        p = main._parse_netconf_log(_FULL_LOG, 900)
        self.assertEqual(p["failures"], ["memory free low-watermark IO 6700", "ntp update-calendar"])
        self.assertEqual(p["success_count"], 1)

    def test_window_counts_back_from_newest_line_not_from_now(self):
        text = ("10:00:00.000 cmd: 'old bad line' FAILURE\n"
                "10:00:01.000 cmd: 'old good line' SUCCESS\n"
                "14:00:00.000 cmd: 'recent bad line' FAILURE\n"
                "14:05:00.000 cmd: 'recent good line' SUCCESS\n")
        p = main._parse_netconf_log(text, 900)
        self.assertEqual(p["failures"], ["recent bad line"])
        self.assertEqual(p["success_count"], 1)
        self.assertEqual(main._parse_netconf_log(text, 86400)["failures"], ["old bad line", "recent bad line"])

    def test_window_edge_is_inclusive(self):
        text = "14:00:00.000 cmd: 'a' FAILURE\n14:15:00.000 cmd: 'b' SUCCESS\n"
        self.assertEqual(main._parse_netconf_log(text, 900)["failures"], ["a"])
        self.assertEqual(main._parse_netconf_log(text, 899)["failures"], [])

    def test_midnight_wrap_without_date(self):
        text = ("23:50:00.000 cmd: 'before midnight' FAILURE\n"
                "23:59:59.000 cmd: 'late good' SUCCESS\n"
                "00:02:00.000 cmd: 'after midnight' FAILURE\n")
        p = main._parse_netconf_log(text, 900)
        self.assertEqual(p["failures"], ["before midnight", "after midnight"])
        self.assertEqual(p["success_count"], 1)
        # older than the window across midnight is dropped
        text2 = "23:30:00.000 cmd: 'too old' FAILURE\n00:10:00.000 cmd: 'new' FAILURE\n"
        self.assertEqual(main._parse_netconf_log(text2, 900)["failures"], ["new"])

    def test_midnight_wrap_with_full_dates(self):
        text = ("2026/12/10 23:59:00.000 cmd: 'one' FAILURE\n2026/12/11 00:01:00.000 cmd: 'two' FAILURE\n")
        self.assertEqual(main._parse_netconf_log(text, 900)["failures"], ["one", "two"])

    def test_lines_without_a_time_stamp_and_noise_are_skipped(self):
        text = "switch1#show logging profile netconf-yang\ngarbage cmd: 'x' FAILURE\n14:00:00.000 cmd: 'y' FAILURE\n"
        self.assertEqual(main._parse_netconf_log(text, 900)["failures"], ["y"])

    def test_no_cmd_lines_means_entries_seen_zero(self):
        p = main._parse_netconf_log("14:00:00.000 %SYS-5-CONFIG_P: something\n", 900)
        self.assertEqual(p["entries_seen"], 0)

    def test_command_containing_quotes_and_failure_word(self):
        text = "14:00:00.000 cmd: 'banner motd ^C it's FAILURE here^C' FAILURE\n"
        self.assertEqual(main._parse_netconf_log(text, 900)["failures"], ["banner motd ^C it's FAILURE here^C"])


class RefusedLinesMaskTests(unittest.TestCase):
    def _m(self, line):
        out = main._mask_cli_line(line)
        return out

    def test_every_rule_masks_the_secret(self):
        cases = [
            ("username admin password 0 Sup3rSecret", "Sup3rSecret"),
            ("username admin secret 9 $9$abcDEF1234567890abcdef", "$9$abc"),
            ("enable secret 5 $1$abcd$efghijkl", "efghijkl"),
            ("enable password 7 0822455D0A16", "0822455D0A16"),
            ("snmp-server community PublicCom RO", "PublicCom"),
            ("snmp-server community PrivCom RW 10", "PrivCom"),
            ("snmp-server host 192.0.2.5 HostCom", "HostCom"),
            ("snmp-server host 192.0.2.5 traps version 2c HostCom2 config", "HostCom2"),
            ("snmp-server host 192.0.2.5 informs version 3 priv v3user", "v3user"),
            ("snmp-server host 192.0.2.5 vrf Mgmt-vrf HostCom3", "HostCom3"),
            ("snmp-server user u1 g1 v3 auth sha AuthPass123 priv aes 128 PrivPass456", "AuthPass123"),
            ("snmp-server user u1 g1 v3 auth sha AuthPass123 priv aes 128 PrivPass456", "PrivPass456"),
            ("tacacs-server host 192.0.2.7 key 7 TacKey123", "TacKey123"),
            ("tacacs-server key TacKey456", "TacKey456"),
            ("radius-server host 192.0.2.8 key RadKey789", "RadKey789"),
            ("key chain k1 key 1 key-string KeyStr001", "KeyStr001"),
            ("ntp authentication-key 1 md5 NtpKey42", "NtpKey42"),
            ("ip ospf message-digest-key 1 md5 7 OspfKey9", "OspfKey9"),
            ("ip ospf authentication-key OspfAuth1", "OspfAuth1"),
            ("crypto isakmp key IsaKey11 address 192.0.2.9", "IsaKey11"),
            ("pre-shared-key local 0 PskLocal", "PskLocal"),
            ("wpa-psk ascii WifiPass99", "WifiPass99"),
            ("something unknown AAAAAAAAAAAAAAAAAAAAAAAAAAAA", "AAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            ("username x secret 8 $8$abc$defghijklmnop", "$8$abc"),
        ]
        for line, secret in cases:
            out = self._m(line)
            self.assertNotIn(secret, out, line)
            self.assertIn("MASKED", out, line)

    def test_plain_lines_pass_through(self):
        for line in ("spanning-tree vlan-deprecated 1 priority 28672", "no ntp update-calendar",
                     "interface GigabitEthernet1/0/1", "switchport access vlan 999",
                     "snmp-server enable traps license"):
            self.assertEqual(self._m(line), line)

    def test_masking_is_applied_to_returned_lines(self):
        conn = dict(RefusedLinesTests.CONN)
        text = "14:00:00.000 cmd: 'snmp-server community Topsecret RO' FAILURE\n"
        r = RefusedLinesTests()._read(text, conn)
        self.assertEqual(r["refused_lines"], ["snmp-server community <MASKED> RO"])
        self.assertNotIn("Topsecret", json.dumps(r))


class _Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        self.now += 0.01
        return self.now


class _FakeChannel:
    """paramiko channel stand-in. script items: bytes = data, float = a quiet gap (advances the fake clock and raises
    socket.timeout). When the script is over: end="eof" returns b'' (exec), end="timeout" keeps timing out (shell)."""
    def __init__(self, script=(), clock=None, end="eof"):
        self.script, self.clock, self.end = list(script), clock, end
        self.sent = []

    def settimeout(self, t):
        pass

    def recv(self, n):
        if self.script:
            item = self.script.pop(0)
        elif self.end == "eof":
            return b""
        else:
            item = 1.0
        if isinstance(item, float):
            if self.clock:
                self.clock.now += item
            raise _socket.timeout()
        return item

    def send(self, data):
        self.sent.append(data)


_PROMPT = "switch1#"


def _shell_script(cmd, output, prompt=_PROMPT):
    """What an IOS XE shell prints: prompt, terminal-length echo + prompt, then the command echo, output, prompt."""
    return [("\n" + prompt).encode(), 1.2,
            ("terminal length 0\n" + prompt).encode(), 0.4,
            (cmd + "\n").encode(), 3.0] + output + [prompt.encode(), 1.5]


class RefusedLinesTests(unittest.TestCase):
    CONN = {"host": "192.0.2.10", "device_name": "switch1", "port": 830, "user": "u", "password": "pw-Zed-1",
            "timeout": 90, "lock_timeout": 30, "lock_poll_interval": 2.0}
    SL = "show logging profile netconf-yang start last 16 minutes"
    PLAIN = "show logging profile netconf-yang"
    INVALID = b"% Invalid input detected at '^' marker.\n"

    @staticmethod
    def _args(**kw):
        a = MagicMock()
        a.timeout, a.window_seconds, a.max_lines = None, None, None
        for k, v in kw.items():
            setattr(a, k, v)
        return a

    def _clients(self, plan):
        """plan: one dict per SSHClient() the code opens, in order: {"exec": bytes|Exception, "gap": secs} or
        {"shell": script} or {"shell_error": Exception} or {"connect_error": Exception}. Like IOS XE, a client whose
        exec channel was used refuses invoke_shell (the session is closed after an exec channel)."""
        self.clock = _Clock()
        self.clients, self.sent = [], []
        plan = list(plan)

        def factory():
            spec = plan.pop(0) if plan else {"exec": b""}
            client = MagicMock()
            client.spec = spec
            client.used_exec = False
            if "connect_error" in spec:
                client.connect.side_effect = spec["connect_error"]

            def exec_command(cmd, timeout=None):
                self.sent.append(("exec", cmd))
                client.used_exec = True
                o = spec.get("exec", b"")
                if isinstance(o, Exception):
                    raise o
                stdout = MagicMock()
                script = ([float(spec["gap"])] if spec.get("gap") else []) + ([o] if o else [])
                stdout.channel = _FakeChannel(script, self.clock)
                return MagicMock(), stdout, MagicMock()

            def invoke_shell(**kw):
                if client.used_exec or "shell_error" in spec:
                    raise _paramiko.SSHException(spec.get("shell_error") and "no shell" or "SSH session not active")
                ch = _FakeChannel(spec.get("shell", []), self.clock, end="timeout")
                orig = ch.send
                ch.send = lambda d: (self.sent.append(("shell", d)), orig(d))[1]
                return ch
            client.exec_command.side_effect = exec_command
            client.invoke_shell.side_effect = invoke_shell
            self.clients.append(client)
            return client
        return factory

    def _run(self, plan, args=None, conn=None):
        factory = self._clients(plan)
        with patch.object(main.paramiko, "SSHClient", side_effect=factory), \
                patch.object(main.time, "monotonic", side_effect=self.clock):
            return main.refused_lines(conn or dict(self.CONN), args or self._args())

    def _read(self, text, conn=None, args=None):
        return self._run([{"exec": text.encode()}], args=args, conn=conn)

    def _execs(self):
        return [c for k, c in self.sent if k == "exec"]

    @staticmethod
    def _shape(r):
        return [(a["command"], a["channel"], a["outcome"]) for a in r["attempts"]]

    # --- happy path and output shape
    def test_output_shape_and_values(self):
        r = self._read(_BARE_LOG)
        self.assertEqual(set(r), {"success", "host", "device_name", "read_ok", "refused_lines", "refused_lines_count",
                                  "shown_count", "success_lines_count", "window_seconds", "command_used",
                                  "channel_used", "attempts"})
        self.assertTrue(r["success"])
        self.assertTrue(r["read_ok"])
        self.assertEqual(r["refused_lines"], [
            "spanning-tree vlan-deprecated 1 priority 28672",
            "spanning-tree vlan-deprecated 40 priority 28672",
            "no spanning-tree vlan-deprecated 1 priority 28672"])
        self.assertEqual((r["refused_lines_count"], r["shown_count"], r["success_lines_count"], r["window_seconds"]),
                         (3, 3, 3, 900))
        self.assertEqual((r["command_used"], r["channel_used"]), ("start-last", "exec"))
        self.assertEqual(r["attempts"], [{"command": "start-last", "channel": "exec", "bytes": len(_BARE_LOG),
                                          "outcome": "lines"}])
        self.assertNotIn("output_truncated", r)
        json.dumps(r)

    def test_ssh_connect_args_and_bounded_exec_command(self):
        self._read(_BARE_LOG)
        c = self.clients[0]
        kw = c.connect.call_args[1]
        self.assertEqual(c.connect.call_args[0][0], "192.0.2.10")
        self.assertEqual(kw["port"], 22)
        self.assertEqual((kw["username"], kw["password"]), ("u", "pw-Zed-1"))
        self.assertFalse(kw["allow_agent"])
        self.assertFalse(kw["look_for_keys"])
        self.assertAlmostEqual(kw["timeout"], 60, delta=1)
        self.assertEqual(self._execs(), [self.SL])  # 900 s -> 15 + 1 minutes
        c.invoke_shell.assert_not_called()
        c.close.assert_called()

    def test_minutes_follow_window_seconds(self):
        for window, minutes in ((60, 2), (61, 3), (900, 16), (3600, 61)):
            self._run([{"exec": _BARE_LOG.encode()}], args=self._args(window_seconds=window))
            self.assertEqual(self._execs(), [f"show logging profile netconf-yang start last {minutes} minutes"])

    def test_host_key_policy_is_auto_add_like_netconf_session(self):
        self._read(_BARE_LOG)
        self.assertIsInstance(self.clients[0].set_missing_host_key_policy.call_args[0][0], _paramiko.AutoAddPolicy)

    def test_dedupe_keeps_order(self):
        text = ("14:00:00.000 cmd: 'a bad' FAILURE\n14:00:01.000 cmd: 'b bad' FAILURE\n"
                "14:00:02.000 cmd: 'a bad' FAILURE\n14:00:03.000 cmd: 'a bad' SUCCESS\n")
        r = self._read(text)
        self.assertEqual(r["refused_lines"], ["a bad", "b bad"])
        self.assertEqual(r["refused_lines_count"], 2)
        self.assertEqual(r["success_lines_count"], 1)

    def test_max_lines_caps_list_but_not_count(self):
        text = "".join(f"14:00:{i:02d}.000 cmd: 'bad {i}' FAILURE\n" for i in range(40))
        r = self._read(text)
        self.assertEqual(len(r["refused_lines"]), 30)
        self.assertEqual((r["refused_lines_count"], r["shown_count"]), (40, 30))
        self.assertEqual(r["refused_lines"][0], "bad 0")
        r = self._read(text, args=self._args(max_lines=5))
        self.assertEqual((len(r["refused_lines"]), r["refused_lines_count"], r["shown_count"]), (5, 40, 5))

    def test_window_seconds_input(self):
        text = "13:00:00.000 cmd: 'old' FAILURE\n14:00:00.000 cmd: 'new' FAILURE\n"
        self.assertEqual(self._read(text)["refused_lines"], ["new"])
        r = self._read(text, args=self._args(window_seconds=7200))
        self.assertEqual(r["refused_lines"], ["old", "new"])
        self.assertEqual(r["window_seconds"], 7200)

    def test_empty_or_bad_inputs_fall_back_to_defaults(self):
        for kw in ({"timeout": "", "window_seconds": "", "max_lines": ""}, {"timeout": 0, "window_seconds": -5, "max_lines": 0}):
            r = self._run([{"exec": _BARE_LOG.encode()}], args=self._args(**kw))
            self.assertTrue(r["read_ok"])
            self.assertEqual(r["window_seconds"], 900)
            self.assertAlmostEqual(self.clients[0].connect.call_args[1]["timeout"], 60, delta=1)

    def test_no_failures_in_window_is_a_good_read(self):
        r = self._read("14:00:00.000 cmd: 'good' SUCCESS\n")
        self.assertTrue(r["read_ok"])
        self.assertEqual((r["refused_lines"], r["refused_lines_count"], r["success_lines_count"]), ([], 0, 1))

    # --- order of attempts, always on fresh connections
    def test_start_last_empty_then_plain_exec_on_a_new_connection(self):
        r = self._run([{"exec": b""}, {"exec": _BARE_LOG.encode()}])
        self.assertTrue(r["read_ok"], r)
        self.assertEqual((r["command_used"], r["channel_used"]), ("plain", "exec"))
        self.assertEqual(self._execs(), [self.SL, self.PLAIN])
        self.assertEqual(len(self.clients), 2)
        self.assertEqual(self._shape(r), [("start-last", "exec", "empty"), ("plain", "exec", "lines")])
        for c in self.clients:
            c.invoke_shell.assert_not_called()
            c.close.assert_called()

    def test_start_last_invalid_input_then_plain(self):
        r = self._run([{"exec": self.INVALID}, {"exec": _BARE_LOG.encode()}])
        self.assertEqual(self._shape(r), [("start-last", "exec", "invalid-input"), ("plain", "exec", "lines")])
        self.assertEqual(r["command_used"], "plain")
        self.assertEqual(self._execs(), [self.SL, self.PLAIN])
        self.assertTrue(all(c.invoke_shell.call_count == 0 for c in self.clients))  # an answer is not retried in a shell

    def test_start_last_no_cmd_lines_then_plain(self):
        r = self._run([{"exec": b"header only, no log lines\n"}, {"exec": _BARE_LOG.encode()}])
        self.assertEqual(self._shape(r), [("start-last", "exec", "no-lines"), ("plain", "exec", "lines")])

    def test_exec_empty_then_shell_on_a_fresh_connection(self):
        # the live probe case: IOS XE closes the session after an exec channel, so a shell on that client fails
        r = self._run([{"exec": b""}, {"exec": b""}, {"shell": _shell_script(self.SL, [_BARE_LOG.encode()])}])
        self.assertTrue(r["read_ok"], r)
        self.assertEqual((r["command_used"], r["channel_used"]), ("start-last", "shell"))
        self.assertEqual(len(self.clients), 3)
        self.assertEqual(self._shape(r), [("start-last", "exec", "empty"), ("plain", "exec", "empty"),
                                          ("start-last", "shell", "lines")])
        self.assertTrue(self.clients[0].used_exec and self.clients[1].used_exec)
        self.assertFalse(self.clients[2].used_exec)
        self.assertEqual([x for x in self.sent if x[0] == "shell"],
                         [("shell", "terminal length 0\n"), ("shell", self.SL + "\n")])

    def test_shared_client_would_fail_after_exec(self):
        c = self._clients([{"exec": b"x"}])()
        c.exec_command("x")
        with self.assertRaises(_paramiko.SSHException):
            c.invoke_shell()

    def test_exec_error_then_shell_fresh(self):
        r = self._run([{"exec": _paramiko.SSHException("closed")}, {"exec": _BARE_LOG.encode()}])
        self.assertEqual(self._shape(r), [("start-last", "exec", "error"), ("plain", "exec", "lines")])
        self.assertEqual(r["attempts"][0]["error_type"], "SSHException")
        r = self._run([{"exec": _paramiko.SSHException("closed")}, {"exec": b""},
                       {"shell": _shell_script(self.SL, [_BARE_LOG.encode()])}])
        self.assertEqual((r["read_ok"], r["channel_used"]), (True, "shell"))
        self.assertEqual(r["attempts"][0]["error_type"], "SSHException")

    def test_shell_plain_after_shell_start_last_rejected(self):
        plan = [{"exec": b""}, {"exec": b""},
                {"shell": _shell_script(self.SL, [self.INVALID])},
                {"shell": _shell_script(self.PLAIN, [_BARE_LOG.encode()])}]
        r = self._run(plan)
        self.assertEqual((r["read_ok"], r["command_used"], r["channel_used"]), (True, "plain", "shell"))
        self.assertEqual(len(self.clients), 4)
        self.assertEqual(self._shape(r)[2:], [("start-last", "shell", "invalid-input"), ("plain", "shell", "lines")])

    def test_shell_slow_output_start_does_not_stop_at_the_first_prompt(self):
        script = _shell_script(self.SL, [b"14:03:41.492 cmd: 'bad one' FAILURE\n"])
        script.insert(5, 2.5)  # >1 s of silence after the command echo
        r = self._run([{"exec": b""}, {"exec": b""}, {"shell": script}])
        self.assertTrue(r["read_ok"], r)
        self.assertEqual(r["refused_lines"], ["bad one"])

    def test_shell_chunk_ending_in_angle_bracket_mid_output_does_not_stop(self):
        out = [b"14:03:41.492 cmd: 'bad one' FAILURE\n14:03:41.493 note <x>", 1.5,
               b"\n14:03:41.494 cmd: 'bad two' FAILURE\n"]
        r = self._run([{"exec": b""}, {"exec": b""}, {"shell": _shell_script(self.SL, out)}])
        self.assertEqual(r["refused_lines"], ["bad one", "bad two"])

    def test_shell_stops_only_at_the_exact_prompt_after_the_echo(self):
        out = [b"14:03:41.492 cmd: 'bad one' FAILURE\nother#", 1.5, b"\n14:03:41.494 cmd: 'bad two' FAILURE\n"]
        r = self._run([{"exec": b""}, {"exec": b""}, {"shell": _shell_script(self.SL, out)}])
        self.assertEqual(r["refused_lines_count"], 2)

    def test_only_these_commands_are_ever_sent(self):
        r = self._run([{"exec": b""}, {"exec": b""}, {"shell_error": 1}, {"shell_error": 1}])
        self.assertEqual(self._execs(), [self.SL, self.PLAIN])
        self.assertEqual(self.sent, [("exec", self.SL), ("exec", self.PLAIN)])

    def test_deadline_is_shared_across_attempts(self):
        r = self._run([{"exec": b"", "gap": 20}, {"exec": _BARE_LOG.encode()}])
        self.assertTrue(r["read_ok"], r)
        t1 = self.clients[0].connect.call_args[1]["timeout"]
        t2 = self.clients[1].connect.call_args[1]["timeout"]
        self.assertAlmostEqual(t1, 60, delta=1)
        self.assertAlmostEqual(t2, 40, delta=1)

    def test_deadline_exhausted_is_a_clean_timeout(self):
        r = self._run([{"exec": b"", "gap": 70}, {"exec": _BARE_LOG.encode()}])
        self._assert_failed(r, "Timeout")
        self.assertEqual(len(self.clients), 1)
        self.assertEqual(r["attempts"], [{"command": "start-last", "channel": "exec", "bytes": 0, "outcome": "error",
                                          "error_type": "Timeout"}])

    # --- failures (always with attempts, never output text or secrets)
    def _assert_failed(self, r, error_type, secret="pw-Zed-1"):
        self.assertTrue(r["success"])
        self.assertFalse(r["read_ok"])
        self.assertEqual(r["error_type"], error_type)
        self.assertTrue(r["error"])
        self.assertEqual((r["refused_lines"], r["refused_lines_count"], r["shown_count"], r["success_lines_count"]),
                         ([], 0, 0, 0))
        self.assertNotIn("command_used", r)
        self.assertIsInstance(r["attempts"], list)
        for a in r["attempts"]:
            self.assertLessEqual(set(a), {"command", "channel", "outcome", "error_type", "bytes"})
            self.assertIn(a["command"], ("start-last", "plain"))
            self.assertIn(a["channel"], ("exec", "shell"))
            self.assertIn(a["outcome"], ("lines", "no-lines", "invalid-input", "empty", "error"))
            self.assertIsInstance(a["bytes"], int)
        self.assertNotIn(secret, json.dumps(r))

    def test_no_log_lines_start_last_and_plain(self):
        r = self._run([{"exec": b"switch1#\nno entries\n"}] * 2)
        self._assert_failed(r, "NoLogLines")
        self.assertEqual(self._shape(r), [("start-last", "exec", "no-lines"), ("plain", "exec", "no-lines")])
        self.assertEqual(len(self.clients), 2)  # real answers: no shell retry

    def test_empty_everywhere_is_no_log_lines_not_read_failed(self):
        plan = [{"exec": b""}, {"exec": b""}, {"shell": _shell_script(self.SL, [])}, {"shell": _shell_script(self.PLAIN, [])}]
        r = self._run(plan)
        self._assert_failed(r, "NoLogLines")
        self.assertEqual(len(r["attempts"]), 4)

    def test_not_iosxe_command_rejected(self):
        r = self._run([{"exec": self.INVALID}, {"exec": self.INVALID}])
        self._assert_failed(r, "NotSupported")

    def test_shell_also_fails(self):
        r = self._run([{"exec": b""}, {"exec": b""}, {"shell_error": 1}, {"shell_error": 1}])
        self._assert_failed(r, "ReadFailed")
        self.assertEqual([a["outcome"] for a in r["attempts"]], ["empty", "empty", "error", "error"])
        self.assertEqual(r["attempts"][2]["error_type"], "SSHException")

    def test_auth_failure(self):
        r = self._run([{"connect_error": _paramiko.AuthenticationException("bad pw-Zed-1")}])
        self._assert_failed(r, "AuthenticationFailed")
        self.assertEqual(len(self.clients), 1)
        self.assertEqual(r["attempts"][0]["error_type"], "AuthenticationFailed")

    def test_connection_refused_by_acl_stops_after_one(self):
        r = self._run([{"connect_error": ConnectionRefusedError("refused pw-Zed-1")}])
        self._assert_failed(r, "ConnectionFailed")
        self.assertEqual(len(self.clients), 1)

    def test_ssh_negotiation_error(self):
        self._assert_failed(self._run([{"connect_error": _paramiko.SSHException("no kex")}]), "ConnectionFailed")

    def test_connect_timeout(self):
        self._assert_failed(self._run([{"connect_error": _socket.timeout("timed out")}]), "Timeout")

    def test_connect_failure_after_an_empty_read_keeps_the_attempts(self):
        r = self._run([{"exec": b""}, {"connect_error": ConnectionResetError("reset")}])
        self._assert_failed(r, "ConnectionFailed")
        self.assertEqual([a["outcome"] for a in r["attempts"]], ["empty", "error"])

    def test_read_timeout_in_shell(self):
        r = self._run([{"exec": b""}, {"exec": b""}, {"shell": []}])  # shell never prints a prompt
        self._assert_failed(r, "Timeout")

    def test_unexpected_error_is_contained(self):
        with patch.object(main, "_ssh_show_log", side_effect=RuntimeError("boom pw-Zed-1")):
            r = main.refused_lines(dict(self.CONN), self._args())
        self._assert_failed(r, "RuntimeError")

    def test_paramiko_missing(self):
        with patch.object(main, "paramiko", None):
            r = main.refused_lines(dict(self.CONN), self._args())
        self._assert_failed(r, "SshUnavailable")

    def test_error_text_never_contains_the_password(self):
        r = main._refused_lines_failure(self.CONN, "switch1", 900, "X", "login failed for pw-Zed-1")
        self.assertNotIn("pw-Zed-1", json.dumps(r))

    # --- rolling tail instead of a size failure
    def test_large_output_keeps_the_tail_and_flags_truncation(self):
        junk = b"00:00:00.000 cmd: 'junk line' FAILURE\n" * 100
        tail = b"14:00:00.000 cmd: 'last bad' FAILURE\n14:00:01.000 cmd: 'last good' SUCCESS\n"
        with patch.object(main, "_REFUSED_MAX_BYTES", 1000):
            r = self._run([{"exec": junk + tail}])
        self.assertTrue(r["read_ok"], r)
        self.assertTrue(r["output_truncated"])
        self.assertEqual(r["refused_lines"], ["last bad"])
        self.assertEqual(r["success_lines_count"], 1)

    def test_channel_reader_keeps_rolling_tail(self):
        ch = _FakeChannel([b"a" * 600, b"b" * 600])
        text, truncated = main._read_ssh_channel(ch, main.time.monotonic() + 60, 1000)
        self.assertTrue(truncated)
        self.assertEqual(text, "a" * 400 + "b" * 600)

    def test_channel_reader_small_output_not_truncated(self):
        text, truncated = main._read_ssh_channel(_FakeChannel([b"abc"]), main.time.monotonic() + 60, 1000)
        self.assertEqual((text, truncated), ("abc", False))


class RefusedLinesArgsTests(unittest.TestCase):
    def _parse(self, *argv):
        args = main.build_parser().parse_args(["--op", "netconf-refused-lines", *argv])
        main._normalize_args(args)
        return args

    def test_op_registered(self):
        self.assertIs(main._DISPATCH["netconf-refused-lines"], main.refused_lines)

    def test_empty_values_accepted(self):
        a = self._parse("--timeout=", "--window_seconds=", "--max_lines=")
        self.assertEqual((a.timeout, a.window_seconds, a.max_lines), (None, None, None))

    def test_values_parse_both_spellings(self):
        a = self._parse("--timeout=40", "--window-seconds=60", "--max-lines=5")
        self.assertEqual((a.timeout, a.window_seconds, a.max_lines), (40, 60, 5))
        a = self._parse("--window_seconds", "120", "--max_lines", "7")
        self.assertEqual((a.window_seconds, a.max_lines), (120, 7))

    def test_gateway_passes_every_decorator_field_empty(self):
        a = self._parse("--timeout=", "--window_seconds=", "--max_lines=", "--host=192.0.2.1")
        self.assertEqual(a.host, "192.0.2.1")

    def test_other_ops_accept_the_new_flags_empty(self):
        args = main.build_parser().parse_args(["--op", "netconf-is-alive", "--window_seconds=", "--max_lines="])
        self.assertIsNone(args.window_seconds)
