import importlib.util
import pathlib
import types
import unittest
from unittest import mock


SCRIPT = pathlib.Path(__file__).with_name("method-rotate.py")
SPEC = importlib.util.spec_from_file_location("method_rotate", SCRIPT)
METHOD_ROTATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(METHOD_ROTATE)


class MethodRotateFeedbackLifecycleTests(unittest.TestCase):
    def test_records_for_lead_isolates_nested_and_sibling_leads(self):
        records = [
            {"kind": "observation", "lead": "blocker-unlock:method-rotation"},
            {"kind": "observation", "lead": "blocker-unlock:method-rotation:lead-a"},
            {"kind": "observation", "lead": "blocker-unlock:method-rotation:lead-b"},
            {"kind": "observation", "lead": "yield:blocker-unlock:method-rotation:lead-a"},
        ]

        matched = METHOD_ROTATE.records_for_lead(
            records, "blocker-unlock:method-rotation:lead-a"
        )

        self.assertEqual(
            [row["lead"] for row in matched],
            [
                "blocker-unlock:method-rotation:lead-a",
                "yield:blocker-unlock:method-rotation:lead-a",
            ],
        )

    def test_records_for_lead_does_not_compact_distinct_punctuation(self):
        records = [
            {"kind": "observation", "lead": "lead:a-b"},
            {"kind": "observation", "lead": "lead:ab"},
        ]

        matched = METHOD_ROTATE.records_for_lead(records, "lead:a-b")

        self.assertEqual([row["lead"] for row in matched], ["lead:a-b"])

    def test_observation_uses_exact_action_id(self):
        records = [
            {"kind": "observation", "lead": "lead-a", "failure_class": "invalid-command"},
            {"kind": "observation", "lead": "lead-a", "failure_class": "invalid-command"},
        ]
        action = mock.Mock(return_value=types.SimpleNamespace(returncode=0, stdout="recorded feedback action id=rotate-action-123\n", stderr=""))
        observation = mock.Mock(return_value=types.SimpleNamespace(returncode=0, stdout="", stderr=""))
        with mock.patch.object(METHOD_ROTATE, "load_feedback", return_value=records), \
             mock.patch.object(METHOD_ROTATE, "record_feedback_action", action), \
             mock.patch.object(METHOD_ROTATE, "record_feedback_observation", observation):
            rc = METHOD_ROTATE.main(["method-rotate.py", "--lead", "lead-a"])

        self.assertEqual(rc, 0)
        self.assertEqual(observation.call_args.kwargs["action_id"], "rotate-action-123")

    def test_resolution_key_and_resolved_by_are_forwarded(self):
        records = [
            {"kind": "observation", "lead": "lead-a", "failure_class": "invalid-command"},
            {"kind": "observation", "lead": "lead-a", "failure_class": "invalid-command"},
        ]
        action = mock.Mock(return_value=types.SimpleNamespace(returncode=0, stdout="recorded feedback action id=rotate-action-123\n", stderr=""))
        observation = mock.Mock(return_value=types.SimpleNamespace(returncode=0, stdout="", stderr=""))
        with mock.patch.object(METHOD_ROTATE, "load_feedback", return_value=records), \
             mock.patch.object(METHOD_ROTATE, "record_feedback_action", action), \
             mock.patch.object(METHOD_ROTATE, "record_feedback_observation", observation):
            rc = METHOD_ROTATE.main([
                "method-rotate.py",
                "--lead", "lead-a",
                "--resolution-key", "blocker-unlock:method-rotation:test",
                "--resolved-by", "unit rotation",
            ])

        self.assertEqual(rc, 0)
        self.assertEqual(action.call_args.kwargs["resolution_key"], "blocker-unlock:method-rotation:test")
        self.assertEqual(observation.call_args.kwargs["resolved_by"], "unit rotation")

    def test_missing_action_id_fails_closed_without_observation(self):
        action = mock.Mock(return_value=types.SimpleNamespace(returncode=0, stdout="unexpected output\n", stderr=""))
        observation = mock.Mock()
        with mock.patch.object(METHOD_ROTATE, "load_feedback", return_value=[]), \
             mock.patch.object(METHOD_ROTATE, "record_feedback_action", action), \
             mock.patch.object(METHOD_ROTATE, "record_feedback_observation", observation):
            rc = METHOD_ROTATE.main(["method-rotate.py", "--lead", "lead-a"])

        self.assertEqual(rc, 1)
        observation.assert_not_called()

    def test_single_pivot_observation_uses_paired_action_signature(self):
        records = [
            {
                "unix": 100,
                "id": "pivot-1",
                "kind": "action",
                "lead": "lead-a",
                "action_type": "diff",
                "boundary": "Safari WebContent boundary",
                "target": "JavaScriptCore changed leaf",
            },
            {
                "unix": 101,
                "id": "pivot-1",
                "kind": "observation",
                "lead": "lead-a",
                "failure_class": "legality-wall",
                "next_action": "pivot",
                "memory_write": "method disasm-diff",
            },
        ]

        observations = [row for row in records if row["kind"] == "observation"]
        actions = [row for row in records if row["kind"] == "action"]
        repeated = METHOD_ROTATE.repeated_method(observations, actions)

        self.assertIn("action_type=diff", repeated)
        self.assertIn("boundary=safari webcontent boundary", repeated)
        self.assertIn("failure_class=legality-wall", repeated)

    def test_webkit_javascriptcore_target_without_shell_does_not_repeat_safari_boundary(self):
        rotation = METHOD_ROTATE.propose_rotation(
            "apple-cve-cve-2026-28857-safari-26-4-webkit",
            "action_type=diff | boundary=safari webcontent boundary | target=javascriptcore changed leaf",
        )

        self.assertNotEqual(rotation["label"], "Safari/WebContent instead of JSC shell")

    def test_failure_class_none_is_not_a_repeated_failed_method(self):
        records = [
            {"kind": "observation", "lead": "lead-a", "failure_class": "none", "memory_write": "same observe note"},
            {"kind": "observation", "lead": "lead-a", "failure_class": "none", "memory_write": "same observe note"},
        ]

        repeated = METHOD_ROTATE.repeated_method(records)

        self.assertIsNone(repeated)

    def test_two_pivot_observations_rotate_even_when_failure_class_is_none(self):
        """A method that keeps completing and keeps yielding nothing is exhausted.

        `next_action=pivot` is the typed exhaustion signal in the feedback schema.
        A diff/audit that ran cleanly (failure_class=none) but concluded 'pivot'
        has proven its method dead just as firmly as one that errored, so the
        rotation oracle must fire. Real shape: the netauth row below sat at
        status=routed-no-progress while its own next_unblock_command no-opped.
        """
        records = [
            {
                "unix": 100,
                "id": "rot-1",
                "kind": "action",
                "lead": "lead-a",
                "action_type": "diff",
                "boundary": "NetAuth framework consumer boundary",
                "target": "NetAuth.framework/NetAuth",
            },
            {
                "unix": 101,
                "id": "rot-1",
                "kind": "observation",
                "lead": "lead-a",
                "failure_class": "reachability-wall",
                "next_action": "pivot",
            },
            {
                "unix": 200,
                "id": "rot-2",
                "kind": "action",
                "lead": "lead-a",
                "action_type": "diff",
                "boundary": "NetAuth framework consumer boundary",
                "target": "NetAuth.framework/NetAuth",
            },
            {
                "unix": 201,
                "id": "rot-2",
                "kind": "observation",
                "lead": "lead-a",
                "failure_class": "none",
                "next_action": "pivot",
            },
        ]
        observations = [row for row in records if row["kind"] == "observation"]
        actions = [row for row in records if row["kind"] == "action"]

        repeated = METHOD_ROTATE.repeated_method(observations, actions)

        self.assertIsNotNone(repeated)
        self.assertIn("action_type=diff", repeated)
        self.assertIn("boundary=netauth framework consumer boundary", repeated)

    def test_second_pivot_observation_never_removes_rotation(self):
        """Monotonicity: more evidence of exhaustion must not yield less rotation."""
        action = {
            "unix": 100,
            "id": "rot-1",
            "kind": "action",
            "lead": "lead-a",
            "action_type": "diff",
            "boundary": "Safari WebContent boundary",
            "target": "JavaScriptCore changed leaf",
        }
        first_obs = {
            "unix": 101,
            "id": "rot-1",
            "kind": "observation",
            "lead": "lead-a",
            "failure_class": "legality-wall",
            "next_action": "pivot",
        }
        second_obs = {
            "unix": 201,
            "id": "rot-2",
            "kind": "observation",
            "lead": "lead-a",
            "failure_class": "none",
            "next_action": "pivot",
        }

        one = METHOD_ROTATE.repeated_method([first_obs], [action])
        two = METHOD_ROTATE.repeated_method([first_obs, second_obs], [action])

        self.assertIsNotNone(one)
        self.assertIsNotNone(two)

    def test_progressing_method_with_failure_class_none_is_not_rotated(self):
        """Opposite edge: a method still advancing must NOT be rotated away."""
        records = [
            {
                "unix": 100,
                "id": "ok-1",
                "kind": "action",
                "lead": "lead-a",
                "action_type": "diff",
                "boundary": "NetAuth framework consumer boundary",
                "target": "NetAuth.framework/NetAuth",
            },
            {
                "unix": 101,
                "id": "ok-1",
                "kind": "observation",
                "lead": "lead-a",
                "failure_class": "none",
                "next_action": "extend",
            },
            {
                "unix": 200,
                "id": "ok-2",
                "kind": "action",
                "lead": "lead-a",
                "action_type": "diff",
                "boundary": "NetAuth framework consumer boundary",
                "target": "NetAuth.framework/NetAuth",
            },
            {
                "unix": 201,
                "id": "ok-2",
                "kind": "observation",
                "lead": "lead-a",
                "failure_class": "none",
                "next_action": "convert",
            },
        ]
        observations = [row for row in records if row["kind"] == "observation"]
        actions = [row for row in records if row["kind"] == "action"]

        self.assertIsNone(METHOD_ROTATE.repeated_method(observations, actions))

    def test_retry_later_transient_infra_is_not_treated_as_method_exhaustion(self):
        """Opposite edge: transient infra is retry-later, never a dead method."""
        records = [
            {
                "unix": 100,
                "id": "inf-1",
                "kind": "action",
                "lead": "lead-a",
                "action_type": "verify",
                "boundary": "Tart SIP-on guest",
                "target": "verify-vm",
            },
            {
                "unix": 101,
                "id": "inf-1",
                "kind": "observation",
                "lead": "lead-a",
                "failure_class": "none",
                "next_action": "retry-later",
            },
            {
                "unix": 201,
                "id": "inf-2",
                "kind": "observation",
                "lead": "lead-a",
                "failure_class": "none",
                "next_action": "retry-later",
            },
        ]
        observations = [row for row in records if row["kind"] == "observation"]
        actions = [row for row in records if row["kind"] == "action"]

        self.assertIsNone(METHOD_ROTATE.repeated_method(observations, actions))

    def test_missing_repeated_method_refuses_resolution_record(self):
        action = mock.Mock()
        observation = mock.Mock()
        with mock.patch.object(METHOD_ROTATE, "load_feedback", return_value=[]), \
             mock.patch.object(METHOD_ROTATE, "record_feedback_action", action), \
             mock.patch.object(METHOD_ROTATE, "record_feedback_observation", observation):
            rc = METHOD_ROTATE.main([
                "method-rotate.py",
                "--lead", "lead-a",
                "--resolution-key", "blocker-unlock:method-rotation:test",
            ])

        self.assertEqual(rc, 1)
        action.assert_not_called()
        observation.assert_not_called()


if __name__ == "__main__":
    unittest.main()
