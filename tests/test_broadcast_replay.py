import logging
import unittest
from unittest.mock import patch

from checks import broadcast, lib


class BroadcastReplayTest(unittest.TestCase):
    def make_check(self, second_report):
        first_report = {"packets": 100, "successful": 100, "failed": 0, "truncated": 0}
        check = broadcast.BroadcastCheck(logging.getLogger(__name__))
        with (
            patch.object(broadcast, "get_if_hwaddr", return_value="02:00:00:00:00:24"),
            patch.object(broadcast.time, "sleep"),
            patch.object(broadcast, "sendpfast", side_effect=[first_report, second_report]) as replay,
        ):
            check.run("eth0")
            result = check.result()[0]
            self.assertEqual(replay.call_count, 2)
            for call in replay.call_args_list:
                self.assertEqual(len(call.args[0]), 100)
                self.assertEqual(call.kwargs, {"iface": "eth0", "parse_results": True})
        return check, result

    def test_complete_replays_are_required_before_scoring_receiver_loss(self):
        check, result = self.make_check({"packets": 100, "successful": 100, "failed": 0, "truncated": 0})
        self.assertEqual(result[1], lib.PASSED)
        self.assertIn("TX reports 100/100, 100/100", result[2])
        check.seen_full_burst = True
        self.assertEqual(check.result()[0][1], lib.FAILED)

    def test_partial_or_unverified_replay_warns_even_when_receiver_saw_nothing(self):
        for report in (
            None,
            {"packets": 99, "successful": 99, "failed": 0, "truncated": 0},
            {"packets": 99, "successful": 99, "failed": 1, "truncated": 0},
            {"packets": 100, "successful": 100, "failed": 0, "truncated": 1},
            {"packets": 100, "successful": 100, "failed": 0},
            {"packets": 100, "successful": 99, "failed": 0, "truncated": 0},
        ):
            with self.subTest(report=report):
                _, result = self.make_check(report)
                self.assertEqual(result[1], lib.WARNING)
