import io
import sys
import unittest
from unittest.mock import Mock, patch

import retry_maven_central as retry


class MavenCentralRetryTests(unittest.TestCase):
    def output(self, message):
        command = [sys.executable, "-c", f"print({message!r}); raise SystemExit(7)"]
        with patch.object(retry.sys, "stdout", Mock(buffer=io.BytesIO())):
            return retry.build(command)

    def test_recognizes_split_gradle_and_single_line_maven_errors(self):
        url = "https://repo.maven.apache.org/maven2/test"
        for message in (url + "\nReceived status code 429 from server", url + " status code: 429"):
            self.assertEqual(self.output(message), (7, True))
        for message in ("status code 429", url + " dependency verification failed"):
            self.assertEqual(self.output(message), (7, False))

    @patch.object(retry.time, "sleep")
    @patch.object(retry, "build")
    def test_recovery_and_exhaustion(self, build, sleep):
        for attempts, expected in (([(7, True), (0, False)], 0), ([(7, True)] * 3, 7),
                                   ([(9, False)], 9), ([(0, True)], 0)):
            build.side_effect = attempts
            sleep.reset_mock()
            self.assertEqual(retry.run(["build"]), expected)
            self.assertEqual(sleep.call_count, len(attempts) - 1)
