"""Relative-throughput guards for the hot paths.

These assert *scaling*, not wall-clock speed, so they stay meaningful on any machine: work that is
linear in the volume must not cost super-linearly. The two defects this guards against were both
invisible to correctness tests — a full-window copy per packet, and one write per character.
"""
import threading
import time
import unittest

from ssh_otp import COMMAND_CHUNK, send_command_line
from terminal_buffer import TerminalBuffer


def buffer_seconds(packets, size=4096):
    """Append `packets` packets and return the elapsed time."""
    buffer = TerminalBuffer()
    chunk = b'x' * size
    started = time.perf_counter()
    for _ in range(packets):
        buffer.append(chunk)
    return time.perf_counter() - started


class TerminalBufferThroughputTests(unittest.TestCase):
    def test_append_does_not_copy_the_whole_window_per_packet(self):
        # A ratio test does not catch this defect: once the window saturates, the old copy-per-append
        # implementation is linear again, only with a one-window constant per packet. Calibrate on
        # this machine by copying the window 100 times, then require the whole 8 MB append run to
        # cost no more than three such copies' worth of work.
        window = b'x' * (1 << 20)
        started = time.perf_counter()
        for _ in range(100):
            # bytearray() allocates and copies; a full bytes slice would return the same object.
            copied = bytearray(window)
        calibration = time.perf_counter() - started
        self.assertEqual(len(copied), 1 << 20)
        # Measured: the old implementation needs ~1700 window copies for this volume.
        self.assertLess(buffer_seconds(2000), calibration * 3,
                        'append must not copy the whole window on every packet')

    def test_window_is_bounded_while_reading(self):
        buffer = TerminalBuffer(limit=4096)
        for index in range(2000):
            buffer.append(b'%04d' % index)
        self.assertLessEqual(buffer.size, 4096)
        cursor, data, reset = buffer.since(0)
        self.assertEqual((cursor, len(data), reset), (8000, 4096, True))


class CommandLineThroughputTests(unittest.TestCase):
    @staticmethod
    def _count_packets(text):
        packets = []

        class Channel:
            def sendall(self, data):
                packets.append(data)

        send_command_line(Channel(), text, threading.Event(), pause=0)
        return packets

    def test_write_count_follows_the_chunk_size_not_the_character_count(self):
        # The maximum accepted command is 8000 characters; per-character typing would be 8000 writes.
        packets = self._count_packets('x' * 8000)
        self.assertLessEqual(len(packets), 8000 // COMMAND_CHUNK + 2)
        self.assertEqual(b''.join(packets), b'x' * 8000 + b'\r')


if __name__ == '__main__':
    unittest.main()
