import threading
import time
import unittest
from job_state import Jobs


class JobTests(unittest.TestCase):
    def test_requires_approval_and_discards_login_transcript(self):
        jobs = Jobs()
        key = jobs.submit('hostname')
        jobs.feed('Password: secret\nOTP: 123456\n')
        self.assertEqual(jobs.read(key)['output'], '')
        self.assertIsNone(jobs.approve(key, False))
        self.assertEqual(jobs.read(key)['status'], 'rejected')

    def test_agent_identified_deletion_is_queued_with_a_concrete_reason(self):
        jobs = Jobs()
        key = jobs.submit('./cleanup.sh', '删除 /tmp/old-report 中的过期报告')
        self.assertEqual(jobs.read(key)['status'], 'queued')
        self.assertEqual(jobs.items[key]['approval_reason'], '删除 /tmp/old-report 中的过期报告')

    def test_fragmented_markers_and_exit_status(self):
        jobs = Jobs()
        key = jobs.submit('hostname')
        wrapper = jobs.approve(key, True)
        stream = wrapper + '\r\n' + '\nSSHOTP_' + key + '_BEGIN\nnode-a\nSSHOTP_' + key + '_END:7\n'
        for char in stream:
            jobs.feed(char)
        result = jobs.read(key)
        self.assertEqual(result['status'], 'completed')
        self.assertEqual(result['output'], 'node-a')
        self.assertEqual(result['exit_code'], 7)
        self.assertIsNone(jobs.active)

    def test_bounded_output_and_secret_redaction(self):
        jobs = Jobs(limit=100)
        key = jobs.submit('example')
        jobs.approve(key, True)
        jobs.feed('\nSSHOTP_' + key + '_BEGIN\n' + 'secret' + 'x' * 2000)
        jobs.feed('\nSSHOTP_' + key + '_END:0\n')
        result = jobs.read(key, ['secret'])
        self.assertNotIn('secret', result['output'])
        self.assertTrue(result['truncated'])

    def test_unknown_outcome_blocks_resubmission(self):
        jobs = Jobs()
        key = jobs.submit('example')
        jobs.approve(key, True)
        jobs.uncertain()
        self.assertEqual(jobs.read(key)['status'], 'disconnected_outcome_unknown')
        with self.assertRaises(ValueError):
            jobs.submit('example')

    def test_interrupt_flushes_partial_output_and_frees_the_slot(self):
        jobs = Jobs()
        key = jobs.submit('cat')
        jobs.approve(key, True)
        jobs.feed('\nSSHOTP_' + key + '_BEGIN\nwaiting\n')
        self.assertEqual(jobs.read(key)['status'], 'running')
        self.assertEqual(jobs.interrupt(reason='blocked on input'), key)
        result = jobs.read(key)
        self.assertEqual(result['status'], 'interrupted')
        self.assertEqual(result['interrupt_reason'], 'blocked on input')
        self.assertEqual(result['output'], 'waiting\n')
        self.assertIsNone(jobs.active)
        self.assertIsNotNone(jobs.submit('pwd'))

    def test_wait_for_returns_at_once_when_output_already_settled(self):
        jobs = Jobs()
        key = jobs.submit('pwd')
        jobs.approve(key, True)
        jobs.feed('\nSSHOTP_' + key + '_BEGIN\n/root\nSSHOTP_' + key + '_END:0\n')
        started = time.monotonic()
        self.assertTrue(jobs.wait_for(key, 5))
        self.assertLess(time.monotonic() - started, 1)
        self.assertEqual(jobs.read(key)['output'], '/root')

    def test_wait_for_honours_its_deadline_and_keeps_partial_output(self):
        jobs = Jobs()
        key = jobs.submit('cat')
        jobs.approve(key, True)
        jobs.feed('\nSSHOTP_' + key + '_BEGIN\nwaiting\n')
        started = time.monotonic()
        self.assertFalse(jobs.wait_for(key, 0.2))
        self.assertGreaterEqual(time.monotonic() - started, 0.19)
        self.assertEqual(jobs.read(key)['status'], 'running')
        # read() holds back the unfinished line while running, so the trailing newline is gone.
        self.assertEqual(jobs.read(key)['output'], 'waiting')

    def test_running_job_surfaces_a_blocking_prompt(self):
        jobs = Jobs()
        key = jobs.submit('cp -f a b')
        jobs.approve(key, True)
        jobs.feed('\nSSHOTP_' + key + '_BEGIN\n')
        jobs.feed("cp: overwrite 'b'?")
        result = jobs.read(key)
        self.assertEqual(result['status'], 'running')
        self.assertEqual(result['pending_prompt'], "cp: overwrite 'b'?")
        self.assertIn('ssh_stdin', result['hint'])
        # The prompt line is still not part of the ordinary output.
        self.assertEqual(result['output'], '')

    def test_unfinished_line_without_prompt_shape_stays_hidden(self):
        jobs = Jobs()
        key = jobs.submit('cat')
        jobs.approve(key, True)
        jobs.feed('\nSSHOTP_' + key + '_BEGIN\nhalf-line-no-prompt')
        result = jobs.read(key)
        self.assertEqual(result['output'], '')
        self.assertNotIn('pending_prompt', result)

    def test_prompt_mentioning_a_secret_is_not_surfaced(self):
        jobs = Jobs()
        key = jobs.submit('cat')
        jobs.approve(key, True)
        jobs.feed('\nSSHOTP_' + key + '_BEGIN\npassword for hunter2:')
        result = jobs.read(key, ['hunter2'])
        self.assertNotIn('pending_prompt', result)

    def test_wait_for_wakes_as_soon_as_the_reader_finishes(self):
        jobs = Jobs()
        key = jobs.submit('sleep 1')
        jobs.approve(key, True)
        jobs.feed('\nSSHOTP_' + key + '_BEGIN\n')

        def finish():
            time.sleep(0.2)
            jobs.feed('done\nSSHOTP_' + key + '_END:0\n')

        threading.Thread(target=finish, daemon=True).start()
        started = time.monotonic()
        self.assertTrue(jobs.wait_for(key, 5))
        self.assertLess(time.monotonic() - started, 2)
        self.assertEqual(jobs.read(key)['output'], 'done')

    def test_wait_for_wakes_when_the_job_needs_approval(self):
        jobs = Jobs()
        key = jobs.submit('./cleanup.sh', '删除 /tmp 下的过期报告')

        def ask():
            time.sleep(0.2)
            self.assertTrue(jobs.mark_awaiting(key))

        threading.Thread(target=ask, daemon=True).start()
        started = time.monotonic()
        self.assertTrue(jobs.wait_for(key, 5))
        self.assertLess(time.monotonic() - started, 2)
        self.assertEqual(jobs.read(key)['status'], 'awaiting_user_confirmation')

    def test_rejects_multiline_and_terminal_controls(self):
        for text in ('', 'echo a\necho b', 'abc\x03'):
            with self.assertRaises(ValueError):
                Jobs().submit(text)


if __name__ == '__main__':
    unittest.main()
