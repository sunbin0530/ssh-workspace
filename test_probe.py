import unittest

from command_policy import deletion_reason
from probe import (SECTION_NAMES, SECTION_TIMEOUT_SECONDS, build_probe_command, missing_sections,
                   parse_probe_output, select_sections)
from redaction import contains_credential


class ProbeCommandTests(unittest.TestCase):
    def test_command_is_one_printable_line_within_the_job_limit(self):
        command = build_probe_command('PRB1234567890')
        self.assertNotIn('\n', command)
        self.assertLess(len(command), 8000)
        self.assertFalse(any(ord(char) < 32 for char in command))

    def test_command_labels_every_section(self):
        command = build_probe_command('PRBX')
        for name in SECTION_NAMES:
            self.assertIn("'PRBX:%s'" % name, command)

    def test_every_section_is_bounded_on_the_remote_side(self):
        command = build_probe_command('PRBX')
        self.assertIn('command -v timeout', command)
        self.assertIn("TO='timeout %d'" % SECTION_TIMEOUT_SECONDS, command)
        self.assertEqual(command.count('$TO sh -c '), len(SECTION_NAMES))

    def test_section_timeout_intervals_stay_below_the_client_budget(self):
        # The client wait is only a backstop: its worst case must exceed the remote worst case.
        for count in (1, len(SECTION_NAMES)):
            with self.subTest(sections=count):
                worst_remote = SECTION_TIMEOUT_SECONDS * count
                self.assertGreater(min(55, 10 + 6 * count), worst_remote)

    def test_section_timeout_must_be_positive(self):
        with self.assertRaises(ValueError):
            build_probe_command('PRBX', section_timeout=0)

    def test_command_never_needs_deletion_approval_or_contains_credentials(self):
        command = build_probe_command('PRBX')
        self.assertIsNone(deletion_reason(command))
        self.assertFalse(contains_credential(command))

    def test_filter_keeps_section_order_and_rejects_unknown_names(self):
        chosen = select_sections(['network', 'identity'])
        self.assertEqual([name for name, _ in chosen], ['identity', 'network'])
        with self.assertRaises(ValueError):
            select_sections(['identity', 'nope'])
        self.assertEqual(select_sections([]), select_sections(None))


class ProbeParserTests(unittest.TestCase):
    def test_parser_ignores_the_pty_echo_and_splits_sections(self):
        echo = ("printf '\\n%s\\n' 'PRB1:identity'; id -un; "
                "printf '\\n%s:%s\\n' 'PRB1:end' \"$?\"")
        output = '\n'.join([
            'user@host:~$ ' + echo,
            '',
            'PRB1:identity',
            'root',
            'root',
            'host-a',
            '/home/user',
            'PRB1:end:0',
            '',
            'PRB1:system',
            'Linux 6.1.0 x86_64',
            'PRB1:end:0',
            '',
        ])
        sections = parse_probe_output(output, 'PRB1')
        self.assertEqual([item['name'] for item in sections], ['identity', 'system'])
        self.assertEqual(sections[0]['exit'], 0)
        self.assertIn('host-a', sections[0]['output'])
        self.assertNotIn('PRB1', sections[0]['output'])

    def test_parser_accepts_crlf_and_strips_ansi(self):
        output = 'PRB2:network\r\n\x1b[32mok\x1b[0m\r\nPRB2:end:1\r\n'
        sections = parse_probe_output(output, 'PRB2')
        self.assertEqual(sections[0]['output'], 'ok')
        self.assertEqual(sections[0]['exit'], 1)

    def test_parser_ignores_another_calls_markers(self):
        output = 'PRB9:identity\nleak\nPRB9:end:0\n'
        self.assertEqual(parse_probe_output(output, 'PRB1'), [])

    def test_a_timed_out_section_keeps_exit_124(self):
        found = parse_probe_output('PRB5:network\nPRB5:end:124\n', 'PRB5')
        self.assertEqual(found[0]['exit'], 124)
        self.assertEqual(found[0]['output'], '')

    def test_section_truncation_is_reported(self):
        output = 'PRB3:workload\n' + ('x' * 50) + '\nPRB3:end:0\n'
        sections = parse_probe_output(output, 'PRB3', max_section_chars=10)
        self.assertTrue(sections[0]['truncated'])
        self.assertEqual(len(sections[0]['output']), 10)

    def test_missing_sections_are_reported(self):
        found = parse_probe_output('PRB4:identity\nroot\nPRB4:end:0\n', 'PRB4')
        self.assertEqual(missing_sections(found, ['identity', 'network']), ['network'])


if __name__ == '__main__':
    unittest.main()
