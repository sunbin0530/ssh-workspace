import unittest

from job_state import Jobs, SETTLED_KEEP


def make_jobs(statuses):
    jobs = Jobs()
    for index, status in enumerate(statuses):
        key = f'job{index}'
        jobs.items[key] = {'job_id': key, 'command': 'true', 'status': status}
    return jobs


class PruneSettledTests(unittest.TestCase):
    def test_retains_only_recent_settled(self):
        jobs = make_jobs(['completed'] * (SETTLED_KEEP + 40))
        with jobs.lock:
            jobs._prune_settled()
        self.assertEqual(len(jobs.items), SETTLED_KEEP)
        # 保留的是最新的那批
        self.assertIn(f'job{SETTLED_KEEP + 39}', jobs.items)
        self.assertNotIn('job0', jobs.items)

    def test_unknown_outcome_is_never_pruned(self):
        jobs = make_jobs(['disconnected_outcome_unknown'] * 3 + ['completed'] * (SETTLED_KEEP + 10))
        with jobs.lock:
            jobs._prune_settled()
        self.assertEqual(len(jobs.items), SETTLED_KEEP + 3)
        for index in range(3):
            self.assertIn(f'job{index}', jobs.items)

    def test_unsettled_jobs_are_kept(self):
        jobs = make_jobs(['running', 'queued', 'awaiting_user_confirmation'] + ['completed'] * (SETTLED_KEEP + 5))
        with jobs.lock:
            jobs._prune_settled()
        self.assertIn('job0', jobs.items)
        self.assertIn('job1', jobs.items)
        self.assertIn('job2', jobs.items)
        self.assertEqual(len(jobs.items), SETTLED_KEEP + 3)

    def test_prune_is_noop_below_threshold(self):
        jobs = make_jobs(['completed'] * 5)
        with jobs.lock:
            jobs._prune_settled()
        self.assertEqual(len(jobs.items), 5)


if __name__ == '__main__':
    unittest.main()