import unittest
from scenario import install, query, refresh, station


class LiveTests(unittest.TestCase):
    def test_hot_reload_retains_subscription_and_sequence(self):
        with station() as (proc, path, stream):
            self.assertEqual(query(stream, {'watch': 'bench'}), {'watching': 'bench', 'revision': 1})
            self.assertEqual(query(stream, {'sample': 47}), {'alert': False, 'sequence': 1, 'revision': 1, 'station': 'bench'})
            install(path, 2, {'bench': 45})
            refresh(proc, stream, lambda r: r['revision'] == 2)
            self.assertEqual(query(stream, {'sample': 47}), {'alert': True, 'sequence': 2, 'revision': 2, 'station': 'bench'})

    def test_rejected_revision_preserves_rules(self):
        with station() as (proc, path, stream):
            query(stream, {'watch': 'bench'})
            install(path, 2, {'bench': False})
            self.assertEqual(refresh(proc, stream, lambda r: r['reload'] != 'ready')['revision'], 1)
            self.assertTrue(query(stream, {'sample': 50})['alert'])
            self.assertFalse(query(stream, {'sample': 49})['alert'])

    def test_removed_station_needs_resubscription(self):
        with station() as (proc, path, stream):
            query(stream, {'watch': 'bench'})
            install(path, 3, {'other': 10})
            refresh(proc, stream, lambda r: r['revision'] == 3)
            self.assertIn('error', query(stream, {'sample': 50}))
            self.assertEqual(query(stream, {'watch': 'other'})['watching'], 'other')
            self.assertEqual(query(stream, {'sample': 10})['sequence'], 1)
