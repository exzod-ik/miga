import json
import subprocess
import unittest
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, patch

import series_controller as sc
import split
from test_split import series


class Controller(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.model = series('aba')
        self.case = 'download-80-0'
        self.cal = self.model['config']['calibrationKbps']
        self.plan = split.plan(self.cal['direct'], self.cal['mixed'])['cases']
        self.stages = []
        self.driver = SimpleNamespace(base=self.base, stage=self.stage, sha=self.model['server'],
                                      digests={'A': 'a' * 64, 'B': 'b' * 64}, sample=Mock())
        self.driver.sample.side_effect = self.measure
        self.saved = self.base / 'aba-28-close42.json'
        self.vm = dict(memory='4096', SnapFldr=str(self.base), CurrentSnapshotUUID='original')
        self.check = self.enterContext(patch.object(sc.lab, 'check', return_value=self.vm))
        self.snapshots = self.enterContext(patch.object(sc.lab, 'vb', return_value='SnapshotUUID="original"'))
        self.resources = self.enterContext(patch.object(sc, 'host_resources', return_value=(10, 12 * sc.GIB)))
        self.enterContext(patch.object(sc.time, 'sleep'))

    @contextmanager
    def stage(self, label):
        self.stages.append(label)
        yield 'same', self.model[label], [], SimpleNamespace(poll=lambda: None)

    def measure(self, name, case, label, logs, proc, seconds, warm):
        return self.model['samples'][name + ('-A1' if label == 'A' else '-B2')]

    def execute(self, mode='aba', **kwargs):
        return sc.run(self.driver, lambda: sc.run_series(self.driver, mode, [self.case], mode,
                                                          self.cal, self.plan, **kwargs))

    def test_legacy_resume_keeps_intervals_and_attempt_limits(self):
        legacy = series('aaa')
        legacy['config']['cases'].extend(['remove-1', 'remove-3', 'remove-4', 'remove-50'])
        del legacy['samples']['direct-A1'], legacy['samples']['mixed-A2']
        legacy['samples']['remove-4-A1'] = {}
        legacy.update(rejects=[dict(slot=slot) for slot in ('direct-A1', 'direct-A1', 'mixed-A2', 'remove-3-A1')],
                      missing=['direct-A1', 'remove-1-A1'])
        original = self.base / 'aaa.json'
        original.write_text(json.dumps(legacy), encoding='utf8')
        before = original.read_bytes()
        args = self.driver, 'aaa', list(self.plan), 'aaa', self.cal, self.plan
        path, state, phases, rejected = sc.prepare_series(*args)
        self.assertEqual(path.name, 'aaa-28-close42.json')
        self.assertEqual(len(state['samples']), 82)
        self.assertEqual(len(state['rejects']), 3)
        self.assertEqual(state['missing'], [])
        self.assertEqual(rejected['mixed-A2'], 1)
        self.assertEqual(sum(len(points) for _, points in phases), 84)
        self.assertFalse(self.stages)
        resumed = sc.run_series(*args)
        self.assertEqual(len(resumed['samples']), 84)
        self.assertEqual(self.driver.sample.call_args.args[0], 'mixed')
        self.assertEqual(sc.run_series(*args), resumed)
        self.assertEqual(self.driver.sample.call_count, 2)
        self.assertEqual(original.read_bytes(), before)
        self.assertEqual(split.evaluate(resumed, self.model)['verdict'], 'pass')

    def test_legacy_mismatch_cannot_create_new_series(self):
        legacy = series('aba')
        legacy['config']['cases'].extend(sorted(split.RETIRED))
        legacy['config']['hash_b'] = 'c' * 64
        legacy.update(rejects=[], missing=[])
        (self.base / 'aba.json').write_text(json.dumps(legacy), encoding='utf8')
        with self.assertRaises(ValueError):
            sc.run_series(self.driver, 'aba', list(self.plan), 'aba', self.cal, self.plan)
        self.assertFalse(self.saved.exists())
        self.assertFalse(self.stages)

    def test_express(self):
        import express
        from test_express import preview

        self.model = preview()
        (self.base / 'calibration.json').write_text(json.dumps(self.cal), encoding='utf8')
        result = express.run_express(self.driver)
        self.assertEqual(self.driver.sample.call_count, 12)
        self.assertEqual(result['minimumPercent'], 20)
        self.assertFalse(result['acceptance'])
        self.assertFalse(self.saved.exists())
        self.assertEqual(result, express.run_express(self.driver))
        self.assertEqual(self.driver.sample.call_count, 12)

    @patch('series_controller.subprocess.run')
    @patch('series_controller.subprocess.Popen')
    def test_guest_timeout_requires_worker_exit(self, launch, cleanup):
        proc = launch.return_value
        proc.pid = 113
        proc.wait.side_effect = [subprocess.TimeoutExpired('pwsh', 180), 1]
        with self.assertRaises(TimeoutError):
            sc.guest(sc.lab.GUEST, 'run')
        self.assertEqual(proc.wait.call_count, 2)
        self.assertIn('ParentProcessId=113', cleanup.call_args.args[0][-1])
        proc.wait.side_effect = subprocess.TimeoutExpired('pwsh', 180)
        with self.assertRaises(sc.RecoveryRequired):
            sc.guest(sc.lab.GUEST, 'run')

    def test_pressure_prevents_initial_stage(self):
        for values in [(33, 12 * sc.GIB), (5, int(4.87 * sc.GIB))]:
            self.resources.return_value = values
            with self.assertRaises(sc.NotReady):
                self.execute()
        self.assertFalse(self.stages)
        self.assertFalse(self.saved.exists())

    def test_partial_resume_after_guest_timeout(self):
        self.driver.sample.side_effect = [self.model['samples'][self.case + '-A1'], TimeoutError(),
                                          self.model['samples'][self.case + '-B2'],
                                          self.model['samples'][self.case + '-A3']]
        result = self.execute()
        self.assertEqual(self.stages, ['A', 'B', 'B', 'A'])
        self.assertEqual(len(result['samples']), 3)
        self.assertEqual(result['samples'][self.case + '-A1'], self.model['samples'][self.case + '-A1'])
        self.assertEqual(result, self.execute())
        self.assertEqual(self.driver.sample.call_count, 4)

    def test_failed_start_rechecks_resources(self):
        error = subprocess.CalledProcessError(1, ['VBoxManage.exe', 'startvm', 'win'])
        self.driver.stage = Mock(side_effect=error)
        self.resources.side_effect = [(10, 12 * sc.GIB), (10, 4 * sc.GIB)]
        with self.assertRaises(sc.NotReady):
            self.execute()
        self.assertEqual(self.driver.stage.call_count, 1)

    def test_failed_start_bounded(self):
        error = subprocess.CalledProcessError(1, ['VBoxManage.exe', 'startvm', 'win'])
        self.driver.stage = Mock(side_effect=error)
        with self.assertRaises(subprocess.CalledProcessError):
            self.execute()
        self.assertEqual(self.driver.stage.call_count, 3)

    def test_no_retry_if_restore_uncertain(self):
        self.check.side_effect = [self.vm, self.vm, RuntimeError('still running')]
        self.driver.sample.side_effect = TimeoutError()
        with self.assertRaises(sc.RecoveryRequired):
            self.execute()
        with self.assertRaises(sc.RecoveryRequired):
            self.execute()
        self.assertEqual(self.stages, ['A'])

    def test_changed_snapshot_or_unrelated_pending_snapshot_blocks(self):
        self.snapshots.side_effect = ['a', 'b', 'a', 'changed']
        with self.assertRaises(sc.RecoveryRequired):
            self.execute()
        self.assertEqual(self.stages, ['A'])

    def test_pending_snapshot_before_first_stage(self):
        self.snapshots.return_value = 'SnapshotName-2="miga-perf-older"'
        with self.assertRaises(sc.RecoveryRequired):
            self.execute()
        self.assertFalse(self.stages)

    def test_virtualbox_empty_tree_requires_matching_vm_state(self):
        self.snapshots.side_effect = subprocess.CalledProcessError(
            1, ['VBoxManage', 'snapshot'], output='This machine does not have any snapshots\n')
        with self.assertRaises(subprocess.CalledProcessError):
            sc.baseline()
        del self.vm['CurrentSnapshotUUID']
        self.assertEqual(sc.baseline()[sc.lab.LIN][1], '')
        self.snapshots.side_effect = subprocess.CalledProcessError(1, ['VBoxManage'], output='access denied')
        with self.assertRaises(subprocess.CalledProcessError):
            sc.baseline()

    def test_resume_after_stop_and_mismatched_config(self):
        self.execute()
        original = self.saved.read_bytes()
        self.cal['mixed'] += 100
        with self.assertRaises(ValueError):
            self.execute()
        self.assertEqual(self.saved.read_bytes(), original)
        (self.base / 'STOP').touch()
        with self.assertRaises(InterruptedError):
            self.execute('aaa')
        self.assertEqual(self.stages, ['A', 'B', 'A'])

    def test_third_rejection_is_final_across_resume(self):
        row = self.model['samples'][self.case + '-A1']
        self.driver.sample.side_effect = [ValueError('saturation')] * 3 + [row, row]
        state = self.execute('aaa')
        self.assertEqual(state['missing'], [self.case + '-A1'])
        self.assertEqual(state, self.execute('aaa'))
        self.assertEqual(self.stages, ['A', 'A'])
        self.assertEqual(self.driver.sample.call_count, 5)

    def test_guest_preflight_preserves_budget_and_third_attempt_redeploys(self):
        row = self.model['samples'][self.case + '-A1']
        candidate = self.model['samples'][self.case + '-B2']
        busy = RuntimeError("['TABLE 0 0 7 0 4', 'FAIL Guest background load did not settle line 141', 'DONE']")
        self.driver.sample.side_effect = [row, busy, dict(candidate, background=16.7),
                                          RuntimeError('drain'), candidate, row]
        state = self.execute()
        self.assertEqual(self.stages, ['A', 'B', 'B', 'A'])
        self.assertEqual([r['phase'] for r in state['rejects']], ['preflight', 'measurement', 'measurement'])
        self.assertEqual(len(state['samples']), 3)
        self.assertEqual(self.resources.call_count, 4)
        self.assertEqual(self.check.call_count, 16)

    def test_busy_guest_pauses_without_exhausting_slot(self):
        self.driver.sample.side_effect = RuntimeError('Guest background load did not settle')
        with self.assertRaises(sc.NotReady):
            self.execute()
        self.assertEqual(self.driver.sample.call_count, 3)
        self.driver.sample.side_effect = self.measure
        result = self.execute()
        self.assertEqual(len(result['rejects']), 3)
        self.assertEqual(len(result['samples']), 3)
        self.assertFalse(result['missing'])

    def test_failed_rollback_prevents_third_attempt(self):
        self.snapshots.side_effect = ['a', 'b', 'a', 'changed']
        self.driver.sample.side_effect = ValueError('saturation')
        with self.assertRaises(sc.RecoveryRequired):
            self.execute()
        self.assertEqual(self.driver.sample.call_count, 2)
        self.assertTrue((self.base / 'controller.lock').exists())

    def test_migrate_aaa_old_candidate_only_without_changing_history(self):
        old = series('aaa')
        old.pop('B')
        old['config']['hash_b'] = sc.PREVIOUS_HASH
        old['config']['cases'] = [self.case]
        slot = self.case + '-A1'
        old['samples'] = {self.case + '-A2': old['samples'][self.case + '-A2']}
        old.update(missing=[slot], rejects=[dict(slot=slot, error='Invalid sample'),
                   dict(slot=slot, error="['FAIL Guest background load did not settle line 141', 'DONE']")])
        original = self.base / 'aaa-28.json'
        self.driver.digests['B'] = sc.CLOSE42_HASH
        original.write_text(json.dumps(old), encoding='utf8')
        args = self.driver, 'aaa', [self.case], 'aaa', self.cal, self.plan
        path, state, _, counts = sc.prepare_series(*args)
        self.assertEqual(counts[slot], 1)
        self.assertEqual(state['config']['hash_b'], sc.CLOSE42_HASH)
        self.assertEqual(state['rejects'], old['rejects'])
        self.assertEqual(state['samples'], old['samples'])
        self.assertFalse(state['missing'])
        self.assertEqual(json.loads(original.read_text()), old)
        self.assertEqual(path.name, 'aaa-28-close42.json')
        self.assertFalse(self.stages)

    def test_wrong_candidate_file_is_rejected(self):
        candidate = self.base / 'Build/split-lab/B/close42'
        candidate.mkdir(parents=True)
        (candidate / 'miga_client.exe').write_bytes(b'wrong binary')
        with patch.object(sc.lab, 'HERE', self.base / 'tests/performance'):
            with self.assertRaisesRegex(ValueError, 'Unexpected close42'):
                sc.select_candidate(self.driver)
        self.assertEqual(self.driver.digests['B'], 'b' * 64)
        self.assertFalse(self.stages)

    def test_old_aba_is_never_relabelled(self):
        old = series('aba')
        old['config']['hash_b'] = sc.PREVIOUS_HASH
        old['B'] = 'client ' + sc.PREVIOUS_HASH
        old.update(rejects=[], missing=[])
        source = self.base / 'aba-28.json'
        source.write_text(json.dumps(old), encoding='utf8')
        self.driver.digests['B'] = sc.CLOSE42_HASH
        with self.assertRaisesRegex(ValueError, 'Configuration changed'):
            sc.prepare_series(self.driver, 'aba', list(self.plan), 'aba', self.cal, self.plan)
        self.assertFalse(self.saved.exists())
        self.assertEqual(json.loads(source.read_text()), old)

    def test_restart_with_one_failure_requires_fresh_stage_for_third(self):
        state = series('aaa')
        state['config']['cases'] = [self.case]
        slot = self.case + '-A1'
        state.update(samples={}, missing=[], rejects=[dict(slot=slot, error='drain')])
        path = self.base / 'aaa-28-close42.json'
        path.write_text(json.dumps(state), encoding='utf8')
        row = self.model['samples'][slot]
        self.driver.sample.side_effect = [ValueError('saturation'), row, row, row]
        result = self.execute('aaa')
        self.assertEqual(self.stages, ['A', 'A'])
        self.assertEqual(len(result['rejects']), 2)
        self.assertEqual(len(result['samples']), 3)
        self.assertEqual(self.execute('aaa'), result)
        self.assertEqual(self.driver.sample.call_count, 4)

    def test_reject_invalid_saved_row_before_start(self):
        state = self.execute()
        state['samples'][self.case + '-A1']['hang'] = True
        self.saved.write_text(json.dumps(state), encoding='utf8')
        before = self.saved.read_bytes()
        with self.assertRaises(ValueError):
            self.execute()
        self.assertEqual(self.saved.read_bytes(), before)
        self.assertEqual(self.stages, ['A', 'B', 'A'])

    def test_aaa_and_rejected_sample(self):
        row = self.model['samples'][self.case + '-A1']
        self.driver.sample.side_effect = [ValueError('saturation'), row, row, row]
        state = self.execute('aaa')
        self.assertEqual(self.stages, ['A'])
        self.assertEqual(len(state['rejects']), 1)
        self.assertFalse(state['missing'])
        self.assertEqual(len(state['samples']), 3)

    def test_timing_and_validation_injected_for_short_run(self):
        validator = Mock()
        state = self.execute(timing=dict(seconds=30, warm=10), validate=validator)
        self.assertEqual(validator.call_count, 3)
        self.assertEqual(self.driver.sample.call_args.kwargs, dict(seconds=30, warm=10))
        self.assertEqual(state['config']['seconds'], 30)
        self.assertFalse(state['safety'])


if __name__ == '__main__':
    unittest.main()
