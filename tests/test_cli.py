"""Fixture tests for the compiled C binary; uses Python standard library only."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

BINARY = Path(__file__).resolve().parents[1] / 'build/process-inspector'


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.entry(10, 'web worker', 4096, uid=1000)
        self.entry(2, 'database', 8192, uid=1000)
        self.entry(99, 'kernel-demo', None, uid=0)

    def tearDown(self):
        self.tmp.cleanup()

    def entry(self, pid, name, rss, uid=0):
        folder = self.root / str(pid)
        folder.mkdir(exist_ok=True)
        text = f'Name:\t{name}\nState:\tS (sleeping)\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n'
        if rss is not None:
            text += f'VmRSS:\t{rss} kB\n'
        (folder / 'status').write_text(text)

    def run_cli(self, *args, proc_root=None):
        target_root = self.root if proc_root is None else proc_root
        return subprocess.run(
            [str(BINARY), '--proc-root', str(target_root), *args],
            capture_output=True,
            text=True,
            timeout=10,
        )

    def test_help_flags(self):
        for flag in ('--help', '-h'):
            result = subprocess.run([str(BINARY), flag], capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('Usage: process-inspector', result.stdout)

    def test_rss_sort_and_unknown_memory(self):
        result = self.run_cli('--json')
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data['schema_version'], 1)
        rows = data['processes']
        self.assertEqual([x['pid'] for x in rows], [2, 10, 99])
        self.assertIsNone(rows[-1]['rss_kib'])

    def test_table_output_and_zero_rss(self):
        self.entry(15, 'zero-rss', 0, uid=0)
        result = self.run_cli('--sort', 'pid')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('LINUX PROCESS INSPECTOR', result.stdout)
        self.assertIn('4 shown / 4 matched | 0 skipped | scan capped: no', result.stdout)
        self.assertIn('zero-rss', result.stdout)
        self.assertIn('kernel-demo', result.stdout)

    def test_name_uid_filter_and_limit(self):
        result = self.run_cli('--json', '--name', 'worker', '--uid', '1000', '--limit', '1')
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data['matched'], 1)
        self.assertEqual(data['shown'], 1)
        self.assertEqual(data['processes'][0]['name'], 'web worker')

        uid_zero = self.run_cli('--json', '--uid', '0')
        self.assertEqual(uid_zero.returncode, 0, uid_zero.stderr)
        self.assertEqual([x['pid'] for x in json.loads(uid_zero.stdout)['processes']], [99])

    def test_limit_boundaries(self):
        one = self.run_cli('--json', '--limit', '1')
        self.assertEqual(one.returncode, 0, one.stderr)
        data = json.loads(one.stdout)
        self.assertEqual(data['matched'], 3)
        self.assertEqual(data['shown'], 1)

        ten_k = self.run_cli('--json', '--limit', '10000')
        self.assertEqual(ten_k.returncode, 0, ten_k.stderr)
        self.assertEqual(json.loads(ten_k.stdout)['shown'], 3)

    def test_pid_and_name_sort(self):
        self.assertEqual(json.loads(self.run_cli('--json', '--sort', 'pid').stdout)['processes'][0]['pid'], 2)
        self.assertEqual(json.loads(self.run_cli('--json', '--sort', 'name').stdout)['processes'][0]['name'], 'database')

    def test_skipped_entries_symlinks_and_non_directories(self):
        (self.root / '123').mkdir()  # missing status
        (self.root / '456').mkdir()
        (self.root / '456/status').symlink_to(self.root / '10/status')  # symlink status
        (self.root / '789').symlink_to(self.root / '10')  # symlink PID dir
        (self.root / '901').write_text('not a dir\n')  # numeric regular file

        # Non-numeric or PID 0 entries must be ignored without counting as skipped.
        (self.root / 'self').symlink_to(self.root / '10')
        (self.root / '0').mkdir()
        (self.root / '00').mkdir()

        result = self.run_cli('--json')
        self.assertEqual(result.returncode, 1)
        data = json.loads(result.stdout)
        self.assertEqual(data['skipped'], 4)
        self.assertEqual(data['matched'], 3)

    def test_fifo_status_does_not_block(self):
        if not hasattr(os, 'mkfifo'):
            self.skipTest('mkfifo unavailable')
        fifo_dir = self.root / '555'
        fifo_dir.mkdir()
        os.mkfifo(fifo_dir / 'status')
        result = self.run_cli('--json')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)['skipped'], 1)

    def test_symlink_proc_root_refused(self):
        symlink_root = Path(self.tmp.name) / 'symlink-proc'
        symlink_root.symlink_to(self.root)
        result = self.run_cli('--json', proc_root=symlink_root)
        self.assertEqual(result.returncode, 2)

    def test_json_escaping_and_terminal_controls(self):
        (self.root / '123').mkdir()
        (self.root / '123/status').write_bytes(
            b'Name:\tquote" and\x1b[31m\x9b[1m\nState:\tS\nUid:\t0\nVmRSS:\t128 kB\n'
        )
        json_res = self.run_cli('--json', '--name', 'quote')
        self.assertEqual(json_res.returncode, 0, json_res.stderr)
        self.assertNotIn('\x1b', json_res.stdout)
        self.assertNotIn('\x9b', json_res.stdout)
        data = json.loads(json_res.stdout)
        self.assertIn('\x1b', data['processes'][0]['name'])
        self.assertIn('\x9b', data['processes'][0]['name'])

        table_res = self.run_cli('--name', 'quote')
        self.assertEqual(table_res.returncode, 0, table_res.stderr)
        self.assertNotIn('\x1b', table_res.stdout)
        self.assertNotIn('\x9b', table_res.stdout)

    def test_invalid_options(self):
        bad_args = [
            ('--limit', '0'),
            ('--limit', '-1'),
            ('--limit', '+5'),
            ('--limit', '10001'),
            ('--uid', 'abc'),
            ('--uid', '+0'),
            ('--uid', '184467440737095516160'),
            ('--sort', 'cpu'),
            ('--proc-root', ''),
            ('--unknown',),
            ('--name',),
            ('positional',),
        ]
        for args in bad_args:
            self.assertEqual(self.run_cli(*args).returncode, 2, args)

    def test_empty_result_and_malformed_status_variants(self):
        empty_res = self.run_cli('--json', '--name', 'not-there')
        self.assertEqual(empty_res.returncode, 0, empty_res.stderr)
        self.assertEqual(json.loads(empty_res.stdout)['shown'], 0)

        (self.root / '123').mkdir()
        (self.root / '123/status').write_text('not a complete status file\n')

        (self.root / '124').mkdir()
        (self.root / '124/status').write_bytes(b'Name:\tevil\x00name\nState:\tS\nUid:\t0\n')

        (self.root / '125').mkdir()
        (self.root / '125/status').write_text('Name:\tdup\nState:\tS\nUid:\t1000\nUid:\t0\n')

        (self.root / '126').mkdir()
        (self.root / '126/status').write_text(f"Name:\t{'x' * 5000}\nState:\tS\nUid:\t0\n")

        result = self.run_cli('--json')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)['skipped'], 4)

    def test_missing_root(self):
        result = self.run_cli(proc_root=self.root / 'missing')
        self.assertEqual(result.returncode, 2)

    def test_broken_pipe_exits_cleanly_with_code_2(self):
        # Generate >128 KiB output so the pipe buffer fills and child observes EPIPE on close.
        long_name = 'worker-' + ('a' * 210)
        for pid in range(1000, 1500):
            self.entry(pid, long_name, pid * 10, uid=1000)

        proc = subprocess.Popen(
            [str(BINARY), '--proc-root', str(self.root), '--json', '--limit', '1000'],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert proc.stdout is not None
        assert proc.stderr is not None
        try:
            chunk = proc.stdout.read(32)
            self.assertGreater(len(chunk), 0)
            proc.stdout.close()
            stderr_data = proc.stderr.read()
        finally:
            proc.stderr.close()

        rc = proc.wait(timeout=10)
        self.assertEqual(rc, 2, f'Expected exit code 2 on EPIPE, got {rc} (stderr={stderr_data!r})')

    def test_dev_full_write_error_returns_2(self):
        dev_full = Path('/dev/full')
        if not dev_full.exists():
            self.skipTest('/dev/full unavailable')
        try:
            with dev_full.open('wb') as out:
                result = subprocess.run(
                    [str(BINARY), '--proc-root', str(self.root), '--json'],
                    stdout=out,
                    stderr=subprocess.PIPE,
                    timeout=10,
                )
        except OSError:
            self.skipTest('/dev/full not writable in this environment')
        self.assertEqual(result.returncode, 2)

    def test_live_proc_smoke(self):
        if not Path('/proc/self/status').exists():
            self.skipTest('/proc/self/status unavailable')
        result = self.run_cli('--json', '--limit', '5', proc_root='/proc')
        self.assertIn(result.returncode, (0, 1), result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data['schema_version'], 1)
        self.assertLessEqual(data['shown'], 5)


if __name__ == '__main__':
    unittest.main(verbosity=2)
