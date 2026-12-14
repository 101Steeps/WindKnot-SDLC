"""WindKnot terminal UI: pure views, engine commands, and a real terminal session."""
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(TESTS))
import windknot_projection as projection_module
import windknot_tui as tui
from test_windknot_projection import COMMIT, ISSUE, synthetic_home


def text(lines):
    return '\n'.join(''.join(part for part, _ in line) for line in lines)


class ViewTests(unittest.TestCase):
    def setUp(self):
        self.temporary = TemporaryDirectory()
        self.home = synthetic_home(self.temporary.name)
        self.ollama = patch.object(projection_module, 'ollama', return_value=None)
        self.ollama.start()
        self.model = tui.Model(self.home)

    def tearDown(self):
        self.ollama.stop()
        self.temporary.cleanup()

    def test_overview_shows_models_runtime_and_waiting_decisions(self):
        body = text(tui.overview_view(self.model))
        self.assertIn('1 decision waiting for you', body)
        self.assertIn('gemma4:12b-it-qat', body)
        self.assertIn('cloud (codex)', body)
        self.assertIn('No runtime has been promoted to stable', body)
        self.assertIn('Ollama unreachable', text([self.model.header()]))

    def test_approvals_list_actions_and_footer_offers_their_keys(self):
        self.model.tab = 1
        body = text(self.model.body())
        self.assertIn('Accept or abandon the verified change', body)
        self.assertIn('[a] accept the change', body)
        self.assertIn('[x] abandon the mission', body)
        self.assertIn('a accept the change', text([self.model.footer()]))

    def test_history_missions_offer_no_actions(self):
        self.model.tab = 2
        missions = self.model.missions
        self.model.selected['Missions'] = next(i for i, m in enumerate(missions) if not m['active'])
        self.assertIsNone(self.model.decision_for_view())
        self.assertNotIn('abandon', text([self.model.footer()]))

    def test_mission_detail_shows_timeline_gates_and_coloured_diff(self):
        self.model.tab = 2
        self.model.selected['Missions'] = next(i for i, m in enumerate(self.model.missions) if m['id'] == ISSUE)
        self.model.open()
        lines = self.model.body()
        body = text(lines)
        self.assertIn('RUN TIMELINE', body)
        self.assertIn('700 → 300 tok', body)
        self.assertIn('Expected tests', body)
        styles = {part: style for line in lines for part, style in line}
        self.assertEqual(styles['  +new'], tui.ADD)
        self.assertEqual(styles['  -old'], tui.DEL)
        self.model.back()
        self.assertIsNone(self.model.detail)

    def test_navigation_stays_in_bounds(self):
        self.model.tab = 2
        for _ in range(10):
            self.model.move(1)
        self.assertEqual(self.model.selected['Missions'], len(self.model.missions) - 1)
        for _ in range(10):
            self.model.move(-1)
        self.assertEqual(self.model.selected['Missions'], 0)

    def test_refresh_reloads_when_recorded_state_changes(self):
        self.assertFalse(self.model.refresh_if_changed())
        later = time.time() + 5
        path = self.home / 'state/issues' / ISSUE / 'resolution.json'
        path.write_text(json.dumps({'resolution': 'accepted'}))
        os.utime(path, (later, later))
        self.assertTrue(self.model.refresh_if_changed())
        self.assertEqual(self.model.decisions, [])


class CommandTests(unittest.TestCase):
    def test_commands_target_the_installation_engine_and_recorded_runtime(self):
        item = {'url': 'https://github.com/o/r/issues/7', 'actions': ['accept', 'abandon', 'integrate', 'run'],
                'runtime': {'channel': 'candidate', 'commit': COMMIT}}
        home = Path('/srv/windknot')
        engine = [sys.executable, '-B', '-E', '-s', str(home / 'bin/windknot_runtime.py')]
        tail = ['--candidate', COMMIT, '--install-root', str(home)]
        self.assertEqual(tui.command_for(home, item, 'accept'),
                         engine + ['resolve', item['url'], '--resolution', 'accepted'] + tail)
        self.assertEqual(tui.command_for(home, item, 'abandon'),
                         engine + ['resolve', item['url'], '--resolution', 'abandoned'] + tail)
        self.assertEqual(tui.command_for(home, item, 'integrate'),
                         engine + ['integrate', item['url'], '--execute-trusted-integration'] + tail)
        self.assertEqual(tui.command_for(home, item, 'run'), engine + ['run', item['url']] + tail)

    def test_unavailable_or_unbound_actions_are_refused(self):
        item = {'url': 'https://github.com/o/r/issues/7', 'actions': ['abandon'],
                'runtime': {'channel': 'candidate', 'commit': COMMIT}}
        for bad in ({**item, 'actions': []}, {**item, 'runtime': None}, {**item, 'url': None}):
            with self.subTest(item=bad), self.assertRaises(ValueError):
                tui.command_for('/srv/windknot', bad, 'abandon')
        with self.assertRaises(ValueError):
            tui.command_for('/srv/windknot', item, 'accept')

    def test_requires_an_interactive_terminal(self):
        with TemporaryDirectory() as temporary, patch.object(sys, 'stdin') as stdin:
            stdin.isatty.return_value = False
            self.assertEqual(tui.main(synthetic_home(temporary)), 1)


FAKE_ENGINE = r'''
import json, sys
from pathlib import Path
Path(sys.argv[0]).with_name('calls.json').write_text(json.dumps(sys.argv[1:]))
with open('/dev/tty') as tty_in, open('/dev/tty', 'w') as tty_out:
    tty_out.write('FAKE ENGINE: Approve this decision? '); tty_out.flush()
    answer = tty_in.readline().strip()
Path(sys.argv[0]).with_name('answer.txt').write_text(answer)
sys.exit(0 if answer == 'y' else 1)
'''


@unittest.skipUnless(sys.platform == 'linux', 'Linux pseudo-terminal')
class TerminalSessionTests(unittest.TestCase):
    def test_owner_action_runs_engine_in_the_same_terminal(self):
        import pty
        import select
        with TemporaryDirectory() as temporary:
            home = synthetic_home(temporary)
            (home / 'bin').mkdir()
            (home / 'bin/windknot_runtime.py').write_text(FAKE_ENGINE)
            pid, fd = pty.fork()
            if pid == 0:
                os.environ.update(TERM='xterm', LINES='40', COLUMNS='140',
                                  WINDKNOT_OLLAMA_URL='http://127.0.0.1:9')
                os.execv(sys.executable, [sys.executable, '-B', str(SCRIPTS / 'windknot_runtime.py'),
                                          'tui', '--install-root', str(home)])
            output = b''

            def pump(seconds, until=None):
                nonlocal output
                end = time.time() + seconds
                while time.time() < end and not (until and until in output):
                    ready, _, _ = select.select([fd], [], [], 0.1)
                    if ready:
                        try:
                            output += os.read(fd, 65536)
                        except OSError:
                            return

            try:
                pump(10, b'Accept or abandon')
                os.write(fd, b'2')
                pump(3, b'[a] accept')
                os.write(fd, b'a')
                pump(10, b'FAKE ENGINE')
                self.assertIn(b'FAKE ENGINE: Approve this decision?', output)
                os.write(fd, b'y\n')
                pump(5, b'Press Enter')
                os.write(fd, b'\n')
                pump(3)
                os.write(fd, b'q')
                pump(3)
                _, status = os.waitpid(pid, 0)
            finally:
                os.close(fd)
            self.assertEqual(os.waitstatus_to_exitcode(status), 0)
            calls = json.loads((home / 'bin/calls.json').read_text())
            self.assertEqual(calls[:4], ['resolve', 'https://github.com/o/r/issues/7', '--resolution', 'accepted'])
            self.assertEqual(calls[-4:], ['--candidate', COMMIT, '--install-root', str(home)])
            self.assertEqual((home / 'bin/answer.txt').read_text(), 'y')


if __name__ == '__main__':
    unittest.main()
