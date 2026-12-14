"""WindKnot in the terminal: see what is running, with which models, and act on decisions.

Views are pure functions of the read-only projections (windknot_projection) and
return styled lines, so they are tested without a terminal. Owner actions leave
the full-screen view and run the installation's own `windknot` command in this
terminal; the engine binds each decision to its digest and asks for confirmation
on this terminal, which agents cannot type into.
"""
try:
    import curses
except ImportError:  # Windows Python has no curses; `windknot` reaches this UI through WSL.
    curses = None
import json
from pathlib import Path
import subprocess
import sys
import time

from windknot_projection import Projection

TABS = ('Overview', 'Approvals', 'Missions', 'Activity')
# Style names map to curses colour pairs in Screen.colours().
OK, WARN, BAD, ACCENT, DIM, BOLD, ADD, DEL, PLAIN = 'ok', 'warn', 'bad', 'accent', 'dim', 'bold', 'add', 'del', ''

ACTIONS = {
    # key: (label, engine command and arguments, whether the TUI must confirm first)
    'run': ('g', 'start the mission', ['run'], True),
    'integrate': ('i', 'run trusted integration', ['integrate', '--execute-trusted-integration'], True),
    'accept': ('a', 'accept the change', ['resolve', '--resolution', 'accepted'], False),
    'abandon': ('x', 'abandon the mission', ['resolve', '--resolution', 'abandoned'], False),
}

STATUS = {
    'READY_FOR_INTEGRATION': (OK, 'ready'), 'SCOPED_VERIFIED': (OK, 'verified'),
    'AWAITING_CLOUD_REVIEW': (WARN, 'awaiting cloud review'), 'BLOCKED': (BAD, 'blocked'),
    'running': (ACCENT, 'running'), 'pending': (DIM, 'pending'), 'approved': (ACCENT, 'approved'),
    'commit_prepared': (ACCENT, 'committing'), 'HANDOFF_PREPARED': (ACCENT, 'handoff prepared'),
}


def issue_label(url):
    parts = (url or '').rstrip('/').split('/')
    if len(parts) >= 7 and parts[2] == 'github.com' and parts[5] == 'issues':
        return f'{parts[3]}/{parts[4]} #{parts[6]}'
    return url or 'local requirement'


def status_of(mission):
    if mission.get('resolution') == 'accepted':
        return OK, 'accepted'
    if mission.get('resolution') == 'abandoned':
        return DIM, 'abandoned'
    return STATUS.get(mission.get('status'), (DIM, str(mission.get('status'))))


def number(value):
    return '—' if value is None else f'{value:,}'


def ago(epoch):
    if not epoch:
        return '—'
    seconds = max(0, time.time() - epoch)
    for limit, size, unit in ((90, 1, 'just now'), (5400, 60, 'min'), (129600, 3600, 'h')):
        if seconds < limit:
            return unit if size == 1 else f'{round(seconds / size)} {unit} ago'
    return f'{round(seconds / 86400)} days ago'


def cells(*columns):
    """A line from (text, width, style) columns; width None takes the rest."""
    line = []
    for text, width, style in columns:
        text = str(text)
        if width is not None:
            text = (text[:width - 1] + '…' if len(text) > width else text).ljust(width + 2)
        line.append((text, style))
    return line


def heading(text):
    return [(text.upper(), BOLD)]


def command_for(home, item, action):
    """The installation's own engine command for an owner action on a decision."""
    if action not in item.get('actions', []) or not item.get('url') or not item.get('runtime'):
        raise ValueError('action_not_available')
    _, _, arguments, _ = ACTIONS[action]
    runtime = Path(home) / 'bin' / 'windknot_runtime.py'
    return ([sys.executable, '-B', '-E', '-s', str(runtime), arguments[0], item['url'], *arguments[1:],
             '--candidate', item['runtime']['commit'], '--install-root', str(home)])


class Model:
    """All state the screen shows, refreshed from projections when files change."""

    def __init__(self, home):
        self.home = Path(home)
        self.projection = Projection(home)
        self.tab = 0
        self.selected = {name: 0 for name in TABS}
        self.detail = None
        self.scroll = 0
        self.message = None
        self.fingerprint = None
        self.load()

    def load(self):
        projection = self.projection
        self.runtime = projection.runtime()
        self.models = projection.models()
        self.missions = projection.missions()['missions']
        self.decisions = projection.decisions()['decisions']
        self.events = projection.events()['events']
        self.fingerprint = projection.fingerprint()
        self.detail_value = projection.mission(self.detail) if self.detail else None
        self.loaded_at = time.time()

    def refresh_if_changed(self, force=False):
        if force or self.projection.fingerprint() != self.fingerprint or time.time() - self.loaded_at > 30:
            self.load()
            return True
        return False

    # ---- navigation ----------------------------------------------------------------
    def items(self):
        return {'Approvals': self.decisions, 'Missions': self.missions}.get(TABS[self.tab], [])

    def current(self):
        items = self.items()
        if not items:
            return None
        index = min(self.selected[TABS[self.tab]], len(items) - 1)
        return items[index]

    def move(self, delta):
        if self.detail:
            self.scroll = max(0, self.scroll + delta)
            return
        items = self.items()
        if items:
            name = TABS[self.tab]
            self.selected[name] = max(0, min(len(items) - 1, self.selected[name] + delta))

    def open(self):
        item = self.current()
        mission = item.get('id') if TABS[self.tab] == 'Missions' else item.get('mission') if item else None
        if mission:
            self.detail, self.scroll = mission, 0
            self.detail_value = self.projection.mission(mission)

    def back(self):
        self.detail, self.detail_value, self.scroll = None, None, 0

    def decision_for_view(self):
        """The decision the visible selection refers to, if it has one."""
        if self.detail:
            return next((item for item in self.decisions if item.get('mission') == self.detail), None)
        if TABS[self.tab] == 'Approvals':
            return self.current()
        if TABS[self.tab] == 'Missions' and self.current():
            return next((item for item in self.decisions if item.get('mission') == self.current()['id']), None)
        return None

    # ---- views ---------------------------------------------------------------------
    def header(self):
        runtime = self.runtime
        stable = (runtime.get('stable') or {}).get('selected')
        candidates = runtime['releases'].get('candidate', [])
        channel = f'stable {stable[:10]}' if stable else (
            f'candidate {candidates[-1][:10]}' if candidates else 'no runtime snapshot')
        ollama = self.models['ollama']
        return [('WindKnot', BOLD), ('  ' + (runtime['install'].get('source_name') or ''), DIM),
                (f'  ·  {channel}', PLAIN),
                (f"  ·  Ollama {ollama['version']}" if ollama['reachable'] else '  ·  Ollama unreachable',
                 PLAIN if ollama['reachable'] else BAD)]

    def tabs(self):
        line = []
        for index, name in enumerate(TABS):
            label = f' {index + 1} {name}'
            if name == 'Approvals' and self.decisions:
                label += f' ({len(self.decisions)})'
            line.append((label + ' ', 'tab' if index == self.tab and not self.detail else DIM))
            line.append(('  ', PLAIN))
        return line

    def footer(self):
        keys = '↑↓ move  ⏎ open  esc back  1-4 views  r refresh  q quit' if not self.detail else \
            '↑↓ scroll  esc back  r refresh  q quit'
        decision = self.decision_for_view()
        actions = []
        if decision:
            actions = [f'{ACTIONS[name][0]} {ACTIONS[name][1]}' for name in decision.get('actions', [])]
        return [(('  '.join(actions) + '   ') if actions else '', 'tab'), (keys, DIM)]

    def body(self):
        if self.detail:
            return mission_view(self.detail_value) if self.detail_value else [[('Mission not found.', BAD)]]
        return [overview_view, approvals_view, missions_view, activity_view][self.tab](self)


def overview_view(model):
    lines = []
    waiting = len(model.decisions)
    lines.append([(f' {waiting} decision{"s" if waiting != 1 else ""} waiting for you ', 'tab' if waiting else DIM),
                  ('   press 2 to review' if waiting else '', DIM)])
    lines.append([])
    lines.append(heading('Models'))
    loaded = {item['model'] for item in model.models['loaded']}
    for role in model.models['roles']:
        if role.get('cloud'):
            state = (ACCENT, 'cloud')
        elif role.get('enabled') is False:
            state = (DIM, 'not enabled')
        elif role.get('model') in loaded:
            state = (OK, 'loaded in memory')
        elif role.get('installed'):
            state = (PLAIN, 'installed')
        elif role.get('installed') is False:
            state = (BAD, 'missing')
        else:
            state = (DIM, 'not configured')
        lines.append(cells(('  ' + role['role'], 20, PLAIN), (role.get('model') or '—', 22, ACCENT),
                           (state[1], None, state[0])))
    ollama = model.models['ollama']
    lines.append([('  ' + (f"Ollama {ollama['version']} · " + (f"{len(loaded)} model(s) loaded" if loaded
                   else 'nothing loaded') if ollama['reachable'] else 'Ollama is not reachable'), DIM)])
    lines.append([])
    lines.append(heading('Runtime'))
    runtime = model.runtime
    policy = runtime.get('policy') or {}
    stable = (runtime.get('stable') or {}).get('selected')
    for label, value in (
            ('Stable release', stable[:12] if stable else 'none promoted'),
            ('Candidates', ', '.join(c[:12] for c in runtime['releases'].get('candidate', [])) or 'none'),
            ('Consumer capability', 'approved' if policy.get('consumer_approved') else 'none'),
            ('Standing policy', 'active' if policy.get('standing_policy') else 'none'),
            ('Cloud escalation', runtime['cloud_escalation'])):
        lines.append(cells(('  ' + label, 22, DIM), (value, None, PLAIN)))
    for blocker in runtime['blockers']:
        lines.append([('  ! ', WARN), (blocker['explanation'] or blocker['code'], WARN)])
    lines.append([])
    lines.append(heading('Recent missions'))
    lines.extend(mission_rows(model.missions[:6], None))
    return lines


def mission_rows(missions, selected):
    if not missions:
        return [[('  No missions recorded yet.', DIM)]]
    rows = [cells((' ', 1, PLAIN), ('Issue', 30, DIM), ('Status', 14, DIM), ('Stage', 22, DIM),
                  ('Models', 20, DIM), ('Tokens', 8, DIM), ('Updated', None, DIM))]
    for index, mission in enumerate(missions):
        style, label = status_of(mission)
        marker = '▸' if index == selected else ('●' if mission.get('active') else ' ')
        row = cells((marker, 1, 'select' if index == selected else ACCENT), (issue_label(mission['url']), 30, BOLD if index == selected else PLAIN),
                    (label, 14, style), ((mission.get('stage') or '—').replace('_', ' '), 22, PLAIN),
                    (', '.join(mission['models']) or '—', 20, PLAIN),
                    (number(mission['tokens']['prompt'] + mission['tokens']['output']), 8, PLAIN),
                    (ago(mission.get('updated')), None, DIM))
        rows.append(row)
    rows.append([])
    rows.append([('  ● active mission (the only one WindKnot can act on)', DIM)])
    return rows


def missions_view(model):
    return [heading('Missions'), []] + mission_rows(model.missions, model.selected['Missions'])


def approvals_view(model):
    lines = [heading('Waiting for you'), []]
    if not model.decisions:
        return lines + [[('  Nothing needs your decision right now.', DIM)]]
    selected = min(model.selected['Approvals'], len(model.decisions) - 1)
    for index, item in enumerate(model.decisions):
        mark = ('>', 'select') if index == selected else (' ', PLAIN)
        lines.append([mark, (' ' + item['title'], BOLD), ('   ' + issue_label(item.get('url')), ACCENT)])
        lines.append([('    ' + item['detail'], PLAIN)])
        keys = '   '.join(f'[{ACTIONS[name][0]}] {ACTIONS[name][1]}' for name in item['actions'])
        lines.append([('    ' + keys, OK if index == selected else DIM)])
        lines.append([])
    lines.append([('  Actions run the engine in this terminal. Decisions are bound to their digest and you',
                   DIM)])
    lines.append([('  confirm each one with y. ⏎ opens the mission.', DIM)])
    return lines


def mission_view(mission):
    style, label = status_of(mission)
    lines = [[(issue_label(mission['url']), BOLD), ('   ', PLAIN), (label, style),
              ('   ● active' if mission.get('active') else '   history', ACCENT if mission.get('active') else DIM)],
             [(f"  {mission['url']}", DIM)],
             cells(('  Scope', 14, DIM), (mission['scope'].get('source') or '—', None, PLAIN)),
             cells(('  Stage', 14, DIM), ((mission.get('stage') or '—').replace('_', ' '), None, PLAIN))]
    if mission.get('reason'):
        lines.append([('  ! ' + (mission.get('explanation') or mission['reason']), BAD)])
        lines.append([('    ' + mission['reason'], DIM)])
    if mission.get('resolution') == 'accepted':
        lines.append([(f"  ✓ Accepted: branch {mission.get('branch')} at {(mission.get('commit') or '')[:12]}", OK)])
    lines.append([])
    lines.append(heading('Run timeline'))
    if not mission['runs']:
        lines.append([('  No model runs recorded.', DIM)])
    for run in mission['runs']:
        execution = run.get('execution')
        lines.append([('  ◆ ', ACCENT), (run['run'].replace('_', ' '), BOLD),
                      (f"  {(run.get('status') or '').replace('_', ' ')}", DIM),
                      (f'  {execution.replace("_", " ")}' if execution and execution != 'pending' else '',
                       OK if execution == 'executable_pass' else DIM)])
        for call in run['calls']:
            elapsed = call.get('elapsed_ms')
            lines.append(cells(('    ' + (call.get('stage') or '').replace('_', ' '), 22, PLAIN),
                               (call.get('model') or '—', 22, ACCENT),
                               (f"{number(call.get('prompt_tokens'))} → {number(call.get('output_tokens'))} tok", 20, PLAIN),
                               (f'{elapsed / 1000:.1f} s' if elapsed else '—', 8, PLAIN),
                               ((call.get('status') or '').replace('_', ' '), None, DIM)))
        if not run['calls']:
            lines.append([('    no model calls', DIM)])
    lines.append([])
    lines.append(heading('Gates and evidence'))
    enrollment = mission.get('enrollment') or {}
    review = enrollment.get('review') or {}
    calls = mission['calls']
    for label, value in (
            ('Reviewer', f"cloud ({review.get('provider')})" if review.get('kind') == 'cloud'
             else 'local' if review else '—'),
            ('Review verdict', mission.get('review_verdict') or '—'),
            ('Focused checks', f"{len(mission['verification']['checks'])} recorded"
             if mission['verification'].get('checks') else '—'),
            ('Security scan', mission['security'].get('scan') or '—'),
            ('Model calls', f"{number(calls['engineering'])} engineering · {number(calls['review'])} review · "
                            f"{number(calls['cloud'])} cloud"),
            ('Local tokens', f"{number(mission['tokens']['prompt'])} in · {number(mission['tokens']['output'])} out"),
            ('Approved', f"{(enrollment.get('approved_at') or '—')[:16].replace('T', ' ')} "
                         f"({(enrollment.get('approved_by') or '').replace('_', ' ')})"),
            ('Expected tests', number(enrollment.get('expected_tests')))):
        lines.append(cells(('  ' + label, 18, DIM), (value, None, PLAIN)))
    for attempt in mission['integration_attempts']:
        lines.append([('  Trusted integration: ', DIM),
                      (f"{attempt['status']} · {number(attempt.get('tests'))} tests",
                       OK if attempt['status'] == 'pass' else WARN)])
    findings = [finding for review in mission['reviews'] for finding in review.get('findings', [])]
    if findings:
        decisions = {}
        for record in mission['executable_review']:
            decisions.update({key: value for key, value in record.get('decisions', [])})
        lines.append([])
        lines.append(heading('Review findings'))
        for finding in findings:
            lines.append([('  • ' + str(finding.get('title') or finding.get('id')), PLAIN),
                          (f"   executable check: {decisions[finding.get('id')]}".replace('_', ' ')
                           if finding.get('id') in decisions else '', DIM)])
    lines.append([])
    lines.append(heading('Candidate change'))
    if not mission.get('patch'):
        lines.append([('  No candidate patch recorded.', DIM)])
    for text in (mission.get('patch') or '').splitlines():
        style = DIM if text.startswith(('+++', '---')) else ADD if text.startswith('+') else \
            DEL if text.startswith('-') else ACCENT if text.startswith('@@') else PLAIN
        lines.append([('  ' + text, style)])
    return lines


def activity_view(model):
    lines = [heading('Runtime events'), []]
    if not model.events:
        return lines + [[('  No runtime events recorded.', DIM)]]
    for event in model.events:
        lines.append(cells(('  ' + (event.get('time') or '')[:19].replace('T', ' '), 21, DIM),
                           ((event.get('event') or '').replace('_', ' '), 34, PLAIN),
                           (event.get('reason') or (event.get('commit') or '')[:12], None, DIM)))
    return lines


class Screen:
    """Thin curses renderer and key loop around Model."""

    def __init__(self, stdscr, model):
        self.stdscr, self.model = stdscr, model
        curses.curs_set(0)
        stdscr.timeout(1000)
        self.styles = self.colours()

    @staticmethod
    def colours():
        styles = {PLAIN: curses.A_NORMAL, BOLD: curses.A_BOLD, DIM: curses.A_DIM,
                  'select': curses.A_BOLD, 'tab': curses.A_REVERSE}
        if curses.has_colors():
            curses.start_color()
            curses.use_default_colors()
            for index, (name, colour) in enumerate(((OK, curses.COLOR_GREEN), (WARN, curses.COLOR_YELLOW),
                                                    (BAD, curses.COLOR_RED), (ACCENT, curses.COLOR_CYAN),
                                                    (ADD, curses.COLOR_GREEN), (DEL, curses.COLOR_RED)), 1):
                curses.init_pair(index, colour, -1)
                styles[name] = curses.color_pair(index)
            curses.init_pair(7, curses.COLOR_BLACK, curses.COLOR_CYAN)
            styles['tab'] = curses.color_pair(7)
            styles['select'] = curses.color_pair(4) | curses.A_BOLD
        return {**{ADD: curses.A_NORMAL, DEL: curses.A_NORMAL, OK: curses.A_NORMAL, WARN: curses.A_BOLD,
                   BAD: curses.A_BOLD, ACCENT: curses.A_NORMAL}, **styles}

    def write(self, row, line, width):
        column = 0
        for text, style in line:
            if column >= width - 1:
                break
            try:
                self.stdscr.addnstr(row, column, text, width - 1 - column, self.styles.get(style, 0))
            except curses.error:
                pass
            column += len(text)

    def draw(self):
        model, screen = self.model, self.stdscr
        screen.erase()
        height, width = screen.getmaxyx()
        self.write(0, model.header(), width)
        self.write(1, model.tabs(), width)
        self.write(2, [('─' * width, DIM)], width)
        body = model.body()
        room = max(1, height - 5)
        if model.detail:
            model.scroll = min(model.scroll, max(0, len(body) - room))
            visible = body[model.scroll:model.scroll + room]
        else:
            visible = body[:room]
        for offset, line in enumerate(visible):
            self.write(3 + offset, line, width)
        self.write(height - 2, [('─' * width, DIM)], width)
        footer = [(model.message, WARN), ('   ', PLAIN)] if model.message else []
        self.write(height - 1, footer + model.footer(), width)
        screen.refresh()

    def confirm(self, text):
        height, width = self.stdscr.getmaxyx()
        self.stdscr.timeout(-1)
        self.write(height - 1, [(' ' * (width - 1), PLAIN)], width)
        self.write(height - 1, [(text + ' [y/N] ', 'tab')], width)
        self.stdscr.refresh()
        key = self.stdscr.getch()
        self.stdscr.timeout(1000)
        return key in (ord('y'), ord('Y'))

    def act(self, action):
        model = self.model
        decision = model.decision_for_view()
        if not decision or action not in decision.get('actions', []):
            model.message = 'That action is not available here.'
            return
        _, label, _, confirm_first = ACTIONS[action]
        target = issue_label(decision.get('url'))
        if confirm_first and not self.confirm(f'{label.capitalize()} for {target}?'):
            model.message = 'Cancelled.'
            return
        argv = command_for(model.home, decision, action)
        curses.def_prog_mode()
        curses.endwin()
        print(f'\n── WindKnot: {label} · {target} ──\n', flush=True)
        try:
            result = subprocess.run(argv).returncode
        except KeyboardInterrupt:
            result = 130
        print(f'\n── finished with exit code {result} ──', flush=True)
        try:
            input('Press Enter to return to WindKnot… ')
        except (EOFError, KeyboardInterrupt):
            pass
        curses.reset_prog_mode()
        self.stdscr.clear()
        model.message = f'{label.capitalize()}: ' + ('done.' if result == 0 else f'exit code {result}; see output above.')
        model.refresh_if_changed(force=True)

    def run(self):
        keys = {ord(ACTIONS[name][0]): name for name in ACTIONS}
        while True:
            self.draw()
            key = self.stdscr.getch()
            model = self.model
            if key == -1:
                model.refresh_if_changed()
                continue
            model.message = None
            if key in (ord('q'), ord('Q')):
                return 0
            if key in (27, curses.KEY_BACKSPACE, curses.KEY_LEFT) and model.detail:
                model.back()
            elif key in (curses.KEY_UP, ord('k')):
                model.move(-1)
            elif key in (curses.KEY_DOWN, ord('j')):
                model.move(1)
            elif key == curses.KEY_PPAGE:
                model.move(-10)
            elif key == curses.KEY_NPAGE:
                model.move(10)
            elif key in (curses.KEY_ENTER, 10, 13, curses.KEY_RIGHT):
                model.open()
            elif ord('1') <= key <= ord('4'):
                model.back()
                model.tab = key - ord('1')
            elif key == 9:
                model.back()
                model.tab = (model.tab + 1) % len(TABS)
            elif key in (ord('r'), ord('R')):
                model.refresh_if_changed(force=True)
                model.message = 'Refreshed.'
            elif key in keys:
                self.act(keys[key])


def main(home):
    if curses is None:
        print('The WindKnot terminal UI runs under Linux or WSL.', file=sys.stderr)
        return 1
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print('WindKnot needs an interactive terminal. Use `windknot api …` for JSON.', file=sys.stderr)
        return 1
    model = Model(home)
    return curses.wrapper(lambda stdscr: Screen(stdscr, model).run())


if __name__ == '__main__':
    sys.exit(main(Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[1]))
