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

from windknot_projection import Projection, installed_models
import windknot_owner as owner_files

TABS = ('Overview', 'Approvals', 'Missions', 'Issues', 'Models', 'Activity')
# Style names map to curses colour pairs in Screen.colours().
OK, WARN, BAD, ACCENT, DIM, BOLD, ADD, DEL, PLAIN = 'ok', 'warn', 'bad', 'accent', 'dim', 'bold', 'add', 'del', ''

ACTIONS = {
    # key: (label, engine command and arguments, whether the TUI must confirm first)
    'run': ('g', 'start the mission', ['run'], True),
    'integrate': ('i', 'run trusted integration', ['integrate', '--execute-trusted-integration'], True),
    'accept': ('a', 'accept the change', ['resolve', '--resolution', 'accepted'], False),
    'abandon': ('x', 'abandon the mission', ['resolve', '--resolution', 'abandoned'], False),
    'claude_review': ('c', 'run the Claude review', ['claude-review'], True),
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
        self.owner = owner_files.Owner(home)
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
        self.installed = installed_models()
        self.choices = self.owner.model_choices()
        self.benchmarks = self.owner.benchmarks()
        self.issues = self.owner.issues()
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
        return {'Approvals': self.decisions, 'Missions': self.missions, 'Issues': self.issues,
                'Models': list(owner_files.ROLES)}.get(TABS[self.tab], [])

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
        if TABS[self.tab] == 'Models':
            self.cycle_model(1)
            return
        if TABS[self.tab] == 'Issues':
            return
        item = self.current()
        mission = item.get('id') if TABS[self.tab] == 'Missions' else item.get('mission') if item else None
        if mission:
            self.detail, self.scroll = mission, 0
            self.detail_value = self.projection.mission(mission)

    def back(self):
        self.detail, self.detail_value, self.scroll = None, None, 0

    # ---- models and issues ---------------------------------------------------------
    def model_options(self, role):
        return self.owner.options(role, [item['name'] for item in self.installed])

    def current_choice(self, role):
        """The owner's choice for the next mission, defaulting to what is approved now."""
        if role in self.choices:
            return self.choices[role]
        roles = {item['role']: item for item in self.models['roles']}
        if role == 'engineer':
            return roles.get('engineer', {}).get('model')
        if role == 'fallback':
            fallback = roles.get('fallback engineer', {})
            return fallback.get('model') if fallback.get('enabled') else None
        reviewer = roles.get('reviewer', {})
        if reviewer.get('cloud'):
            return 'cloud:' + reviewer['model'].removeprefix('cloud (').removesuffix(')')
        return reviewer.get('model')

    def cycle_model(self, delta):
        role = self.current()
        if role is None:
            return
        options = self.model_options(role)
        if not options:
            self.message = 'Ollama lists no local models.'
            return
        present = self.current_choice(role)
        index = options.index(present) if present in options else -1
        choice = options[(index + delta) % len(options)]
        self.choices = self.owner.choose_model(role, choice)
        self.message = f'{owner_files.ROLE_LABELS[role]} for the next mission: {describe_choice(role, choice)}.'

    def chosen_models(self):
        """Enrollment inputs from the owner's choices; empty when nothing differs from the defaults."""
        digests = {item['name']: item['digest'] for item in self.installed}
        result = {}
        for role in owner_files.ROLES:
            if role in self.choices:
                result[role] = self.choices[role]
        reviewer = result.get('reviewer', self.current_choice('reviewer'))
        if reviewer and not reviewer.startswith('cloud:'):
            result['reviewer_digest'] = digests.get(reviewer)
        elif not reviewer:
            engineer = result.get('engineer', self.current_choice('engineer'))
            result['reviewer_digest'] = digests.get(engineer)
        return result

    def enrollment_commit(self):
        stable = (self.runtime.get('stable') or {}).get('selected')
        candidates = self.runtime['releases'].get('candidate', [])
        return stable or (candidates[-1] if candidates else None)

    def engine_supports_model_choice(self, commit=None):
        commit = commit or self.enrollment_commit()
        if not commit:
            return False
        for channel in ('stable', 'candidate'):
            engine = self.home / 'releases' / channel / commit / 'source' / 'scripts' / 'windknot_verification.py'
            try:
                return b'--cloud-reviewer' in engine.read_bytes()
            except OSError:
                continue
        return False

    def issue_mission(self, url):
        matches = [mission for mission in self.missions if mission['url'] == url]
        return next((m for m in matches if m.get('active')), matches[0] if matches else None)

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
            if name == 'Issues' and self.issues:
                label += f' ({len(self.issues)})'
            line.append((label + ' ', 'tab' if index == self.tab and not self.detail else DIM))
            line.append(('  ', PLAIN))
        return line

    def footer(self):
        keys = '↑↓ move  ⏎ open  esc back  1-6 views  r refresh  q quit' if not self.detail else \
            '↑↓ scroll  esc back  r refresh  q quit'
        if not self.detail and TABS[self.tab] == 'Models':
            return [('←→ change the selected role   ', 'tab'), ('↑↓ move  1-6 views  q quit', DIM)]
        if not self.detail and TABS[self.tab] == 'Issues':
            return [('n add link  o repo folder  d draft with Claude  e edit  p check  a approve  x remove   ',
                     'tab'), ('1-6 views  q quit', DIM)]
        decision = self.decision_for_view()
        actions = []
        if decision:
            actions = [f'{ACTIONS[name][0]} {ACTIONS[name][1]}' for name in decision.get('actions', [])]
        return [(('  '.join(actions) + '   ') if actions else '', 'tab'), (keys, DIM)]

    def body(self):
        if self.detail:
            return mission_view(self.detail_value) if self.detail_value else [[('Mission not found.', BAD)]]
        return [overview_view, approvals_view, missions_view, issues_view, models_view, activity_view][self.tab](self)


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


def describe_choice(role, choice):
    if choice is None:
        return 'none (no fallback)' if role == 'fallback' else 'same as engineer (local)' \
            if role == 'reviewer' else '—'
    if choice.startswith('cloud:'):
        return f'cloud · {choice[6:].capitalize()}'
    return choice


def short_model(name):
    return (name or '').split('/')[-1][:10]


def models_view(model):
    lines = [heading('Models for the next mission'), []]
    roles = {item['role']: item for item in model.models['roles']}
    approved = {'engineer': roles.get('engineer', {}).get('model'),
                'fallback': roles.get('fallback engineer', {}).get('model')
                if roles.get('fallback engineer', {}).get('enabled') else None,
                'reviewer': roles.get('reviewer', {}).get('model')}
    lines.append(cells(('  ', 2, PLAIN), ('Role', 20, DIM), ('Approved now', 26, DIM), ('Next mission', None, DIM)))
    selected = min(model.selected['Models'], len(owner_files.ROLES) - 1)
    for index, role in enumerate(owner_files.ROLES):
        choice = model.current_choice(role)
        mark = ('▸ ', 2, 'select') if index == selected else ('  ', 2, PLAIN)
        changed = role in model.choices and describe_choice(role, choice) != (approved[role] or describe_choice(role, None))
        lines.append(cells(mark, (owner_files.ROLE_LABELS[role], 20, BOLD if index == selected else PLAIN),
                           (approved[role] or '—', 26, DIM),
                           (('◂ ' if index == selected else '') + describe_choice(role, choice)
                            + (' ▸' if index == selected else ''), None, ACCENT if changed or index == selected else PLAIN)))
    lines.append([])
    lines.append([('  Choices apply to the next mission you approve in Issues; a running mission keeps the', DIM)])
    lines.append([('  models it was approved with. The approval binds each model by digest.', DIM)])
    if model.choices and not model.engine_supports_model_choice():
        lines.append([('  ! The installed runtime predates model choice; install a newer candidate to use these.',
                       WARN)])
    reviewer = model.current_choice('reviewer')
    if reviewer and reviewer.startswith('cloud:'):
        lines.append([(f'  Cloud review sends the approved issue, scope, patch and verification to '
                       f'{reviewer[6:].capitalize()}.', DIM)])
    lines.append([])
    lines.extend(benchmark_lines(model))
    return lines


def benchmark_lines(model):
    bench = model.benchmarks
    lines = [heading('Benchmark results')]
    if not bench:
        return lines + [[('  No benchmark file. Put your results in ' + str(model.owner.directory / 'benchmarks.json')
                          + ' to compare models here.', DIM)]]
    names = list(bench['models'])
    chosen = {model.current_choice('engineer'): 'E', model.current_choice('fallback'): 'F'}
    width = 13
    lines.append([('  ' + (bench.get('source') or ''), DIM)])
    header = [('  ' + 'Problem class'.ljust(34), DIM), ('n'.rjust(4), DIM)]
    for name in names:
        tag = chosen.get(name)
        label = (bench['models'][name].get('label') or short_model(name))[:width - 4]
        header.append(((label + (f' {tag}' if tag else '')).rjust(width), ACCENT if tag else DIM))
    lines.append(header)

    def row(label, n, values, best='max', fmt=str, style=PLAIN):
        numbers = [value for value in values if isinstance(value, (int, float))]
        top = (max(numbers) if best == 'max' else min(numbers)) if numbers else None
        line = [('  ' + label[:34].ljust(34), style), ((str(n) if n is not None else '').rjust(4), DIM)]
        for name, value in zip(names, values):
            text = fmt(value) if isinstance(value, (int, float)) else '—'
            line.append((text.rjust(width), OK if value == top and len(set(numbers)) > 1 else
                         ACCENT if name in chosen else PLAIN))
        return line

    for index, group in enumerate(bench.get('classes', [])):
        lines.append(row(group['name'], group.get('n'),
                         [(bench['models'][name].get('scores') or [None] * 99)[index] for name in names]))
    total = sum(group.get('n') or 0 for group in bench.get('classes', [])) or None
    lines.append(row('Delivered and correct', total, [bench['models'][n].get('delivered') for n in names], style=BOLD))
    lines.append(row('Correct code written', total, [bench['models'][n].get('written') for n in names]))
    lines.append(row('Wrong deliveries (lower is better)', None, [bench['models'][n].get('wrong') for n in names],
                     best='min'))
    lines.append(row('Seconds per task (lower is better)', None, [bench['models'][n].get('seconds') for n in names],
                     best='min', fmt=lambda value: f'{value:.0f}'))
    installed = {item['name'] for item in model.installed}
    lines.append([])
    for name in names:
        note = bench['models'][name].get('best_for')
        if note:
            lines.append([('  ' + (bench['models'][name].get('label') or name)[:16].ljust(17), BOLD),
                          (note, PLAIN), ('' if name in installed else '  (not installed)', WARN)])
    for note in bench.get('notes', []):
        lines.append([('  • ' + note, DIM)])
    lines.append([('  Green marks the best in each row; E and F mark your engineer and fallback.', DIM)])
    return lines


def issues_view(model):
    lines = [heading('Issues'), []]
    if not model.issues:
        return lines + [[('  No issues yet. Press n and paste a GitHub issue link.', DIM)]]
    selected = min(model.selected['Issues'], len(model.issues) - 1)
    lines.append(cells(('  ', 2, PLAIN), ('Issue', 30, DIM), ('Title', 40, DIM), ('GitHub', 8, DIM),
                       ('Scope', 10, DIM), ('Mission', None, DIM)))
    for index, item in enumerate(model.issues):
        mission = model.issue_mission(item['url'])
        draft = model.owner.draft(item['url'])
        style, label = status_of(mission) if mission else (DIM, 'not started')
        mark = ('▸ ', 2, 'select') if index == selected else ('  ', 2, PLAIN)
        lines.append(cells(mark, (issue_label(item['url']), 30, BOLD if index == selected else PLAIN),
                           ((item.get('title') or '(title unavailable)'), 40, PLAIN),
                           (item.get('state') or '?', 8, OK if item.get('state') == 'open' else DIM),
                           ('drafted' if draft else '—', 10, ACCENT if draft else DIM),
                           (label + (' ●' if mission and mission.get('active') else ''), None, style)))
    item = model.issues[selected]
    draft = model.owner.draft(item['url'])
    lines += [[], heading('Selected issue'), [(f"  {item['url']}", DIM)],
              cells(('  Repository folder', 20, DIM), (item.get('root') or 'not set — press o', None,
                                                        PLAIN if item.get('root') else WARN))]
    if not draft:
        lines.append([('  No scope yet. Press d and Claude reads the issue and the repository (read-only) to draft one.',
                       DIM)])
        return lines
    scope = draft['scope']
    regression = scope.get('regression', {})
    for label, value in (('Function', f"{scope.get('source')} :: {scope.get('symbol')}"),
                         ('New test', scope.get('test')),
                         ('Requirement', scope.get('requirement')),
                         ('Regression', f"{scope.get('symbol')}(*{json.dumps(regression.get('args'))}) "
                                        f"now {json.dumps(regression.get('baseline'))}, "
                                        f"must be {json.dumps(regression.get('expected'))}"),
                         ('Other cases', str(len(scope.get('compatibility', [])))),
                         ('Expected tests', str(draft.get('expected_tests'))),
                         ('Drafted by', ', '.join(draft.get('drafted_by') or []))):
        lines.append(cells(('  ' + label, 20, DIM), (str(value), None, PLAIN)))
    if draft.get('notes'):
        lines.append([('  Check: ' + draft['notes'], WARN)])
    lines.append([('  e edits the draft, p checks it against the repository, a approves it (you confirm with y).',
                   DIM)])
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

    def prompt(self, text):
        """One line of input on the bottom row; empty or Esc cancels."""
        height, width = self.stdscr.getmaxyx()
        self.write(height - 1, [(' ' * (width - 1), PLAIN)], width)
        self.write(height - 1, [(text, 'tab'), (' ', PLAIN)], width)
        curses.echo()
        curses.curs_set(1)
        self.stdscr.timeout(-1)
        try:
            value = self.stdscr.getstr(height - 1, min(len(text) + 1, width - 2), 400)
        except curses.error:
            value = b''
        finally:
            curses.noecho()
            curses.curs_set(0)
            self.stdscr.timeout(1000)
        return value.decode('utf-8', 'replace').strip()

    def outside(self, label, work):
        """Leave the full-screen view, run work() in this terminal, then come back."""
        curses.def_prog_mode()
        curses.endwin()
        print(f'\n── WindKnot: {label} ──\n', flush=True)
        try:
            result = work()
        except KeyboardInterrupt:
            result = 130
        except ValueError as error:
            print(str(error), flush=True)
            result = 1
        print(f'\n── finished with exit code {result} ──', flush=True)
        try:
            input('Press Enter to return to WindKnot… ')
        except (EOFError, KeyboardInterrupt):
            pass
        curses.reset_prog_mode()
        self.stdscr.clear()
        self.model.message = f'{label.capitalize()}: ' + ('done.' if result == 0 else f'exit code {result}.')
        self.model.refresh_if_changed(force=True)
        return result

    def issue_key(self, key):
        """Keys of the Issues view; returns False when the key is not one of them."""
        model = self.model
        item = model.current()
        char = chr(key) if 0 < key < 256 else ''
        if char == 'n':
            url = self.prompt('GitHub issue link:')
            if url:
                try:
                    added = model.owner.add_issue(url)
                    model.message = f"Added {issue_label(added['url'])}" + (
                        '' if added.get('root') else ' — press o to set its repository folder.')
                except ValueError as error:
                    model.message = str(error)
                model.refresh_if_changed(force=True)
                model.selected['Issues'] = len(model.issues) - 1
            return True
        if char not in ('o', 'd', 'e', 'p', 'a', 'x'):
            return False
        if item is None:
            model.message = 'Add an issue first (n).'
            return True
        target = issue_label(item['url'])
        if char == 'o':
            root = self.prompt(f'Local repository folder for {target}:')
            if root:
                path = Path(root).expanduser()
                if (path / '.git').exists():
                    model.owner.update_issue(item['url'], root=str(path.resolve()))
                    model.message = 'Repository folder set.'
                else:
                    model.message = f'{path} is not a git repository.'
        elif char == 'x':
            if self.confirm(f'Remove {target} from the list? (missions are kept)'):
                model.owner.remove_issue(item['url'])
        elif char == 'd':
            if model.owner.draft(item['url']) and not self.confirm(f'Replace the existing draft for {target}?'):
                return True

            def draft():
                print('Claude is reading the issue and the repository (read-only tools, no saved session)...',
                      flush=True)
                value = owner_files.draft_scope(model.owner, item)
                print(json.dumps(value['scope'], indent=2))
                print(f"\nExpected tests: {value['expected_tests']}")
                if value.get('notes'):
                    print('Check before approving: ' + value['notes'])
                return 0
            self.outside(f'draft a scope with Claude · {target}', draft)
        elif char == 'e':
            path = model.owner.draft_path(item['url'])
            if not path.is_file():
                model.message = 'Draft a scope first (d).'
                return True
            curses.def_prog_mode()
            curses.endwin()
            owner_files.edit_file(path)
            curses.reset_prog_mode()
            self.stdscr.clear()
            model.message = 'Draft saved.' if model.owner.draft(item['url']) else 'The draft is not valid JSON now.'
            model.refresh_if_changed(force=True)
        elif char in ('p', 'a'):
            commit = model.enrollment_commit()
            if not commit:
                model.message = 'No runtime snapshot is installed.'
                return True
            operation = 'enroll-propose' if char == 'p' else 'enroll-approve'
            try:
                argv = owner_files.enrollment_command(
                    model.owner, item, commit, operation, model.chosen_models(),
                    legacy=not model.engine_supports_model_choice(commit))
            except ValueError as error:
                model.message = str(error)
                return True
            if char == 'a' and not self.confirm(f'Approve the drafted scope for {target} as the next mission?'):
                model.message = 'Cancelled.'
                return True
            label = ('check the scope' if char == 'p' else 'approve the mission') + f' · {target}'
            self.outside(label, lambda: subprocess.run(argv).returncode)
        return True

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
            elif TABS[model.tab] == 'Models' and not model.detail and key in (curses.KEY_LEFT, curses.KEY_RIGHT,
                                                                                 ord('h'), ord('l')):
                model.cycle_model(-1 if key in (curses.KEY_LEFT, ord('h')) else 1)
            elif TABS[model.tab] == 'Issues' and not model.detail and self.issue_key(key):
                pass
            elif key in (curses.KEY_ENTER, 10, 13, curses.KEY_RIGHT):
                model.open()
            elif ord('1') <= key <= ord(str(len(TABS))):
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
