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


def keys(*pairs):
    """Footer key hints: each key as a chip followed by what it does."""
    line = []
    for key, label in pairs:
        line += [(f' {key} ', 'key'), (f' {label}   ', PLAIN)]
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


STEPS = (('approved', 'Scope approved'), ('tests', 'Test written'), ('fix', 'Fix written'),
         ('checks', 'Focused checks pass'), ('review', 'Independent review'),
         ('integration', 'Full test suite'), ('decision', 'Your decision'))
ICONS = {'done': ('✓', OK), 'now': ('◉', ACCENT), 'waiting': ('◆', WARN), 'blocked': ('✗', BAD),
         'todo': ('○', DIM), 'skipped': ('–', DIM)}
SPINNER = '◐◓◑◒'
LATER = {'repository', 'review', 'review_repair', 'commit', 'delivered', 'integration_qualified'}


def progress(mission, running=False):
    """Where a mission is, as (key, label, state, note) steps a person can follow."""
    if not mission:
        return []
    status, stage, resolution = mission['status'], mission.get('stage'), mission.get('resolution')
    written = mission.get('written') or {}
    reviewed = (mission.get('review_verdict') == 'accept' or stage in ('commit', 'delivered', 'integration_qualified')
                or status in ('cloud_review_accepted', 'READY_FOR_INTEGRATION'))
    done = {'approved': True,
            # The focused test is written before the fix, so a written fix implies it.
            'tests': written.get('tests') or written.get('fix') or stage in LATER or reviewed,
            'fix': written.get('fix') or stage in LATER or reviewed,
            'checks': stage in LATER or reviewed or status in ('AWAITING_CLOUD_REVIEW', 'SCOPED_VERIFIED'),
            'review': reviewed,
            'integration': stage == 'integration_qualified',
            'decision': bool(resolution)}
    steps, current = [], None
    for key, label in STEPS:
        if done[key] and current is None:
            steps.append((key, label, 'done', None))
            continue
        if current is not None:
            steps.append((key, label, 'skipped' if resolution else 'todo', None))
            continue
        current = key
        if resolution:
            state, note = 'skipped', f'mission {resolution}'
        elif status == 'BLOCKED':
            state, note = 'blocked', mission.get('explanation') or (mission.get('reason') or 'blocked').replace('_', ' ')
        elif key == 'decision':
            state, note = 'waiting', 'accept or abandon the change'
        elif key == 'integration' and not running:
            state, note = 'waiting', 'run the full suite (i)'
        elif status == 'AWAITING_CLOUD_REVIEW' and not running:
            provider = (mission.get('review_provider') or 'cloud').capitalize()
            state, note = 'waiting', (f'ready for {provider} — press c' if provider == 'Claude'
                                      else f'waiting for the {provider} report')
        elif status in ('pending', 'approved') and not running:
            state, note = 'waiting', 'not started — press g'
        else:
            state, note = 'now', 'working…' if running else None
        steps.append((key, label, state, note))
    return steps


def wrap(text, width):
    words, lines, line = (text or '').split(), [], ''
    for word in words:
        if len(line) + len(word) + (1 if line else 0) > width:
            if line:
                lines.append(line)
            line = word[:width]
        else:
            line = f'{line} {word}' if line else word
    return lines + ([line] if line else [])


def short_issue(url):
    """'#45' for a GitHub issue, else the shortened label."""
    label = issue_label(url)
    return label.rsplit(' ', 1)[-1] if ' #' in label else label


def repository_of(url):
    label = issue_label(url)
    return label.rsplit(' ', 1)[0].split('/')[-1] if ' #' in label else ''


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
        self.sidebar = True
        self.help = False
        self.last_action = None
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
        self.running = projection.running()
        # While the engine is working on a mission, its pending decision is not actionable yet.
        busy = {item.get('url') for item in self.running}
        self.decisions = [item for item in self.decisions if item.get('url') not in busy]
        self.fingerprint = projection.fingerprint()
        self.detail_value = projection.mission(self.detail) if self.detail else None
        self.loaded_at = time.time()

    def refresh_if_changed(self, force=False):
        busy = self.running and time.time() - self.loaded_at > 3
        if force or busy or self.projection.fingerprint() != self.fingerprint or time.time() - self.loaded_at > 30:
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
        return stable or (candidates[-1] if candidates else None)  # newest prepared candidate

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
        """The decision the visible selection refers to; on summary views, the active mission's."""
        if self.detail:
            return next((item for item in self.decisions if item.get('mission') == self.detail), None)
        if TABS[self.tab] == 'Approvals':
            return self.current()
        if TABS[self.tab] == 'Missions' and self.current():
            return next((item for item in self.decisions if item.get('mission') == self.current()['id']), None)
        if TABS[self.tab] in ('Overview', 'Activity', 'Models'):
            return self.decisions[0] if self.decisions else None
        return None

    # ---- situation -------------------------------------------------------------------
    def active_mission(self):
        """The mission WindKnot can act on now, if any (unresolved and pinned by the owner policy)."""
        return next((m for m in self.missions if m.get('active') and not m.get('resolution')), None)

    def is_running(self, url=None):
        return any(url is None or item.get('url') == url for item in self.running)

    def situation(self):
        """One sentence and a style: what is going on, in plain words."""
        mission = self.active_mission()
        if self.running:
            item = self.running[0]
            what = {'run': 'working on', 'resume': 'working on', 'integrate': 'running the full suite for',
                    'review-submit': 'recording the review for'}.get(item.get('operation'), 'working on')
            return f'WindKnot is {what} {short_issue(item.get("url"))}', ACCENT
        if self.decisions:
            count = len(self.decisions)
            return (f'{count} decision{"s" if count != 1 else ""} need{"s" if count == 1 else ""} you'
                    f' — {self.decisions[0]["title"].lower()}', WARN)
        if mission:
            return f'{short_issue(mission["url"])} is waiting', PLAIN
        drafted = [item for item in self.issues if self.owner.draft(item['url'])]
        if drafted:
            return f'Idle — {short_issue(drafted[0]["url"])} has a scope ready to approve (4 Issues)', PLAIN
        return 'Idle — add a GitHub issue to start (4 Issues, then n)', DIM

    # ---- views ---------------------------------------------------------------------
    def header(self):
        text, style = self.situation()
        ollama = self.models['ollama']
        loaded = [item['model'] for item in self.models['loaded']]
        spinner = SPINNER[int(time.time() * 2) % len(SPINNER)] + ' ' if self.running else ''
        line = [(' WindKnot ', 'tab'), ('  ', PLAIN), (spinner + text, style)]
        line.append(('    Ollama ' + ('✓' if ollama['reachable'] else '✗'), OK if ollama['reachable'] else BAD))
        if loaded:
            line.append((' · ' + ', '.join(short_model(name) for name in loaded) + ' in memory', DIM))
        return line

    def tabs(self):
        line = [(' ', PLAIN)]
        for index, name in enumerate(TABS):
            label = f' {index + 1} {name}'
            if name == 'Approvals' and self.decisions:
                label += f' ({len(self.decisions)})'
            if name == 'Issues' and self.issues:
                label += f' ({len(self.issues)})'
            line.append((label + ' ', 'tab' if index == self.tab and not self.detail else DIM))
            line.append((' ', PLAIN))
        return line

    def footer(self):
        common = [('1-6', 'views'), ('?', 'help'), ('q', 'quit')]
        if self.help:
            return keys(('any key', 'close help'))
        if self.detail:
            decision = self.decision_for_view()
            actions = [(ACTIONS[name][0], ACTIONS[name][1]) for name in (decision or {}).get('actions', [])]
            return keys(*actions, ('↑↓', 'scroll'), ('esc', 'back'), *common)
        name = TABS[self.tab]
        if name == 'Models':
            return keys(('↑↓', 'role'), ('←→', 'change model'), *common)
        if name == 'Issues':
            return keys(('n', 'add link'), ('o', 'repo folder'), ('d', 'draft with Claude'), ('e', 'edit'),
                        ('p', 'check'), ('a', 'approve'), ('x', 'remove'), *common)
        decision = self.decision_for_view()
        actions = [(ACTIONS[key][0], ACTIONS[key][1]) for key in (decision or {}).get('actions', [])]
        navigation = [('↑↓', 'move'), ('⏎', 'open')] if name in ('Approvals', 'Missions') else []
        return keys(*actions, *navigation, *common)

    def body(self):
        if self.help:
            return help_view(self)
        if self.detail:
            return mission_view(self.detail_value) if self.detail_value else [[('Mission not found.', BAD)]]
        return [overview_view, approvals_view, missions_view, issues_view, models_view, activity_view][self.tab](self)


SHORT = {'approved': 'Approved', 'tests': 'Test', 'fix': 'Fix', 'checks': 'Checks', 'review': 'Review',
         'integration': 'Full suite', 'decision': 'You'}
GUIDE = (('Add a GitHub issue link', '4 Issues, then n'),
         ('Claude drafts the scope: which function, which test, what must change', 'd, then e to edit'),
         ('You approve the scope; it becomes the next mission', 'a'),
         ('Local models write a test and the fix; checks and review run by themselves', 'g to start'),
         ('You accept the verified branch, or abandon it', 'a or x'))


def pipeline(steps, running=False):
    """The whole journey on one line: ✓ Approved ─ ✓ Test ─ ◉ Fix ─ ○ Checks …"""
    line = [('  ', PLAIN)]
    for index, (key, _, state, _) in enumerate(steps):
        icon, style = ICONS[state]
        if state == 'now' and running:
            icon = SPINNER[int(time.time() * 2) % len(SPINNER)]
        line.append((f'{icon} {SHORT[key]}', BOLD if state in ('now', 'waiting', 'blocked') else style
                     if state != 'done' else OK))
        if index < len(steps) - 1:
            line.append((' ─ ', DIM))
    return line


def overview_view(model):
    lines = [heading('Now')]
    mission = model.active_mission()
    if mission:
        running = model.is_running(mission['url'])
        steps = progress(mission, running)
        lines.append([(f'  {short_issue(mission["url"])}  ', BOLD), (mission.get('title') or '', PLAIN),
                      (f'   {repository_of(mission["url"])}', DIM)])
        scope = mission.get('scope') or {}
        if scope.get('source'):
            target = scope['source'] + (f" :: {mission['symbol']}" if mission.get('symbol') else '')
            lines.append([('  Changing ', DIM), (target, ACCENT),
                          (f'   updated {ago(mission.get("updated"))}', DIM)])
        lines.append([])
        lines.append(pipeline(steps, running))
        current = next((step for step in steps if step[2] not in ('done', 'todo')), None)
        if current and current[3]:
            icon, style = ICONS[current[2]]
            if current[2] == 'now' and running:
                icon = SPINNER[int(time.time() * 2) % len(SPINNER)]
            lines.append([])
            for index, text in enumerate(wrap(current[3], 100)):
                lines.append([(f'  {icon} ' if index == 0 else '    ', style), (text, style)])
        decision = model.decision_for_view()
        if decision:
            lines.append([])
            lines.append([('  What you can do: ', DIM)] + keys(*[(ACTIONS[name][0], ACTIONS[name][1])
                                                                 for name in decision['actions']]))
            if not (current and current[3] and current[3] in decision['detail']):
                for text in wrap(decision['detail'], 100):
                    lines.append([('  ' + text, DIM)])
    else:
        lines.append([('  No mission is running. This is how a change gets made:', PLAIN)])
        lines.append([])
        for index, (step, how) in enumerate(GUIDE, 1):
            lines.append(cells((f'  {index}  ', 5, ACCENT), (step, 76, PLAIN), (how, None, DIM)))
    lines.append([])
    lines.append(heading('Models'))
    roles = {item['role']: item for item in model.models['roles']}
    loaded = {item['model'] for item in model.models['loaded']}
    parts = []
    for label, key in (('Engineer', 'engineer'), ('Fallback', 'fallback engineer'), ('Reviewer', 'reviewer')):
        role = roles.get(key, {})
        name = role.get('model') if role.get('enabled') is not False else 'none'
        parts += [(f'  {label} ', DIM), (name or '—', ACCENT), (' ●' if name in loaded else '', OK)]
    lines.append(parts + [('     5 Models to change', DIM)])
    stable = (model.runtime.get('stable') or {}).get('selected')
    candidates = model.runtime['releases'].get('candidate', [])
    lines.append([('  Runtime ', DIM), (f'stable {stable[:10]}' if stable else
                                         f'candidate {candidates[-1][:10]}' if candidates else 'none installed', PLAIN),
                  (f"   ({len(model.runtime['blockers'])} runtime note{'s' if len(model.runtime['blockers']) != 1 else ''}"
                   ' — see 6 Activity)' if model.runtime['blockers'] else '', DIM)])
    lines.append([])
    lines.append(heading('Recent missions'))
    lines.extend(mission_rows(model.missions[:5], None))
    return lines


def sidebar_view(model, width):
    """Left pane: the active mission's journey, what is next, the queue and recent outcomes."""
    room = width - 3
    lines = [[(' ACTIVE MISSION', BOLD)]]
    mission = model.active_mission()
    if mission:
        running = model.is_running(mission['url'])
        lines.append([(f' {short_issue(mission["url"])}', BOLD), (f'  {repository_of(mission["url"])}', DIM),
                      ('  ● running' if running else '', ACCENT)])
        for text in wrap(mission.get('title') or '', room)[:2]:
            lines.append([(' ' + text, PLAIN)])
        lines.append([])
        for key, label, state, note in progress(mission, running):
            icon, style = ICONS[state]
            if state == 'now' and running:
                icon = SPINNER[int(time.time() * 2) % len(SPINNER)]
            lines.append([(f' {icon} ', style), (label, BOLD if state in ('now', 'waiting', 'blocked')
                                                 else DIM if state in ('todo', 'skipped') else PLAIN)])
            for text in wrap(note, room - 3)[:4] if note else []:
                lines.append([('    ' + text, style if state in ('blocked', 'waiting') else DIM)])
        lines.append([(f' updated {ago(mission.get("updated"))}', DIM)])
        decision = next((item for item in model.decisions if item.get('mission') == mission['id']), None)
        if decision:
            lines.append([])
            lines.append([(' NEXT', BOLD)])
            for name in decision['actions']:
                lines.append([(' ', PLAIN), (f' {ACTIONS[name][0]} ', 'key'), (' ' + ACTIONS[name][1], PLAIN)])
    else:
        start = next((item for item in model.decisions if item['kind'] == 'start'), None)
        if start:
            lines.append([(f' {short_issue(start["url"])} approved', PLAIN)])
            lines.append([(' ', PLAIN), (' g ', 'key'), (' start the mission', PLAIN)])
        else:
            lines.append([(' Nothing running.', DIM)])
            lines.append([(' Approve a scope in 4 Issues.', DIM)])
    active_urls = {mission['url']} if mission else set()
    queue = [item for item in model.issues if item['url'] not in active_urls
             and not any(m['url'] == item['url'] and m.get('resolution') == 'accepted' for m in model.missions)]
    lines.append([])
    lines.append([(' QUEUE', BOLD), (f'  {len(queue)}' if queue else '', DIM)])
    if not queue:
        lines.append([(' Empty — press 4, then n.', DIM)])
    for item in queue[:5]:
        drafted = model.owner.draft(item['url'])
        lines.append([(' · ', DIM), (short_issue(item['url']).ljust(6), PLAIN),
                      ('scope ready' if drafted else 'needs a scope', ACCENT if drafted else DIM)])
        if item.get('title'):
            lines.append([('   ' + item['title'][:room - 3], DIM)])
    finished = [m for m in model.missions if m.get('resolution')][:4]
    if finished:
        lines.append([])
        lines.append([(' RECENT', BOLD)])
        for item in finished:
            accepted = item['resolution'] == 'accepted'
            lines.append([(' ✓ ' if accepted else ' – ', OK if accepted else DIM),
                          (short_issue(item['url']).ljust(5), PLAIN),
                          (item['resolution'].ljust(10), OK if accepted else DIM), (ago(item.get('updated')), DIM)])
    return lines


def help_view(model):
    lines = [heading('How WindKnot works'), []]
    for index, (step, how) in enumerate(GUIDE, 1):
        lines.append(cells((f'  {index}  ', 5, ACCENT), (step, 76, PLAIN), (how, None, DIM)))
    lines += [[], [('  Nothing changes your repository until you approve it here, and each approval is bound to the',
                    DIM)], [('  exact scope and models shown. Local models run on this PC; cloud review only sees',
                             DIM)], [('  the approved issue, scope, patch and test results.', DIM)], [],
              heading('Views'), []]
    for key, name, text in (('1', 'Overview', 'what is happening now and how far the mission has got'),
                            ('2', 'Approvals', 'everything waiting for your decision'),
                            ('3', 'Missions', 'every mission, with its timeline, tokens and diff (⏎ to open)'),
                            ('4', 'Issues', 'add GitHub links, draft and approve scopes'),
                            ('5', 'Models', 'choose the model for each role, with your benchmark results'),
                            ('6', 'Activity', 'runtime events')):
        lines.append([('  ', PLAIN), (f' {key} ', 'key'), (f' {name:<11}', BOLD), (text, PLAIN)])
    lines += [[], heading('Mission actions'), []]
    for name in ('run', 'claude_review', 'integrate', 'accept', 'abandon'):
        key, label, _, _ = ACTIONS[name]
        lines.append([('  ', PLAIN), (f' {key} ', 'key'), (' ' + label, PLAIN)])
    lines += [[], [('  s hides the side panel · r refreshes · q quits', DIM)]]
    return lines


def mission_rows(missions, selected):
    if not missions:
        return [[('  No missions recorded yet.', DIM)]]
    rows = [cells((' ', 1, PLAIN), ('Issue', 40, DIM), ('Status', 14, DIM), ('Stage', 22, DIM),
                  ('Models', 20, DIM), ('Tokens', 8, DIM), ('Updated', None, DIM))]
    for index, mission in enumerate(missions):
        style, label = status_of(mission)
        marker = '▸' if index == selected else ('●' if mission.get('active') and not mission.get('resolution') else ' ')
        name = f"{short_issue(mission['url']):<5} {mission.get('title') or repository_of(mission['url'])}"
        row = cells((marker, 1, 'select' if index == selected else ACCENT), (name, 40, BOLD if index == selected else PLAIN),
                    (label, 14, style), ((mission.get('stage') or '—').replace('_', ' '), 22, PLAIN),
                    (', '.join(mission['models']) or '—', 20, PLAIN),
                    (number(mission['tokens']['prompt'] + mission['tokens']['output']), 8, PLAIN),
                    (ago(mission.get('updated')), None, DIM))
        rows.append(row)
    if any(m.get('active') and not m.get('resolution') for m in missions):
        rows.append([])
        rows.append([('  ● active mission (the only one WindKnot can act on)', DIM)])
    return rows


def missions_view(model):
    return [heading('Missions'), []] + mission_rows(model.missions, model.selected['Missions'])


def approvals_view(model):
    lines = [heading('Waiting for you'), []]
    if not model.decisions:
        lines.append([('  Nothing needs your decision right now.', PLAIN)])
        lines.append([])
        drafted = [item for item in model.issues if model.owner.draft(item['url'])]
        hint = (f'  {short_issue(drafted[0]["url"])} has a scope ready: press 4 to review and approve it.' if drafted
                else '  To start new work, press 4 and add a GitHub issue link with n.')
        return lines + [[(hint, DIM)]]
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
    lines.append([])
    lines.append(pipeline(progress(mission)))
    lines.append([])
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
    width = 14
    lines.append([('  ' + (bench.get('source') or ''), DIM)])
    header = [('  ' + 'Problem class'.ljust(34), DIM), ('n'.rjust(4), DIM)]
    for name in names:
        tag = chosen.get(name)
        label = (bench['models'][name].get('label') or short_model(name))[:width - 3]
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
    sizes = {item['name']: item.get('size') for item in model.installed}
    lines.append(row('Size in GiB (lower is better)', None,
                     [sizes[n] / 2 ** 30 if isinstance(sizes.get(n), int) else None for n in names],
                     best='min', fmt=lambda value: f'{value:.1f}'))
    loaded = {item['model'] for item in model.models['loaded']}
    lines.append([('  ' + 'In memory now'.ljust(34), DIM), (''.rjust(4), DIM)] +
                 [(('● loaded' if name in loaded else '·').rjust(width), OK if name in loaded else DIM) for name in names])
    installed = {item['name'] for item in model.installed}
    lines.append([])
    for name in names:
        note = bench['models'][name].get('best_for')
        if note:
            for index, text in enumerate(wrap(note, 92)):
                lines.append([('  ' + ((bench['models'][name].get('label') or name)[:16] if index == 0 else '')
                               .ljust(17), BOLD), (text, PLAIN),
                              ('  (not installed)' if index == 0 and name not in installed else '', WARN)])
    for note in bench.get('notes', []):
        for index, text in enumerate(wrap(note, 105)):
            lines.append([('  • ' if index == 0 else '    ', DIM), (text, DIM)])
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
    lines.append([])
    chosen = {role: model.current_choice(role) for role in owner_files.ROLES}
    commit = model.enrollment_commit()
    lines.append([('  Approving uses ', DIM), ('Engineer ', DIM), (chosen['engineer'] or '—', ACCENT),
                  ('  Fallback ', DIM), (describe_choice('fallback', chosen['fallback']), ACCENT),
                  ('  Reviewer ', DIM), (describe_choice('reviewer', chosen['reviewer']), ACCENT),
                  ('  Runtime ', DIM), ((commit or 'none')[:10], ACCENT), ('   (5 Models to change)', DIM)])
    lines.append([('  e edits the draft, p checks it against the repository, a approves it (you confirm with y).',
                   DIM)])
    return lines


def activity_view(model):
    lines = []
    last = model.last_action
    if last:
        ok = last['exit'] == 0
        lines += [heading('Last action'), [],
                  [('  ✓ ' if ok else '  ✗ ', OK if ok else BAD), (last['label'], BOLD),
                   (f"   exit {last['exit']} · {ago(last['time'])}", DIM)]]
        lines += [[('    ' + text, BAD if not ok and index == len(last['lines']) - 1 else PLAIN)]
                  for index, text in enumerate(last['lines'][-30:])]
        lines.append([])
    if model.runtime['blockers']:
        lines += [heading('Runtime notes'), []]
        for blocker in model.runtime['blockers']:
            lines.append([('  ! ', WARN), (blocker['explanation'] or blocker['code'], PLAIN)])
        lines.append([])
    lines += [heading('Runtime events'), []]
    if not model.events:
        return lines + [[('  No runtime events recorded.', DIM)]]
    for event in model.events:
        lines.append(cells(('  ' + (event.get('time') or '')[:19].replace('T', ' '), 21, DIM),
                           ((event.get('event') or '').replace('_', ' '), 34, PLAIN),
                           (event.get('reason') or (event.get('commit') or '')[:12], None, DIM)))
    return lines


ANSI = __import__('re').compile(r'\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07|\r')


def run_in_terminal(argv):
    """Run argv on a pseudo-terminal relayed to this one, keeping what it printed.

    The engine asks for confirmation on its own terminal, so it must have one; the relay
    passes keystrokes through and keeps a copy of the output to show after returning.
    """
    import os
    import pty
    captured = bytearray()

    def read(fd):
        data = os.read(fd, 4096)
        captured.extend(data)
        del captured[:-65536]
        return data
    try:
        status = pty.spawn(argv, read)
        code = os.waitstatus_to_exitcode(status)
    except OSError:
        code = subprocess.run(argv).returncode
    text = ANSI.sub('', captured.decode('utf-8', 'replace'))
    return code, [line.rstrip() for line in text.split('\n') if line.strip()][-60:]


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
                  'select': curses.A_BOLD, 'tab': curses.A_REVERSE, 'key': curses.A_REVERSE | curses.A_BOLD,
                  'row': curses.A_REVERSE}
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
            curses.init_pair(8, curses.COLOR_BLACK, curses.COLOR_WHITE)
            styles['key'] = curses.color_pair(8) | curses.A_BOLD
            curses.init_pair(9, curses.COLOR_WHITE, curses.COLOR_BLUE)
            styles['row'] = curses.color_pair(9) | curses.A_BOLD
            styles['select'] = curses.color_pair(4) | curses.A_BOLD
        return {**{ADD: curses.A_NORMAL, DEL: curses.A_NORMAL, OK: curses.A_NORMAL, WARN: curses.A_BOLD,
                   BAD: curses.A_BOLD, ACCENT: curses.A_NORMAL}, **styles}

    def write(self, row, line, width, start=0):
        """Draw styled parts from column start, clipped to width columns."""
        column, limit = start, start + width - 1
        for text, style in line:
            if column >= limit:
                break
            try:
                self.stdscr.addnstr(row, column, text, limit - column, self.styles.get(style, 0))
            except curses.error:
                pass
            column += len(text)

    def draw(self):
        model, screen = self.model, self.stdscr
        screen.erase()
        height, width = screen.getmaxyx()
        side = 38 if model.sidebar and width >= 110 and not model.help else 0
        self.write(0, model.header(), width)
        self.write(1, [('─' * width, DIM)], width)
        if side:
            for offset, line in enumerate(sidebar_view(model, side)[:height - 4]):
                self.write(2 + offset, line, side - 1)
            for row in range(2, height - 2):
                self.write(row, [('│', DIM)], 2, side - 1)
            try:
                screen.addstr(1, side - 1, '┬', self.styles[DIM])
                screen.addstr(height - 2, side - 1, '┴', self.styles[DIM])
            except curses.error:
                pass
        main = width - side
        self.write(2, model.tabs(), main, side)
        body = model.body()
        room = max(1, height - 7)
        if model.detail or model.help:
            model.scroll = min(model.scroll, max(0, len(body) - room))
            visible = body[model.scroll:model.scroll + room]
        else:
            visible = body[:room]
        for offset, line in enumerate(visible):
            if line and line[0][1] == 'select' and line[0][0].strip() == '▸':
                # The selected row reads as one bar across the main area.
                self.write(4 + offset, [(' ' * (main - 1), 'row')], main, side)
                line = [(' ', 'row')] + [(text, 'row') for text, _ in line]
            else:
                line = [(' ', PLAIN)] + line
            self.write(4 + offset, line, main, side)
        self.write(height - 2, [('─' * width, DIM)], width)
        tone = BAD if model.message and ('exit code' in model.message or 'not ' in model.message) else \
            OK if model.message and model.message.endswith('done.') else WARN
        footer = [(' ' + model.message + ' ', tone), ('  ', PLAIN)] if model.message else [(' ', PLAIN)]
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

    def logged(self, argv):
        code, lines = run_in_terminal(argv)
        self.model.last_lines = lines
        return code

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
        self.model.last_action = {'label': label, 'exit': result, 'time': time.time(),
                                  'lines': getattr(self.model, 'last_lines', None) or []}
        self.model.last_lines = None
        self.model.message = f'{label.capitalize()}: ' + (
            'done.' if result == 0 else f'exit code {result} — output kept in 6 Activity.')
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
            self.outside(label, lambda: self.logged(argv))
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
        self.outside(f'{label} · {target}', lambda: self.logged(argv))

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
            if model.help:
                model.help, model.scroll = False, 0
                continue
            if key in (ord('q'), ord('Q')):
                return 0
            if key == ord('?'):
                model.help, model.scroll = True, 0
                continue
            if key == ord('s') and TABS[model.tab] != 'Issues':
                model.sidebar = not model.sidebar
                continue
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
