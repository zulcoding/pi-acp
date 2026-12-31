"""Offline integration tests for the CLI, daemon and persistent ACP transport."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

import acp
import acp_session
from acp_session import Session
import pi_subagent

CLI = Path(__file__).with_name('acp_session.py')
FAKE = '''
import json, sys, os, subprocess
from pathlib import Path
if os.environ.get('TEST_DESCENDANT'):
    child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])
    (Path(os.environ['TEST_CWD']) / 'child-pid').write_text(str(child.pid))
sid = 'fake-session'
count = 0
pending = None
ignore_cancel = False
review_model = 'gpt-6.2-sol'
review_thought = 'high'

def send(**msg):
    print(json.dumps(dict(jsonrpc='2.0', **msg)), flush=True)

def update(kind, *, session_id=sid, **data):
    send(method='session/update', params=dict(sessionId=session_id, update=dict(sessionUpdate=kind, **data)))

def config(model=None, thought=None):
    return [dict(id='model', currentValue=model or review_model),
            dict(id=os.environ.get('TEST_THOUGHT_ID', 'thought_level'), currentValue=thought or review_thought)]

def announce_pre_response_alias():
    variant = os.environ.get('TEST_PRE_RESPONSE_ALIAS')
    if variant:
        session_id = 'unrelated' if variant == 'unrelated' else sid
        # In the agreeing variant the older snapshot has a different value;
        # only its identity should survive the setup response and setter.
        thought = 'low' if variant == 'agree' else 'high'
        update('config_option_update', session_id=session_id, configOptions=config(thought=thought) + [
            dict(id='thinking', category='thought_level', currentValue=thought)])

def finish(stop='end_turn', choice=''):
    global pending
    update('agent_message_chunk', content=dict(type='text', text=f'{count}:{choice}'))
    send(id=pending, result=dict(stopReason=stop))
    pending = None

for line in sys.stdin:
    m = json.loads(line)
    method, rid, p = m.get('method'), m.get('id'), m.get('params', {})
    if method == 'initialize':
        if os.environ.get('TEST_HOLD_STARTUP'):
            import time
            root = Path(os.environ['TEST_CWD'])
            (root / 'startup-running').touch()
            until = time.monotonic() + 5
            while not (root / 'release-startup').exists() and time.monotonic() < until:
                time.sleep(0.02)
        result = dict(protocolVersion=1, agentCapabilities=dict(loadSession=True, promptCapabilities={}),
                      agentInfo=dict(name='fake', version='1'), _meta=dict(steering=dict(supported=True)))
    elif method == 'session/new':
        result = dict(sessionId=sid, models=dict(currentModelId='base'))
        if os.environ.get('TEST_PI'):
            result['models']['currentModelId'] = review_model
            result['configOptions'] = config()
            update('usage_update', used=0, size=272000)
            announce_pre_response_alias()
    elif method == 'session/set_config_option':
        if p['configId'] == 'model':
            review_model = p['value']
        else:
            review_thought = p['value']
        result = dict(configOptions=config())
        variant = os.environ.get('TEST_PRE_RESPONSE_ALIAS')
        if variant in ('agree', 'conflict', 'unrelated'):
            result['configOptions'].append(dict(id='thinking', currentValue='high' if variant == 'agree' else 'low'))
        drift = os.environ.get('TEST_SETUP_DRIFT')
        if drift and p['configId'] == 'model':
            send(id=rid, result=result)
            if drift == 'mode':
                update('current_mode_update', currentModeId='low')
            else:
                update('config_option_update', configOptions=config(thought='low'))
            from threading import Thread
            import time
            def recover():
                release = Path(os.environ['TEST_CWD']) / 'recover-thought'
                until = time.monotonic() + 10
                while not release.exists() and time.monotonic() < until:
                    time.sleep(0.02)
                if release.exists():
                    update('config_option_update', configOptions=config(thought='high'))
            Thread(target=recover, daemon=True).start()
            continue
        wrong = os.environ.get('TEST_THOUGHT_WRONG_MODEL')
        missing = os.environ.get('TEST_THOUGHT_OMITS_MODEL')
        if p['configId'] == 'model' and (wrong or missing):
            result['configOptions'][1]['currentValue'] = 'low'  # force the second setter
        if p['configId'] == 'thought_level':
            if wrong:
                result['configOptions'][0]['currentValue'] = 'different-model'
            if missing:
                result['configOptions'].pop(0)
    elif method == 'session/load':
        assert p['sessionId'] == sid and p['mcpServers'] == []
        count = int((Path(p['cwd']) / 'count').read_text())
        result = dict(models=dict(currentModelId='base'))
        if os.environ.get('TEST_PI'):
            result['models']['currentModelId'] = review_model
            result['configOptions'] = config()
            update('usage_update', used=1000, size=272000)
            announce_pre_response_alias()
            if os.environ.get('TEST_LOAD_CONFLICT'):
                # One wire batch, with a normal load result that has no sessionId.
                response = dict(jsonrpc='2.0', id=rid, result=result)
                snapshot = dict(jsonrpc='2.0', method='session/update', params=dict(
                    sessionId=sid, update=dict(sessionUpdate='config_option_update',
                                               configOptions=config(model='different-model'))))
                print(json.dumps(response) + '\\n' + json.dumps(snapshot), flush=True)
                continue
    elif method == 'session/set_model':
        if p['modelId'] == 'bad':
            send(id=rid, error=dict(code=-32602, message='bad model'))
            continue
        values = {'wrong': 'base', 'matching': 'matching'}
        result = (dict(configOptions=[dict(id='model', currentValue=values[p['modelId']])])
                  if p['modelId'] in values else {})
    elif method == 'session/prompt':
        assert p['sessionId'] == sid and pending is None
        pending = rid
        count += 1
        (Path(os.environ['TEST_CWD']) / 'count').write_text(str(count))
        prompt = p['prompt'][0]['text']
        update('tool_call', toolCallId='test', title='fake tool')
        ignore_cancel = prompt == 'ignore-cancel'
        if prompt in ('permission', 'allow-only'):
            options = [dict(optionId='yes', kind='allow_once')]
            if prompt == 'permission':
                options.append(dict(optionId='no', kind='reject_once'))
            send(id='perm', method='session/request_permission', params=dict(sessionId=sid, options=options))
            update('plan', entries=[])
        elif prompt == 'provider-rejection':
            send(id=pending, error=dict(code=-32603, message='provider rejected message'))
            pending = None
        elif prompt == 'steer-running':
            if os.environ.get('TEST_STEER_ALIAS_CONFLICT'):
                update('config_option_update', configOptions=config() + [
                    dict(id='thinking', category='thought_level', currentValue='low')])
            update('usage_update', used=1000, size=272000)
        elif (prompt not in ('long', 'ignore-cancel', 'drift-on-cancel', 'socket-on-cancel',
                             'invalid-on-cancel', 'exit-on-cancel') and not prompt.startswith('late-stop:')):
            if os.environ.get('TEST_PI') and prompt != 'no-usage':
                update('usage_update', used=272000 if prompt == 'fill-context' else 1000, size=272000)
            if prompt == 'drift':
                update('config_option_update', configOptions=config(thought='low'))
            if prompt == 'conflicting-config':
                update('config_option_update', configOptions=config(), currentModelId='different-model')
            if prompt == 'mode-drift':
                if os.environ.get('TEST_THOUGHT_ID') == 'effort':
                    update('config_option_update', configOptions=config())
                update('current_mode_update', currentModeId='low')
            if prompt.endswith('Then wait for the next instruction.'):
                if os.environ.get('TEST_HOLD_SEED'):
                    (Path(os.environ['TEST_CWD']) / 'seed-running').touch()
                    continue
                update('agent_message_chunk', content=dict(type='text', text='UNDO-SEED-ACK'))
                send(id=pending, result=dict(stopReason='end_turn'))
                pending = None
            elif prompt == 'large-output':
                finish(choice='x' * 150_000)
            else:
                finish('max_tokens' if prompt == 'max-tokens' else 'end_turn', choice=prompt)
        continue
    elif method == '_session/steering':
        if p['prompt'][0]['text'] == 'hold-steer':
            from threading import Thread
            import time
            def reply_later(id):
                release = Path(os.environ['TEST_CWD']) / 'release-steer'
                deadline = time.monotonic() + 10
                while not release.exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                send(id=id, result=dict(outcome='failed'))
            Thread(target=reply_later, args=(rid,), daemon=True).start()
            update('plan', entries=[])
            continue
        if pending is not None and prompt == 'steer-running':
            steer_prompt = p['prompt'][0]['text']
            with (Path(os.environ['TEST_CWD']) / 'steering').open('a') as log:
                print(steer_prompt, file=log)
            if steer_prompt == 'inject-refresh':
                update('usage_update', used=1000, size=272000)  # same value, new live sample
            if steer_prompt == 'inject-finish':
                finish(choice='steered')  # no usage update between steering and next turn
            result = dict(outcome='injected' if steer_prompt.startswith('inject') else 'failed')
        else:
            result = dict(outcome='failed')
    elif method == 'session/cancel':
        if pending is not None and prompt == 'exit-on-cancel':
            sys.exit(0)
        if pending is not None and prompt == 'socket-on-cancel':
            status = os.environ.get('TEST_HTTP_REJECTION')
            message = (f'HTTP {status} rejection: UND_ERR_SOCKET other side closed'
                       if status else 'UND_ERR_SOCKET other side closed')
            send(id=pending, error=dict(code=-32603, message=message))
            send(id=pending, result=dict(stopReason='cancelled'))  # stale reply for a finished request
            update('agent_message_chunk', content=dict(type='text', text='late message'))
            update('agent_thought_chunk', content=dict(type='text', text='late thought'))
            update('usage_update', used=999, size=1000)
            update('available_commands_update', availableCommands=[])
            pending = None
        elif pending is not None and prompt == 'invalid-on-cancel':
            send(id=pending, result={})
        elif pending is not None and prompt.startswith('late-stop:'):
            update('usage_update', used=1000, size=272000)
            finish(prompt.split(':', 1)[1], choice='late')
        elif pending is not None and not ignore_cancel:
            if os.environ.get('TEST_PI'):
                update('usage_update', used=1000, size=272000)
                if prompt == 'drift-on-cancel':
                    update('config_option_update', configOptions=config(thought='low'))
            finish('cancelled')
        continue
    elif rid == 'perm':
        if pending is not None:
            finish(choice=m['result']['outcome'].get('optionId'))
        continue
    else:
        raise AssertionError(m)
    send(id=rid, result=result)
'''


class SessionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='acps-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        script = self.root / 'fake.py'
        script.write_text(FAKE)
        registry = self.root / 'agents.json'
        spec = dict(command=[sys.executable, str(script)])
        registry.write_text(json.dumps(dict(agents=dict(fake=spec, pi=dict(spec, env=dict(TEST_PI='1'))))))
        self.env = {key: os.environ[key] for key in ('PATH', 'HOME') if key in os.environ}
        self.env.update(ACP_SESSION_DIR=str(self.root / 'sessions'), ACP_AGENTS_JSON=str(registry),
                        TEST_CWD=str(self.root), PI_ACP_SOL_MODEL='gpt-6.2-sol', PI_ACP_SOL_THOUGHT='high',
                        PI_ACP_ASTRA_MODEL='gpt-6.3-astra', PI_ACP_ASTRA_THOUGHT='high')
        self.path = self.root / 'sessions' / 'task'
        self.addCleanup(self.cleanup_session)

    def cleanup_session(self):
        if (self.path / 'control.sock').exists():
            self.call('close', 'task', check=False)

    def call(self, *args, check=True):
        proc = subprocess.run([sys.executable, str(CLI), *args], env=self.env, capture_output=True,
                              text=True, timeout=15)
        if not check:
            return proc
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def start(self, *args, check=True):
        return self.call('start', 'fake', '--name', 'task', '--cwd', str(self.root), '--timeout', '10', *args,
                         check=check)

    def send(self, prompt, wait=False):
        return self.call('send', 'task', '--prompt', prompt, *(['--wait'] if wait else []))

    def rows(self, file):
        return [json.loads(line) for line in (self.path / file).read_text().splitlines()]

    def until(self, predicate):
        end = time.monotonic() + 5
        while time.monotonic() < end:
            if predicate():
                return
            time.sleep(0.05)
        self.fail('condition timed out')

    def test_long_session_dir_uses_short_control_socket(self):
        # macOS sun_path ~104 bytes: a session dir under a long temp
        # path must still bind (deterministic short socket fallback).
        deep = self.root / ('d' * 60) / ('e' * 60)
        deep.mkdir(parents=True)
        self.env['ACP_SESSION_DIR'] = str(deep / 'sessions')
        self.path = deep / 'sessions' / 'task'
        self.assertGreater(len(str(self.path / 'control.sock').encode()), 100)
        self.env['TMPDIR'] = '/tmp'
        self.start('--model', 'good')
        # A later CLI process with a different TMPDIR must resolve the
        # same fallback endpoint from session identity alone.
        self.env['TMPDIR'] = str(self.root / 'elsewhere-tmp')
        self.assertEqual(self.send('hi', True)['text'], '1:hi')
        self.assertEqual(self.call('close', 'task')['lifecycle'], 'closed')

    def test_fifo_and_same_session(self):
        start = self.start('--model', 'good', '--env', 'SECRET=mock-secret')
        first = self.send('first')
        second = self.call('steer', 'task', '--prompt', 'second')
        self.assertIn('queued-next-turn', second['note'])
        self.assertEqual(self.send('third', True)['text'], '3:third')
        rows = [r for r in self.rows('transcript.jsonl') if r['role'] == 'assistant']
        self.assertEqual([(r['turn_id'], r['text']) for r in rows[:2]],
                         [(first['turn_id'], '1:first'), (second['turn_id'], '2:second')])
        state = self.call('status', 'task')
        self.assertEqual(state['sessionId'], start['sessionId'])
        self.assertEqual(state['model_effective'], 'good')
        self.assertIs(state['model_verified'], False)
        self.assertIs(state['model_audit']['model_verified'], False)
        self.assertEqual(state['turns_completed'], 3)
        state_text = (self.path / 'state.json').read_text()
        self.assertNotIn('third', state_text)
        self.assertNotIn('mock-secret', state_text)
        self.assertIn(stat.S_IMODE(self.path.stat().st_mode), (0o700, 0o2700))
        for p in self.path.iterdir():
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600, p)

    def test_default_session_dirs_inherit_setgid(self):
        self.env.pop('ACP_SESSION_DIR')
        # The default layout needs a short HOME to fit the Unix socket path even with a long TMPDIR.
        with tempfile.TemporaryDirectory(prefix='acph-', dir='/tmp') as home:
            self.env['HOME'] = home
            parent = Path(home) / '.local' / 'state' / 'pi-acp'
            parent.mkdir(parents=True)
            parent.chmod(0o2700)
            if stat.S_IMODE(parent.stat().st_mode) != 0o2700:
                self.skipTest('temporary filesystem does not retain setgid on the parent directory')
            # Establish what mkdir inherits here independently of the session CLI.
            probe = parent / 'probe'
            probe.mkdir(mode=0o700)
            inherited_mode = stat.S_IMODE(probe.stat().st_mode)
            self.assertIn(inherited_mode, (0o700, 0o2700))
            probe.rmdir()
            self.path = parent / 'sessions' / 'task'
            self.assertFalse(self.path.parent.exists())
            try:
                self.assertEqual(self.start()['sessionId'], 'fake-session')
                for path in (self.path.parent, self.path):
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), inherited_mode, path)
                self.assertEqual(self.call('close', 'task')['lifecycle'], 'closed')
            finally:
                self.cleanup_session()

    def test_existing_setgid_session_dirs(self):
        # Use an override and set both modes explicitly, even on systems without inheritance.
        self.env['HOME'] = str(self.root)
        self.env['ACP_SESSION_DIR'] = str(self.root / 'override')
        self.path = self.root / 'override' / 'task'
        directories = (self.path.parent, self.path)
        for path in directories:
            path.mkdir(mode=0o700)
            path.chmod(0o2700)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o2700, path)
        original = [path.stat() for path in directories]

        start = self.start()
        self.assertEqual(self.send('before', True)['text'], '1:before')
        status = self.call('status', 'task')
        self.assertEqual(status['sessionId'], start['sessionId'])
        self.assertEqual(status['turns_completed'], 1)
        self.assertEqual([row['name'] for row in self.call('list')], ['task'])
        for path in self.path.iterdir():
            self.assertEqual(stat.S_IMODE(path.lstat().st_mode), 0o600, path)
        self.assertEqual(self.call('close', 'task')['lifecycle'], 'closed')
        resumed = self.call('resume', 'task')
        self.assertEqual(resumed['sessionId'], start['sessionId'])
        self.assertNotEqual(resumed['daemon_instance'], start['daemon_instance'])
        self.assertEqual(self.send('after', True)['text'], '2:after')
        self.assertEqual(self.call('close', 'task')['lifecycle'], 'closed')
        self.assertFalse((self.root / '.local').exists())
        for path, before in zip(directories, original):
            after = path.stat()
            self.assertEqual(stat.S_IMODE(after.st_mode), 0o2700, path)
            self.assertEqual((after.st_ino, after.st_uid, after.st_gid),
                             (before.st_ino, before.st_uid, before.st_gid), path)

    def test_permission_and_events(self):
        self.start()
        self.assertEqual(self.send('permission', True)['text'], '1:no')
        events = self.rows('events.jsonl')
        self.assertTrue({'message', 'tool_call', 'permission'} <= {e['type'] for e in events})
        permission = next(e['data'] for e in events if e['type'] == 'permission')
        self.assertEqual(permission['chosen'], 'reject_once')
        self.assertEqual(self.call('events', 'task', '--tail', '1')['type'], 'message')

    def test_permission_replay_and_scoped_cancel(self):
        self.start('--permission', 'ask')
        first = self.send('permission')['turn_id']
        self.until(lambda: any(e['type'] == 'plan' for e in self.rows('events.jsonl')))
        info, = self.call('status', 'task')['pending_permissions']
        self.assertEqual(info['turn_id'], first)
        first_token = info['decision_tokens']['approve']
        self.call('permission', 'task', '--request-id', 'perm', '--decision', 'approve', '--token=' + first_token)
        self.assertEqual(self.call('wait', 'task', '--turn', first)['text'], '1:yes')
        second = self.send('permission')['turn_id']
        self.until(lambda: any(p['turn_id'] == second for p in self.call('status', 'task')['pending_permissions']))
        self.assertEqual(self.call('permission', 'task', '--request-id', 'perm', '--decision', 'approve',
                                   '--token=' + first_token, check=False).returncode, 1)
        queued = self.send('queued')['turn_id']
        self.assertEqual(self.call('cancel', 'task', '--turn', first, check=False).returncode, 1)
        reply = self.call('cancel', 'task', '--turn', second)
        self.assertTrue(reply['cancel_sent'])
        self.assertEqual(reply['skipped'], 0)
        self.assertEqual(self.call('wait', 'task', '--turn', second)['stopReason'], 'cancelled')
        self.assertEqual(self.call('wait', 'task', '--turn', queued)['text'], '3:queued')
        events = self.rows('events.jsonl')
        self.assertEqual([e['data']['chosen'] for e in events if e['type'] == 'permission'], ['allow_once', 'cancelled'])
        for file in ('state.json', 'transcript.jsonl', 'events.jsonl'):
            self.assertNotIn(first_token, (self.path / file).read_text())

    def start_sol(self):
        return self.call('start', 'pi', '--name', 'task', '--cwd', str(self.root), '--role', 'sol',
                         '--model', self.env['PI_ACP_SOL_MODEL'], '--thought-level', self.env['PI_ACP_SOL_THOUGHT'])

    def wrapper(self, *args):
        return subprocess.run([sys.executable, pi_subagent.__file__, *args], env=self.env,
                              capture_output=True, text=True, timeout=15)

    def test_thought_setter_model_mismatch_blocks_start_and_load_without_prompt(self):
        for flag in ('TEST_THOUGHT_WRONG_MODEL', 'TEST_THOUGHT_OMITS_MODEL'):
            self.env[flag] = '1'
            name = flag.lower()
            result = self.wrapper('run', 'sol', '--name', name, '--cwd', str(self.root),
                                  '--prompt', 'must not dispatch', '--timeout', '5')
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn('thought setter', result.stderr)
            self.assertFalse((self.root / 'count').exists())
            self.env.pop(flag)
        self.start_sol()
        self.send('first', True)
        self.call('close', 'task')
        self.env['TEST_THOUGHT_WRONG_MODEL'] = '1'
        result = self.wrapper('resume', 'task', '--timeout', '5')
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn('thought setter', result.stderr)
        self.assertEqual((self.root / 'count').read_text(), '1')

    def test_load_without_id_preserves_conflicting_snapshot_and_blocks_dispatch(self):
        model = self.env['PI_ACP_SOL_MODEL']
        thought = self.env['PI_ACP_SOL_THOUGHT']
        self.start_sol()
        self.send('before', True)
        self.call('close', 'task')
        self.env['TEST_LOAD_CONFLICT'] = '1'
        # Also advertise options so the setup response itself verifies the lane;
        # there is no later setter that could legitimately repair a snapshot.
        path = self.root / 'fake.py'
        source = path.read_text().replace("    elif method == 'session/new':", f"""    elif method == 'session/options':
        result = dict(configOptions=config(model={model!r}, thought={thought!r}))
        for opt in result['configOptions']:
            opt['options'] = [dict(value=opt['currentValue'])]
    elif method == 'session/new':""")
        source = source.replace('loadSession=True, promptCapabilities={}',
                                'loadSession=True, promptCapabilities={}, sessionCapabilities=dict(options={})')
        path.write_text(source)
        self.addCleanup(self.call, 'close', 'task', check=False)
        resumed = self.wrapper('resume', 'task', '--timeout', '5')
        if resumed.returncode == 0:
            # An update processed after readiness must still block dispatch.
            self.until(lambda: any(e['type'] == 'config' and 'different-model' in str(e['data'])
                                   for e in self.rows('events.jsonl')))
            blocked = self.wrapper('send', 'task', '--prompt', 'not sent', '--wait')
            self.assertEqual(blocked.returncode, 1, blocked.stdout)
            self.assertEqual(json.loads(blocked.stderr)['error_class'], 'lane_blocked')
        else:
            self.assertIn('contradictory models', resumed.stderr)
        self.assertEqual((self.root / 'count').read_text(), '1')

    def test_pre_response_alias_is_scoped_and_required_in_new_and_implicit_load_proofs(self):
        count = self.root / 'count'
        self.env['TEST_THOUGHT_ID'] = 'effort'
        for method in ('new', 'load'):
            for variant in ('conflict', 'omitted', 'agree', 'unrelated'):
                with self.subTest(method=method, variant=variant):
                    count.unlink(missing_ok=True)
                    self.env['ACP_SESSION_DIR'] = str(self.root / f'{method}-{variant}')
                    self.path = Path(self.env['ACP_SESSION_DIR']) / 'task'
                    self.env.pop('TEST_PRE_RESPONSE_ALIAS', None)
                    try:
                        if method == 'load':
                            self.start_sol()
                            self.send('before load', True)
                            self.call('close', 'task')
                        self.env['TEST_PRE_RESPONSE_ALIAS'] = variant
                        if method == 'load':
                            started = self.wrapper('resume', 'task', '--timeout', '5')
                        else:
                            started = self.call('start', 'pi', '--name', 'task', '--cwd', str(self.root),
                                                '--role', 'sol', '--model', self.env['PI_ACP_SOL_MODEL'],
                                                '--thought-level', 'high', check=False)
                        if variant in ('conflict', 'omitted'):
                            self.assertEqual(started.returncode, 1, started.stdout)
                            self.assertIn('thought level', started.stderr)
                            if method == 'new':
                                self.assertFalse(count.exists())
                            else:
                                self.assertEqual(count.read_text(), '1')
                        else:
                            self.assertEqual(started.returncode, 0, started.stderr)
                            state = self.call('status', 'task')
                            self.assertTrue(state['lane']['verified'])
                            ids = ['effort', 'thinking'] if variant == 'agree' else ['effort']
                            self.assertEqual(state['model_audit']['thought_option_ids'], ids)
                            sent = self.wrapper('send', 'task', '--prompt', 'verified', '--wait', '--timeout', '5')
                            self.assertEqual(sent.returncode, 0, sent.stderr)
                            self.assertTrue(json.loads(sent.stdout)['completed_successfully'])
                            self.assertEqual(count.read_text(), '1' if method == 'new' else '2')
                    finally:
                        self.cleanup_session()

    def test_empty_targeted_cancel_does_not_signal_or_skip_turns(self):
        self.start()
        active = self.send('long')['turn_id']
        self.until(lambda: (self.root / 'count').exists())
        queued = self.send('queued')['turn_id']
        for value in ('', '  '):
            result = self.wrapper('cancel', 'task', '--turn', value)
            self.assertEqual(result.returncode, 2)
            self.assertIn('must not be empty', result.stderr)
        state = self.call('status', 'task')
        self.assertEqual((state['current_turn_id'], state['queue_length']), (active, 1))
        self.assertTrue(self.call('cancel', 'task', '--turn', active)['cancel_sent'])
        self.assertEqual(self.call('wait', 'task', '--turn', queued, '--timeout', '5')['text'], '2:queued')

    def test_late_terminal_outcomes_do_not_auto_continue(self):
        self.start_sol()
        for number, stop in enumerate(('refusal', 'max_turn_requests', 'end_turn'), 1):
            with self.subTest(stop=stop):
                result = self.wrapper('send', 'task', '--prompt', f'late-stop:{stop}', '--wait',
                                      '--timeout', '1', '--max-resumes', '2')
                self.assertEqual(result.returncode, 0, result.stderr)
                out = json.loads(result.stdout)
                self.assertEqual(out['stop_reasons'], [stop])
                self.assertEqual(out['resume_count'], 0)
                self.assertEqual(out['result']['terminal_proof'], 'prompt_response')
                self.assertEqual(out['completed_successfully'], stop == 'end_turn')
                self.assertEqual((self.root / 'count').read_text(), str(number))

    def test_undo_after_provider_rejection_groups_continuation(self):
        self.start_sol()
        original = self.wrapper('send', 'task', '--prompt', 'max-tokens', '--wait',
                                '--timeout', '5', '--max-resumes', '1')
        self.assertEqual(original.returncode, 0, original.stderr)
        trace = json.loads(original.stdout)['segments']
        self.assertEqual([row['stopReason'] for row in trace], ['max_tokens', 'end_turn'])
        users = [row for row in self.rows('transcript.jsonl') if row['role'] == 'user']
        self.assertEqual(users[1]['continuation_of'], users[0]['turn_id'])
        self.send('large-output', True)
        to_drop = self.send('drop-me', True)['turn_id']
        failure = self.call('send', 'task', '--prompt', 'provider-rejection', '--wait', check=False)
        self.assertEqual(failure.returncode, 1, failure.stderr)
        self.until(lambda: not (self.path / 'control.sock').exists())
        self.assertEqual(self.call('status', 'task')['status'], 'error')
        saved = {p: p.read_bytes() for p in (self.path / 'state.json', self.path / 'transcript.jsonl')}
        try:
            undone = self.wrapper('undo', 'task', '--to', 'fork', '--timeout', '5')
            self.assertEqual(undone.returncode, 0, undone.stderr)
            out = json.loads(undone.stdout)
            self.assertEqual((out['kept_turns'], out['dropped_turns']), (2, [to_drop]))
            seed = json.loads((self.path.parent / 'fork' / 'transcript.jsonl').read_text().splitlines()[0])['text']
            self.assertIn('1:max-tokens2:', seed)
            self.assertIn('x' * 150_000, seed)
            self.assertNotIn('drop-me', seed)
            self.assertTrue(all(p.read_bytes() == contents for p, contents in saved.items()))
        finally:
            self.call('close', 'fork', check=False)

    def test_sigint_during_undo_seed_closes_the_actual_fork(self):
        self.start_sol()
        self.send('keep', True)
        self.send('drop', True)
        self.env['TEST_HOLD_SEED'] = '1'
        self.addCleanup(self.call, 'close', 'fork', check=False)
        with subprocess.Popen([sys.executable, pi_subagent.__file__, 'undo', 'task', '--to', 'fork'],
                              env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
            try:
                self.until(lambda: (self.root / 'seed-running').exists())
                proc.send_signal(signal.SIGINT)
                out, err = proc.communicate(timeout=15)
            finally:
                if proc.poll() is None:
                    proc.kill()
            self.assertEqual(proc.returncode, 130, err)
            self.assertEqual((out, err), ('', ''))
        fork = self.call('status', 'fork')
        self.assertEqual(fork['status'], 'closed')
        self.assertIs(fork['adapter_cleanup_confirmed'], True)
        self.assertEqual(self.call('status', 'task')['status'], 'idle')

    def test_lane_policy_env_override_is_shared_by_wrapper_and_daemon(self):
        self.env.update(PI_ACP_SOL_MODEL='test/custom-sol', PI_ACP_SOL_THOUGHT='max')
        result = self.wrapper('run', 'sol', '--name', 'task', '--cwd', str(self.root),
                              '--prompt', 'override', '--close', '--timeout', '5')
        self.assertEqual(result.returncode, 0, result.stderr)
        out = json.loads(result.stdout)
        self.assertEqual((out['session']['model'], out['session']['thought_level']), ('test/custom-sol', 'max'))
        self.assertEqual(out['result']['text'], '1:override')

    def test_undo_sigterm_cleans_seed_and_fork(self):
        self.start_sol()
        self.send('keep', True)
        self.send('drop', True)
        self.env['TEST_HOLD_SEED'] = '1'
        self.env['TMPDIR'] = str(self.root)
        self.addCleanup(self.call, 'close', 'fork', check=False)
        with subprocess.Popen([sys.executable, pi_subagent.__file__, 'undo', 'task', '--to', 'fork'],
                              env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
            self.until(lambda: (self.root / 'seed-running').exists())
            proc.send_signal(signal.SIGTERM)
            out, err = proc.communicate(timeout=15)
        self.assertEqual(proc.returncode, 143, err)
        self.assertEqual((out, err), ('', ''))
        self.assertEqual(self.call('status', 'fork')['status'], 'closed')
        self.assertFalse(list(self.root.glob('pi-acp-seed-*')))
        self.assertEqual(self.call('status', 'task')['status'], 'idle')

    def test_undo_sigterm_during_fork_startup_closes_without_seeding(self):
        self.start_sol()
        self.send('keep', True)
        self.send('drop', True)
        self.env['TEST_HOLD_STARTUP'] = '1'
        self.env['TMPDIR'] = str(self.root)
        self.addCleanup(self.call, 'close', 'fork', check=False)
        with subprocess.Popen([sys.executable, pi_subagent.__file__, 'undo', 'task', '--to', 'fork',
                               '--timeout', '7'], env=self.env, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True, start_new_session=True) as proc:
            try:
                self.until(lambda: (self.root / 'startup-running').exists())
                os.killpg(proc.pid, signal.SIGTERM)
            finally:
                (self.root / 'release-startup').touch()
            out, err = proc.communicate(timeout=15)
        self.assertEqual(proc.returncode, 143, err)
        self.assertEqual((out, err), ('', ''))
        fork = self.call('status', 'fork')
        self.assertEqual(fork['status'], 'closed')
        self.assertIs(fork['adapter_cleanup_confirmed'], True)
        rows = (self.path.parent / 'fork' / 'transcript.jsonl').read_text().splitlines()
        self.assertFalse(any(json.loads(row)['role'] == 'user' for row in rows))
        self.assertFalse(list(self.root.glob('pi-acp-seed-*')))
        self.assertEqual(self.call('status', 'task')['status'], 'idle')

    def test_cancel_intent_capability_is_live_only_across_resume(self):
        capability = {'cancel_intent_tracking_runtime': True, 'linked_continuations': True}
        running = self.start_sol()
        self.assertEqual(running['daemon_capabilities'], capability)
        self.assertEqual(self.call('status', 'task')['daemon_capabilities'], capability)
        self.assertNotIn('daemon_capabilities', self.rows('state.json')[0])
        self.assertEqual(self.send('before', True)['text'], '1:before')
        self.assertNotIn('daemon_capabilities', self.rows('state.json')[0])
        closed = self.call('close', 'task')
        self.assertEqual(closed['lifecycle'], 'closed')
        self.assertNotIn('daemon_capabilities', closed)
        saved = self.rows('state.json')[0]
        self.assertNotIn('daemon_capabilities', saved)

        # Simulate an intermediate build's checkpoint, then a rollback daemon
        # echoing that saved flag in live status without tracking cancel intent.
        acp_session.atomic_state(self.path, dict(saved, daemon_capabilities={'cancel_intent_tracking': True}))
        legacy = dict(self.rows('state.json')[0], status='idle', daemon_instance='legacy',
                      lane=dict(running['lane'], instance='legacy'))
        with patch.dict(pi_subagent.ROLES, sol=dict(model='gpt-6.2-sol', thought='high')), \
                patch.object(pi_subagent, 'call', return_value=legacy) as call:
            with self.assertRaisesRegex(pi_subagent.CallError, 'runtime cancel-intent tracking') as raised:
                pi_subagent.send('task', 'not sent', None, True, 10, max_resumes=1)
            call.assert_called_once_with('status', 'task')
        self.assertEqual(raised.exception.details['error_class'], 'lane_blocked')
        self.assertEqual((self.root / 'count').read_text(), '1')
        self.assertIn('pi_subagent.py resume <name>', str(raised.exception))
        self.assertIn('spawn with a fresh name', str(raised.exception))

        same_name = self.start(check=False)
        self.assertEqual(same_name.returncode, 1)
        self.assertIn('use resume or a different name', same_name.stderr)
        resumed = self.call('resume', 'task')
        self.assertNotEqual(resumed['daemon_instance'], running['daemon_instance'])
        self.assertEqual(resumed['sessionId'], running['sessionId'])
        self.assertEqual(resumed['daemon_capabilities'], capability)
        self.assertEqual(self.call('status', 'task')['daemon_capabilities'], capability)
        self.assertNotIn('daemon_capabilities', self.rows('state.json')[0])
        proc = subprocess.run([sys.executable, str(CLI.with_name('pi_subagent.py')), 'send', 'task',
                               '--prompt', 'max-tokens', '--wait', '--timeout', '10', '--max-resumes', '1'],
                              env=self.env, capture_output=True, text=True, timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(out['stop_reasons'], ['max_tokens', 'end_turn'])
        self.assertEqual(out['resume_count'], 1)
        self.assertTrue(out['completed_successfully'])
        self.assertEqual((self.root / 'count').read_text(), '3')
        self.assertNotIn('daemon_capabilities', self.rows('state.json')[0])

    def test_inconsistent_resume_drops_capability_from_older_checkpoint(self):
        self.start()
        self.call('close', 'task')
        state = self.rows('state.json')[0]
        acp_session.atomic_state(self.path, dict(state, daemon_capabilities={'cancel_intent_tracking': True}))
        self.assertNotIn('daemon_capabilities', self.call('status', 'task'))
        with (self.path / 'transcript.jsonl').open('a') as transcript:
            transcript.write('invalid record\n{}\n')
        proc = self.call('resume', 'task', check=False)
        self.assertEqual(proc.returncode, 1)
        saved = self.rows('state.json')[0]
        self.assertEqual(saved['history_status'], 'inconsistent')
        self.assertNotIn('daemon_capabilities', saved)

    def test_session_start_rejects_astra_allow(self):
        bad = self.call('start', 'pi', '--name', 'task', '--cwd', str(self.root),
                        '--role', 'astra', '--model', self.env['PI_ACP_ASTRA_MODEL'],
                        '--thought-level', self.env['PI_ACP_ASTRA_THOUGHT'], '--permission', 'allow', check=False)
        self.assertEqual(bad.returncode, 1, bad.stdout)
        error = json.loads(bad.stderr)
        self.assertEqual(error['error_class'], 'lane_blocked')
        self.assertIn('cannot use permission allow', error['error'])
        self.assertFalse(self.path.exists())

    def test_astra_ask_verifies_but_reported_allow_blocks_send(self):
        proc = subprocess.run([sys.executable, str(CLI.with_name('pi_subagent.py')), 'spawn', 'astra',
                               '--name', 'task', '--cwd', str(self.root), '--permission', 'ask', '--timeout', '10'],
                              env=self.env, capture_output=True, text=True, timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        spawned = json.loads(proc.stdout)
        self.assertEqual((spawned['role'], spawned['permission']), ('astra', 'ask'))
        self.assertIs(spawned['lane_verified'], True)

        state = self.call('status', 'task')
        with patch.dict(pi_subagent.ROLES, astra=dict(model='gpt-6.3-astra', thought='high')):
            pi_subagent.verify_lane(state, 'astra', spawned['lane_instance'])
            # A stale or inconsistent status report must not bypass the wrapper's permission check.
            with patch.object(pi_subagent, 'call', return_value=dict(state, permission='allow')) as call:
                with self.assertRaises(pi_subagent.CallError) as raised:
                    pi_subagent.send('task', 'not sent', None, False, 10, 'astra', spawned['lane_instance'])
        self.assertEqual(raised.exception.details['error_class'], 'lane_blocked')
        call.assert_called_once_with('status', 'task')

        turn = self.call('send', 'task', '--lane-instance', spawned['lane_instance'],
                         '--prompt', 'permission')['turn_id']
        # The adapter emits plan after requesting permission; ask must leave the request pending.
        self.until(lambda: any(e['type'] == 'plan' for e in self.rows('events.jsonl')))
        pending = self.call('status', 'task')['pending_permissions']
        self.assertEqual(len(pending), 1, 'Astra ask must surface the request before approval')
        info = pending[0]
        self.assertEqual((info['request_id'], info['turn_id']), ('perm', turn))
        tokens = info['decision_tokens']
        self.assertEqual(set(tokens), {'approve', 'deny'})
        self.call('permission', 'task', '--request-id', 'perm', '--decision', 'approve', '--token=' + tokens['approve'])
        result = self.call('wait', 'task', '--turn', turn)
        self.assertTrue(result['completed_successfully'])
        self.assertEqual(result['text'], '1:yes')

    def test_lane_and_context_cap(self):
        state = self.start_sol()
        self.assertIs(state['lane']['verified'], True)
        self.assertEqual(self.call('send', 'task', '--lane-instance', 'wrong', '--prompt', 'x', check=False).returncode, 1)
        self.assertEqual(self.send('fill-context', True)['text'], '1:fill-context')
        blocked = json.loads(self.call('send', 'task', '--wait', '--prompt', 'not sent', check=False).stdout)
        self.assertEqual(blocked['stopReason'], 'context_blocked')
        self.assertFalse(blocked['completed_successfully'])
        self.assertEqual((self.root / 'count').read_text(), '1')
        self.assertEqual(self.call('status', 'task')['status'], 'idle')

    def test_lane_drift_blocks_an_already_queued_turn(self):
        self.start_sol()
        active = self.send('drift-on-cancel')['turn_id']
        self.until(lambda: (self.root / 'count').exists())
        queued = self.send('queued')['turn_id']
        self.call('cancel', 'task', '--turn', active)
        blocked = self.call('wait', 'task', '--turn', queued, check=False)
        self.assertEqual(json.loads(blocked.stdout)['stopReason'], 'lane_blocked')
        self.assertIs(self.call('status', 'task')['lane']['verified'], False)
        self.assertIn('lane verification failed', self.call('send', 'task', '--prompt', 'x', check=False).stderr)
        self.assertEqual((self.root / 'count').read_text(), '1')

    def test_buffered_thought_alias_cannot_be_erased_by_setter_before_dispatch(self):
        src = self.root / 'fake.py'
        src.write_text(src.read_text().replace("    elif method == 'session/set_config_option':", """    elif method == 'session/set_config_option':
        update('config_option_update', configOptions=config() + [
            dict(id='thinking', category='thought_level', currentValue=review_thought)])"""))
        self.addCleanup(self.call, 'close', 'task', check=False)
        result = self.wrapper('run', 'sol', '--name', 'task', '--cwd', str(self.root),
                              '--prompt', 'must not dispatch', '--timeout', '5')
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('thought options', result.stderr)
        self.assertFalse((self.root / 'count').exists())

    def test_live_mode_conflict_blocks_next_prompt(self):
        self.start_sol()
        self.send('mode-drift', True)
        self.assertIs(self.call('status', 'task')['lane']['verified'], False)
        blocked = self.wrapper('send', 'task', '--prompt', 'not sent')
        self.assertEqual(blocked.returncode, 1)
        self.assertEqual(json.loads(blocked.stderr)['error_class'], 'lane_blocked')
        self.assertEqual((self.root / 'count').read_text(), '1')

    def test_live_mode_drift_uses_setter_discovered_effort(self):
        self.env['TEST_THOUGHT_ID'] = 'effort'
        src = self.root / 'fake.py'
        # Force the effort setter so the verified ID comes from its response,
        # not session/options (which this fixture does not advertise).
        src.write_text(src.read_text().replace("review_thought = 'high'", "review_thought = 'low'"))
        state = self.start_sol()
        self.assertEqual(state['model_audit']['thought_option_id'], 'effort')
        self.assertEqual(state['model_audit']['thought_verification_source'], 'setter_response')
        self.assertIs(state['lane']['verified'], True)
        self.send('mode-drift', True)
        lane = self.call('status', 'task')['lane']
        self.assertEqual(lane['thought'], 'low')
        self.assertIs(lane['verified'], False)
        blocked = self.wrapper('send', 'task', '--prompt', 'not sent', '--wait')
        self.assertEqual(blocked.returncode, 1, blocked.stdout)
        self.assertEqual(json.loads(blocked.stderr)['error_class'], 'lane_blocked')
        self.assertEqual((self.root / 'count').read_text(), '1')

    def test_live_model_conflict_blocks_next_prompt(self):
        self.start_sol()
        self.send('conflicting-config', True)
        self.assertIs(self.call('status', 'task')['lane']['verified'], False)
        blocked = self.wrapper('send', 'task', '--prompt', 'not sent')
        self.assertEqual(blocked.returncode, 1)
        self.assertEqual(json.loads(blocked.stderr)['error_class'], 'lane_blocked')
        self.assertEqual((self.root / 'count').read_text(), '1')

    def test_linked_continuation_rejects_an_intervening_turn(self):
        self.start_sol()
        parent = self.send('max-tokens', True)['turn_id']
        self.send('intervening', True)
        blocked = self.call('send', 'task', '--prompt', pi_subagent.CONTINUE_PROMPT,
                            '--continuation-of', parent, check=False)
        self.assertEqual(blocked.returncode, 1)
        self.assertIn('immediately preceding resumable turn', blocked.stderr)
        self.assertEqual((self.root / 'count').read_text(), '2')

    def test_native_steering_reader_and_cancel(self):
        self.start('--permission', 'ask')
        active = self.send('permission')['turn_id']
        self.until(lambda: self.call('status', 'task')['pending_permissions'])
        with subprocess.Popen([sys.executable, str(CLI), 'steer', 'task', '--mode', 'native',
                               '--prompt', 'hold-steer'], env=self.env, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True) as proc:
            self.until(lambda: sum(e['type'] == 'plan' for e in self.rows('events.jsonl')) >= 2)
            queued = self.send('next')['turn_id']
            try:
                self.assertTrue(self.call('cancel', 'task', '--turn', active)['cancel_sent'])
                self.until(lambda: self.call('status', 'task')['status'] == 'idle')
                time.sleep(0.6)  # beyond the queue condition's periodic timeout
                self.assertEqual((self.root / 'count').read_text(), '1')
                self.assertIsNone(proc.poll(), 'cancel should run before the native steer resolves')
            finally:
                (self.root / 'release-steer').touch()
            _, err = proc.communicate(timeout=5)
        self.assertEqual(proc.returncode, 1)
        self.assertIn('did not confirm native steering', err)
        self.assertEqual(self.call('wait', 'task', '--turn', queued)['text'], '2:next')

    def start_steerable_lane(self):
        self.start_sol()
        active = self.send('steer-running')['turn_id']
        self.until(lambda: any(e['type'] == 'usage' and e['data']['used'] == 1000 for e in self.rows('events.jsonl')))
        return active

    def test_native_steering_cannot_reuse_sample_reserved_by_prompt(self):
        self.start_sol()
        self.send('long')
        self.until(lambda: any(e['type'] == 'tool_call' for e in self.rows('events.jsonl')))
        result = self.call('steer', 'task', '--mode', 'native', '--prompt', 'inject', check=False)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stderr)['error_class'], 'context_blocked')

    def test_native_steering_requires_a_new_occupancy_sample_for_each_dispatch(self):
        self.start_steerable_lane()
        for prompt in ('inject-refresh', 'inject'):
            out = self.call('steer', 'task', '--mode', 'native', '--prompt', prompt)
            self.assertEqual(out['outcome'], 'injected')
        result = self.call('steer', 'task', '--mode', 'native', '--prompt', 'inject-again', check=False)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stderr)['error_class'], 'context_blocked')
        self.assertEqual((self.root / 'steering').read_text().splitlines(), ['inject-refresh', 'inject'])

    def test_unconfirmed_native_steering_does_not_release_occupancy_sample(self):
        self.start_steerable_lane()
        first = self.call('steer', 'task', '--mode', 'native', '--prompt', 'unconfirmed', check=False)
        self.assertEqual(first.returncode, 1)
        self.assertIn('did not confirm native steering', first.stderr)
        second = self.call('steer', 'task', '--mode', 'native', '--prompt', 'inject', check=False)
        self.assertEqual(second.returncode, 1)
        self.assertEqual(json.loads(second.stderr)['error_class'], 'context_blocked')
        self.assertEqual((self.root / 'steering').read_text().splitlines(), ['unconfirmed'])

    def test_queued_prompt_cannot_reuse_sample_reserved_by_native_steering(self):
        active = self.start_steerable_lane()
        queued = self.send('queued')['turn_id']
        out = self.call('steer', 'task', '--mode', 'native', '--prompt', 'inject-finish')
        self.assertEqual(out['outcome'], 'injected')
        self.assertEqual(self.call('wait', 'task', '--turn', active)['text'], '1:steered')
        result = self.call('wait', 'task', '--turn', queued, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)['stopReason'], 'context_blocked')
        self.assertEqual((self.root / 'count').read_text(), '1')

    def test_cancel_running_and_skip_queue(self):
        self.start()
        active = self.send('long')['turn_id']
        self.until(lambda: any(e['type'] == 'tool_call' for e in self.rows('events.jsonl')))
        queued = self.send('queued')['turn_id']
        reply = self.call('cancel', 'task')
        self.assertTrue(reply['cancel_sent'])
        self.assertEqual(reply['skipped'], 1)
        self.until(lambda: self.call('status', 'task')['status'] == 'idle')
        results = {r['turn_id']: r for r in self.rows('transcript.jsonl') if r['role'] == 'assistant'}
        self.assertEqual({turn: row['stopReason'] for turn, row in results.items()},
                         {active: 'cancelled', queued: 'skipped'})
        self.assertIs(results[active]['cancel_requested'], True)
        self.assertNotIn('cancel_requested', results[queued])
        again = self.send('again', True)
        self.assertEqual(again['text'], '2:again')
        self.assertNotIn('cancel_requested', again)

    def test_fail_closed(self):
        proc = self.call('start', 'fake', '--name', 'task', '--cwd', str(self.root), '--model', 'bad', check=False)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(self.call('status', 'task')['status'], 'error')
        self.assertFalse((self.path / 'control.sock').exists())
        self.assertIn('model_set_failed', {e['type'] for e in self.rows('events.jsonl')})
        self.assertNotEqual(self.call('resume', 'task', check=False).returncode, 0)

    def test_model_mismatch(self):
        proc = self.call('start', 'fake', '--name', 'task', '--cwd', str(self.root),
                         '--model', 'wrong', check=False)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(self.call('status', 'task')['status'], 'error')
        self.assertFalse((self.path / 'control.sock').exists())

    def test_model_match(self):
        state = self.start('--model', 'matching')
        self.assertIs(state['model_verified'], True)
        self.assertEqual(state['model_effective'], 'matching')

    def test_wait_unknown_and_timeout(self):
        self.start()
        unknown = self.call('wait', 'task', '--turn', '2', check=False)
        self.assertEqual(unknown.returncode, 1)
        self.assertIn('unknown turn ID', unknown.stderr)
        active = self.send('long')['turn_id']
        timed = self.call('wait', 'task', '--turn', active, '--timeout', '1', check=False)
        self.assertEqual(timed.returncode, 1)
        self.assertIn('timed out waiting', timed.stderr)
        self.assertEqual(json.loads(timed.stderr)['turn_id'], active)
        # send --wait waits effective prompt timeout + 120s grace, so the
        # queued turn's terminal result (skipped after the active turn's
        # prompt timeout freezes dispatch) is observed instead of the
        # client racing the deadline with wait_timeout (Dot R1 #12 P2).
        queued_result = self.call('send', 'task', '--prompt', 'queued', '--wait', '--timeout', '1')
        self.assertEqual((queued_result['stopReason'], queued_result['terminal_proof']),
                         ('skipped', 'not_dispatched'))
        self.assertEqual((self.root / 'count').read_text(), '1')
    def test_close_without_cancel_ack(self):
        self.start()
        turn = self.send('ignore-cancel')['turn_id']
        self.until(lambda: any(e['type'] == 'tool_call' for e in self.rows('events.jsonl')))
        self.call('close', 'task')
        result = self.call('wait', 'task', '--turn', turn, check=False)
        self.assertEqual(result.returncode, 1)
        row = json.loads(result.stdout)
        self.assertEqual(row['stopReason'], 'interrupted')
        self.assertTrue(row['error'])
        self.assertIs(row['cancel_requested'], True)

    def assert_untrusted(self, path, run, *args):
        before = path.lstat()
        proc = run(*args, check=False)
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertIn(f'untrusted session path: {path} (', proc.stderr)
        after = path.lstat()
        self.assertEqual((after.st_ino, after.st_mode, after.st_ctime_ns),
                         (before.st_ino, before.st_mode, before.st_ctime_ns), path)

    def test_untrusted_directory_modes(self):
        root = self.path.parent
        root.mkdir(mode=0o700)
        self.path.mkdir(mode=0o700)
        state = self.path / 'state.json'
        state.write_text('{"status": "closed"}')
        for path in (root, self.path):
            old_mode = stat.S_IMODE(path.stat().st_mode)
            try:
                for mode in (0o750, 0o2750, 0o777, 0o1700, 0o4700):
                    with self.subTest(path=path, mode=oct(mode)):
                        path.chmod(mode)
                        self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode)
                        self.assert_untrusted(path, self.start)
                        self.assert_untrusted(path, self.call, 'status', 'task')
                        self.assert_untrusted(path, self.call, 'list')
                        self.assertEqual(list(self.path.iterdir()), [state])
                        self.assertEqual(state.read_text(), '{"status": "closed"}')
            finally:
                path.chmod(old_mode)

    def test_wrong_directory_owner(self):
        self.path.parent.mkdir(mode=0o700)
        self.path.mkdir(mode=0o700)
        for path in (self.path.parent, self.path):
            with self.subTest(path=path):
                before = path.lstat()
                # Mock a setgid directory with the wrong owner without requiring chown.
                other_owner = Mock(st_mode=stat.S_IFDIR | 0o2700, st_uid=os.getuid() + 1)
                lstat = Path.lstat
                with patch.object(Path, 'lstat', autospec=True,
                                  side_effect=lambda p: other_owner if p == path else lstat(p)):
                    with self.assertRaisesRegex(ValueError, 'untrusted session path'):
                        acp_session.validate_session(self.path)
                self.assertEqual(path.lstat(), before)

    def test_untrusted_directory_types(self):
        root = self.path.parent
        target = self.root / 'target'
        target.mkdir(mode=0o700)
        state = target / 'state.json'
        state.write_text('{"status": "closed"}')
        before = target.stat()
        for path in (root, self.path):
            with self.subTest(path=path):
                path.symlink_to(target, target_is_directory=True)
                self.assert_untrusted(path, self.start)
                self.assert_untrusted(path, self.call, 'status', 'task')
                if path == root:
                    self.assert_untrusted(path, self.call, 'list')
                else:
                    self.assertEqual(self.call('list'), [])
                self.assertEqual(path.readlink(), target)
                path.unlink()
                path.write_text('not a directory')
                path.chmod(0o700)
                # mkdir can reject a regular file before the validator runs.
                proc = self.start(check=False)
                self.assertEqual(proc.returncode, 1, proc.stdout)
                self.assert_untrusted(path, self.call, 'status', 'task')
                if path == root:
                    self.assert_untrusted(path, self.call, 'list')
                self.assertEqual(path.read_text(), 'not a directory')
                path.unlink()
                path.mkdir(mode=0o700)
        self.assertEqual(list(target.iterdir()), [state])
        self.assertEqual(state.read_text(), '{"status": "closed"}')
        self.assertEqual(target.stat().st_ctime_ns, before.st_ctime_ns)

    def test_untrusted_paths(self):
        self.start()
        link = self.path.parent / 'link'
        link.symlink_to(self.path, target_is_directory=True)
        for args in [('status',), ('send', '--prompt', 'never sent'), ('events',),
                     ('wait', '--turn', '2'), ('cancel',), ('close',)]:
            with self.subTest(args=args):
                self.assert_untrusted(link, self.call, args[0], 'link', *args[1:])
        self.assertFalse((self.root / 'count').exists())
        endpoint = self.path / 'control.sock'
        try:
            for mode in (0o666, 0o2600):
                with self.subTest(mode=oct(mode)):
                    endpoint.chmod(mode)
                    self.assertEqual(stat.S_IMODE(endpoint.stat().st_mode), mode)
                    self.assert_untrusted(endpoint, self.call, 'cancel', 'task')
        finally:
            endpoint.chmod(0o600)

    def test_session_file_symlink_is_not_followed(self):
        self.path.parent.mkdir(mode=0o700)
        self.path.mkdir(mode=0o700)
        target = self.root / 'target'
        target.write_text('leave this file alone')
        target.chmod(0o640)
        before = target.stat()
        link = self.path / 'daemon.log'
        link.symlink_to(target)
        proc = self.start(check=False)
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertEqual(link.readlink(), target)
        self.assertEqual(target.stat(), before)
        self.assertEqual(target.read_text(), 'leave this file alone')
        self.assertEqual(list(self.path.iterdir()), [link])

    @unittest.skipUnless(Path('/proc/self/stat').is_file(), 'requires Linux procfs')
    def test_close_cleans_adapter_descendant(self):
        self.env['TEST_DESCENDANT'] = '1'
        self.start()
        pid = int((self.root / 'child-pid').read_text())
        proc = Path(f'/proc/{pid}/stat')
        self.assertTrue(proc.exists())
        self.call('close', 'task')

        def exited():
            try:
                return proc.read_text().rsplit(')', 1)[1].split()[0] == 'Z'
            except FileNotFoundError:
                return True

        self.until(exited)

    def test_one_turn_cli(self):
        def run(prompt, *args):
            return subprocess.run([sys.executable, str(CLI.with_name('acp.py')), 'run', 'fake',
                                   '--cwd', str(self.root), '--prompt', prompt, *args],
                                  env=self.env, capture_output=True, text=True, timeout=10)

        ok = run('allow-only', '--model', 'good')
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(ok.stdout.strip(), '1:None')
        self.assertIn('cancelled', ok.stderr)
        bad = run('hello', '--model', 'wrong')
        self.assertEqual(bad.returncode, 1)
        self.assertEqual(bad.stdout, '')
        self.assertIn('different effective model', bad.stderr)
        timed = run('ignore-cancel', '--timeout', '1')
        self.assertEqual(timed.returncode, 1)
        self.assertIn('timed out', timed.stderr)

    def test_one_turn_cli_refuses_consistent_wrong_thought(self):
        # Wait for the fake adapter's post-setter drift at the exact boundary
        # before prompt_turn; the real CLI, setup, reader and dispatch all run.
        prompt_turn = acp.ACPClient.prompt_turn
        def after_drift(client, *args):
            self.until(lambda: (client.config_snapshot() or {}).get('effort') == 'low')
            return prompt_turn(client, *args)

        for agent, drift, pinned in (('pi', 'mode', True), ('pi', 'snapshot', True),
                                     ('fake', 'snapshot', True), ('pi', 'snapshot', False)):
            with self.subTest(agent=agent, drift=drift, pinned=pinned), patch.dict(os.environ, dict(
                    self.env, TEST_PI='1', TEST_THOUGHT_ID='effort', TEST_SETUP_DRIFT=drift), clear=True):
                args = ['acp.py', 'run', agent, '--cwd', str(self.root), '--model', 'gpt-6.2-sol',
                        '--timeout', '10', '--prompt', 'check']
                if pinned:
                    args += ['--thought-level', 'high']
                out, err = io.StringIO(), io.StringIO()
                with patch.object(sys, 'argv', args), patch.object(acp.ACPClient, 'prompt_turn', after_drift), \
                     redirect_stdout(out), redirect_stderr(err):
                    self.assertEqual(acp.main(), 1 if pinned else 0)
                summary = json.loads(err.getvalue().splitlines()[-1])
                count = self.root / 'count'
                if pinned:
                    self.assertEqual(summary['stopReason'], 'lane_blocked')
                    self.assertEqual(summary['terminal_proof'], 'not_dispatched')
                    self.assertEqual(out.getvalue(), '')
                    self.assertFalse(count.exists())
                else:
                    self.assertEqual(summary['stopReason'], 'end_turn')
                    self.assertEqual(count.read_text(), '1')

    def test_unnamed_session_refuses_wrong_thought_and_recovers_on_high_snapshot(self):
        for drift in ('mode', 'snapshot'):
            with self.subTest(drift=drift):
                count, recovery = self.root / 'count', self.root / 'recover-thought'
                count.unlink(missing_ok=True)
                recovery.unlink(missing_ok=True)
                self.env.update(TEST_SETUP_DRIFT=drift, TEST_THOUGHT_ID='effort',
                                ACP_SESSION_DIR=str(self.root / drift))
                self.path = Path(self.env['ACP_SESSION_DIR']) / 'task'
                self.call('start', 'pi', '--name', 'task', '--cwd', str(self.root),
                          '--model', 'gpt-6.2-sol', '--thought-level', 'high')
                try:
                    drift_event = 'mode' if drift == 'mode' else 'config'
                    self.until(lambda: any(row['type'] == drift_event and 'low' in str(row['data'])
                                           for row in self.rows('events.jsonl')))
                    blocked = self.call('send', 'task', '--prompt', 'not sent', '--wait', check=False)
                    self.assertEqual(blocked.returncode, 1, blocked.stderr)
                    self.assertEqual(json.loads(blocked.stdout)['stopReason'], 'lane_blocked')
                    self.assertFalse(count.exists())
                    events_before_recovery = len(self.rows('events.jsonl'))
                    recovery.touch()
                    self.until(lambda: any(row['type'] == 'config' and 'high' in str(row['data'])
                                           for row in self.rows('events.jsonl')[events_before_recovery:]))
                    self.assertEqual(self.send('verified', True)['text'], '1:verified')
                    self.assertEqual(count.read_text(), '1')
                finally:
                    self.cleanup_session()

    def test_unscoped_native_steering_uses_locked_guard_and_dispatch_callback(self):
        steering = self.root / 'steering'
        for scope, conflict in ((None, True), (None, False), (('generation', 'turn'), False)):
            with self.subTest(scope=scope, conflict=conflict):
                steering.unlink(missing_ok=True)
                events = io.StringIO()
                env = dict(self.env, TEST_PI='1', TEST_THOUGHT_ID='effort')
                if conflict:
                    env['TEST_STEER_ALIAS_CONFLICT'] = '1'
                c = acp.ACPClient('pi', dict(command=[sys.executable, str(self.root / 'fake.py')]),
                                  events, env=env, thought_level='high')
                c.start()
                result = []
                turn = None
                try:
                    c.initialize(3)
                    c.new_session(self.root, 'gpt-6.2-sol', 3)
                    turn = threading.Thread(target=lambda: result.append(
                        c.prompt_turn('steer-running', 10, permission_scope=scope)))
                    turn.start()
                    self.until(lambda: (c.usage_snapshot() or {}).get('used') == 1000)
                    if conflict:
                        self.assertEqual(c.config_snapshot(), {})
                        with self.assertRaises(acp.PromptBlocked) as blocked:
                            c.steer_native('inject-not-allowed', timeout=2)
                        self.assertEqual(blocked.exception.stop, 'lane_blocked')
                        self.assertFalse(steering.exists())
                        c.cancel_current()
                    else:
                        self.assertEqual(c.steer_native('inject-wrong-scope', timeout=2, scope='wrong'),
                                         {'outcome': 'promptRequired'})
                        calls = []
                        def reserve(config, usage):
                            calls.append((c.lock.locked(), config['effort'], usage['used']))
                            raise acp.PromptBlocked('context_blocked', 'test dispatch veto')
                        with self.assertRaises(acp.PromptBlocked) as blocked:
                            c.steer_native('inject-vetoed', timeout=2, scope=scope, dispatch_check=reserve)
                        self.assertEqual(blocked.exception.stop, 'context_blocked')
                        self.assertEqual(calls, [(True, 'high', 1000)])
                        self.assertFalse(steering.exists())
                        self.assertEqual(c.steer_native('inject-finish', timeout=2, scope=scope)['outcome'],
                                         'injected')
                        self.assertEqual(steering.read_text().splitlines(), ['inject-finish'])
                    turn.join(3)
                    self.assertEqual([stop for stop, _ in result], ['cancelled' if conflict else 'end_turn'])
                finally:
                    c.close()
                    if turn:
                        turn.join(3)

    def test_stale_resume_and_close(self):
        start = self.start()
        self.send('before', True)
        active = self.send('long')['turn_id']
        self.until(lambda: (self.root / 'count').read_text() == '2')
        queued = self.send('queued')['turn_id']
        os.kill(start['daemon_pid'], signal.SIGKILL)
        self.until(lambda: self.call('status', 'task').get('stale'))
        self.assertEqual(self.call('list')[0]['status'], 'error')
        resumed = self.call('resume', 'task')
        self.assertEqual(resumed['sessionId'], start['sessionId'])
        for turn in (active, queued):
            result = self.call('wait', 'task', '--turn', turn, '--timeout', '1', check=False)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(json.loads(result.stdout)['stopReason'], 'interrupted')
        self.assertEqual(self.send('after', True)['text'], '3:after')
        self.assertIn('session_load', {e['type'] for e in self.rows('events.jsonl')})
        self.assertEqual(self.call('close', 'task')['status'], 'closed')
        self.assertFalse((self.path / 'control.sock').exists())
        # An orphan can remain a zombie under some container init processes.
        def exited():
            proc = Path(f"/proc/{resumed['daemon_pid']}/stat")
            try:
                return proc.read_text().rsplit(')', 1)[1].split()[0] == 'Z'
            except FileNotFoundError:
                return True
        self.until(exited)


class WorkerTests(unittest.TestCase):
    def test_category_thought_alias_conflict_requires_new_snapshot(self):
        from acp import ACPClient, PromptBlocked

        model, thought = acp_session.PI_ROLES['sol']
        other = 'low' if thought != 'low' else 'high'
        client = ACPClient('pi', {}, io.StringIO(), thought_level=thought)
        client.session_id = 's1'
        audit = dict(effective=model, model_verified=True, thought_option_id='effort',
                     thought_option_ids=['effort'], thought_level_effective=thought, thought_level_verified=True)
        client.session_model = audit
        session = Session(None, client, dict(role='sol', agent='pi', model_requested=model,
                          model_effective=model, model_verified=True, model_audit=audit,
                          thought_level_requested=thought, permission='deny', sessionId='s1'), io.StringIO())

        def update(kind, **data):
            client._handle_notification(dict(method='session/update', params=dict(sessionId='s1',
                                        update=dict(sessionUpdate=kind, **data))))

        def snapshot(effort, thinking, category=True):
            alias = dict(id='thinking', currentValue=thinking)
            if category:
                alias['category'] = 'thought_level'
            update('config_option_update', configOptions=[dict(id='model', currentValue=model),
                   dict(id='effort', currentValue=effort), alias])

        update('usage_update', used=1000, size=272000)
        snapshot(other, other)
        self.assertFalse(session.lane_status()['verified'])
        for _ in range(2):
            update('current_mode_update', currentModeId=thought)
            self.assertFalse(session.lane_status()['verified'])
            with self.assertRaises(PromptBlocked) as raised:
                session.reserve_dispatch('not sent', client.config_snapshot(), client.usage_snapshot())
            self.assertEqual(raised.exception.stop, 'lane_blocked')
        snapshot(thought, other, category=False)
        self.assertFalse(session.lane_status()['verified'])
        snapshot(thought, thought)
        self.assertTrue(session.lane_status()['verified'])
        self.assertEqual(session.reserve_dispatch('allowed', client.config_snapshot(), client.usage_snapshot())['seq'], 1)

    def test_lane_status_requires_explicit_thought_identity_and_agreeing_aliases(self):
        model, thought = acp_session.PI_ROLES['sol']
        audit = dict(effective=model, model_verified=True, thought_level_effective=thought,
                     thought_level_verified=True, thought_option_id='thought_level',
                     thought_option_ids=['thought_level'])
        state = dict(role='sol', agent='pi', model_requested=model, model_effective=model,
                     model_verified=True, thought_level_requested=thought, permission='deny', model_audit=audit)
        session = Session(None, Mock(permission='deny'), state, io.StringIO())
        config = dict(model=model, thought_level=thought)
        other = 'low' if thought != 'low' else 'high'
        self.assertIs(session.lane_status(config)['verified'], True)
        for label, identity, live in (
            ('missing', None, config),
            ('empty', '', config),
            ('invalid type', ['thought_level'], config),
            ('not a thought ID', 'unrelated', dict(config, unrelated=thought)),
            ('builtin conflict', 'thought_level', dict(config, effort=other)),
        ):
            with self.subTest(case=label):
                audit['thought_option_id'] = identity
                self.assertIs(session.lane_status(live)['verified'], False)
        audit.update(thought_option_id='thought_level', thought_option_ids=['thinking', 'thought_level'])
        self.assertIs(session.lane_status(dict(config, thinking=thought))['verified'], True)
        self.assertIs(session.lane_status(dict(config, thinking=other))['verified'], False)
        self.assertIs(session.lane_status(config)['verified'], False)
        self.assertIs(session.lane_status(None)['verified'], False)

    def test_terminal_persistence_failure_and_cleanup(self):
        client = Mock(reader_closed=False, close_ok=True)
        client.prompt_turn.return_value = ('end_turn', 'response')
        session = Session(None, client, dict(status='idle', timeout=10, turns_completed=0), io.StringIO())
        with patch('acp_session.atomic_state'), patch.object(session, 'finish', side_effect=OSError('disk full')):
            session.worker.start()
            session.action(dict(action='send', prompt='test'))
            session.worker.join(2)
            self.assertFalse(session.worker.is_alive())
            self.assertEqual(session.action(dict(action='status'))['status'], 'error')
            with self.assertRaisesRegex(ValueError, 'not accepting'):
                session.action(dict(action='send', prompt='another test'))
        with patch('acp_session.atomic_state', side_effect=OSError('disk full')):
            with self.assertRaisesRegex(ValueError, 'persistence failure'):
                session.shutdown()
        client.close.assert_called_once_with()


    def test_partial_transcript_recovery(self):
        stream = io.StringIO()
        stream.write(json.dumps(dict(role='user', turn_id='t1', text='hi')) + '\n')
        stream.write('{"role":"assistant","turn_id":"t1","tex')
        self.assertEqual(acp_session.recover_transcript(stream), 1)
        rows = [json.loads(line) for line in stream.getvalue().splitlines()]
        self.assertEqual(rows[-1]['stopReason'], 'interrupted')

    def test_broken_transcript_not_appended(self):
        session = Session(None, Mock(), dict(status='idle', timeout=10, turns_completed=0), io.StringIO())
        with patch('acp_session.dump_line', side_effect=OSError('partial')):
            with self.assertRaises(OSError):
                session.record(dict(role='user', turn_id='t1'))
        with self.assertRaisesRegex(OSError, 'partial write'):
            session.record(dict(role='assistant', turn_id='t1'))


if __name__ == '__main__':
    unittest.main()
