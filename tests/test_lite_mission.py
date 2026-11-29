import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import lite_mission as lite

OLD = "def f():\n    logger.info('old')\n    return 7\n"
NEW = "def f():\n    logger.info('safe')\n    return 7\n"


class LiteTests(unittest.TestCase):
    def test_semantics_and_injection(self):
        lite.validate(OLD, NEW)
        for bad in [NEW.replace('return 7', 'return 8'), NEW + 'import os\n',
                    NEW.replace("'safe'", 'input()'), NEW.replace("'safe'", "'safe', secret")]:
            with self.assertRaises(ValueError):
                lite.validate(OLD, bad)

    def test_json_contract(self):
        for bad in ['{"replacement":"a","replacement":"b"}', 'prose {}', '```python\nx\n```']:
            with self.assertRaises(ValueError):
                lite.artifact_json(bad)
        self.assertTrue(lite.artifact_json('```json\n{"replacement":"x"}\n```')[1])

    def test_endpoint(self):
        for url in ['https://127.0.0.1', 'http://example.com', 'http://127.0.0.1/x',
                    'http://user@127.0.0.1', 'http://127.0.0.1?remote=yes']:
            with self.assertRaises(ValueError):
                lite.Ollama(url)

    def test_scope_and_scanner(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ['../x', '/x', '.env', 'C:/x', 'a\\b']:
                with self.assertRaises((ValueError, FileNotFoundError)):
                    lite.safe_file(root, name)
        lite.scan('module.py', b"message = 'Results:\\n'\n")
        with self.assertRaises(ValueError):
            lite.scan('module.py', b"message = 'C:\\Users\\synthetic'\n")

    def test_continuation_composition_and_resume(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            consumer = root / 'consumer'
            consumer.mkdir()
            (consumer / 'module.py').write_bytes(OLD.encode())
            mission = root / 'mission.json'
            mission.write_text(json.dumps({'consumer_root': str(consumer), 'approved_paths': ['module.py'],
                'local_inference': False, 'tasks': [
                    {'id': 'bad', 'path': 'module.py', 'function': 'f', 'route': 'local_model', 'requirement': 'fix'},
                    {'id': 'good', 'path': 'module.py', 'function': 'f', 'route': 'deterministic', 'replacement': NEW},
                    {'id': 'duplicate', 'path': 'module.py', 'function': 'f', 'route': 'deterministic', 'replacement': NEW}]}))
            with patch.object(lite, 'STORE', root / 'runs'):
                result = lite.run(mission, 'test')
                self.assertEqual([t['static'] for t in result['tasks']], ['blocked', 'pass', 'already_satisfied'])
                self.assertEqual(result['calls'], [])
                self.assertTrue(result['original_checkout_unchanged'])
                self.assertEqual(lite.resume('test'), result)
                (consumer / 'module.py').write_text(NEW)
                with self.assertRaisesRegex(ValueError, 'source_changed'):
                    lite.resume('test')

    def test_transport_no_redirect(self):
        from unittest.mock import MagicMock
        connection = MagicMock()
        connection.getresponse.return_value.status = 302
        connection.getresponse.return_value.read.return_value = b'{}'
        with patch.object(lite.http.client, 'HTTPConnection', return_value=connection):
            with self.assertRaises(ValueError):
                lite.Ollama().request('GET', '/api/tags')
        self.assertEqual(connection.request.call_count, 1)

    def model_run(self, responses, tasks=None):
        class Client:
            identity = {'digest': 'synthetic'}
            def generate(self, prompt, timeout):
                result = responses.pop(0)
                if isinstance(result, Exception):
                    raise result
                return result
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        consumer = root / 'consumer'
        consumer.mkdir()
        (consumer / 'module.py').write_bytes(OLD.encode())
        (root / 'closed-v3.json').write_bytes(b'{"state":"quarantined"}')
        mission = root / 'mission.json'
        task = {'id': 'fresh', 'path': 'module.py', 'function': 'f', 'route': 'local_model', 'requirement': 'safe logs'}
        mission.write_text(json.dumps({'consumer_root': str(consumer), 'approved_paths': ['module.py'],
                                      'local_inference': True, 'tasks': tasks or [task]}))
        with patch.object(lite, 'STORE', root / 'runs'):
            result = lite.run(mission, 'mock', Client())
        self.assertEqual((root / 'closed-v3.json').read_bytes(), b'{"state":"quarantined"}')
        return result

    def response(self, content=NEW, **values):
        return dict({'model': lite.MODEL, 'done': True, 'done_reason': 'stop',
                     'message': {'content': content}, 'prompt_eval_count': 20, 'eval_count': 10}, **values)

    def test_mock_developer_success_v3_independent(self):
        result = self.model_run([self.response()])
        self.assertEqual(result['tasks'][0]['static'], 'pass')
        self.assertFalse(result['calls'][0]['think'])
        self.assertEqual(result['cloud_calls'], 0)
        self.assertEqual(result['execution'], 'pending')

    def test_generation_limit_rejected_and_counted(self):
        response = self.response()
        response['done_reason'] = 'length'
        result = self.model_run([response])
        self.assertEqual(result['tasks'][0]['reason'], 'generation_limit')
        self.assertEqual(result['calls'][0]['generated_tokens'], 10)

    def test_bounded_repair(self):
        result = self.model_run([self.response('```python\n' + NEW + '```'), self.response()])
        self.assertEqual(result['tasks'][0]['static'], 'pass')
        self.assertEqual(result['tasks'][0]['attempts'], 2)
        self.assertNotEqual(result['calls'][0]['prompt_sha256'], result['calls'][1]['prompt_sha256'])

    def test_repair_exhausted(self):
        result = self.model_run([self.response('bad'), self.response('bad')])
        self.assertEqual(result['tasks'][0]['static'], 'blocked')
        self.assertEqual(len(result['calls']), 2)

    def test_unavailable_continues_deterministic(self):
        tasks = [{'id': 'down', 'path': 'module.py', 'function': 'f', 'route': 'local_model', 'requirement': 'safe'},
                 {'id': 'safe', 'path': 'module.py', 'function': 'f', 'route': 'deterministic', 'replacement': NEW}]
        result = self.model_run([ConnectionRefusedError()], tasks)
        self.assertEqual(result['tasks'][1]['static'], 'pass')
        self.assertIsNone(result['calls'][0]['generated_tokens'])

    def test_failed_dependency_blocks(self):
        tasks = [{'id': 'bad', 'path': 'module.py', 'function': 'missing', 'route': 'deterministic', 'replacement': NEW},
                 {'id': 'dependent', 'path': 'module.py', 'function': 'f', 'route': 'local_model',
                  'requirement': 'safe', 'depends_on': ['bad']}]
        result = self.model_run([], tasks)
        self.assertEqual(result['tasks'][1]['reason'], 'dependency_blocked')
        self.assertEqual(result['calls'], [])

    def test_oversize_context_not_dispatched(self):
        task = {'id': 'large', 'path': 'module.py', 'function': 'f', 'route': 'local_model', 'requirement': 'x' * 15000}
        result = self.model_run([], [task])
        self.assertEqual(result['tasks'][0]['reason'], 'context_too_large')
        self.assertEqual(result['calls'], [])

    def test_local_transport_body_and_model_admission(self):
        client = lite.Ollama()
        with patch.object(client, 'request', side_effect=[{'version': 'synthetic'},
                {'models': [{'name': lite.MODEL, 'digest': 'synthetic'}]}, self.response()]) as request:
            client.generate('synthetic input', 30)
        body = request.call_args.args[2]
        self.assertFalse(body['think'])
        self.assertFalse(body['stream'])
        self.assertNotIn('tools', body)
        self.assertNotIn('keep_alive', body)
        with patch.object(lite.Ollama, 'request', side_effect=[{}, {'models': []}]):
            with self.assertRaisesRegex(ValueError, 'local_model_unavailable'):
                lite.Ollama().generate('synthetic', 30)

    def test_ambiguous_function(self):
        with self.assertRaisesRegex(ValueError, 'context_ambiguous'):
            lite.region(OLD + OLD, 'f')

    def test_removed_exception_binding_reference(self):
        old = 'def f():\n    try:\n        call()\n    except Exception as err:\n        logger.error(str(err))\n        return err\n'
        new = old.replace(' as err', '').replace('logger.error(str(err))', "logger.error('safe')")
        with self.assertRaises(ValueError):
            lite.validate(old, new)


if __name__ == '__main__':
    unittest.main()
