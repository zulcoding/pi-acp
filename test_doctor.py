"""Offline checks for the read-only pi_subagent doctor command."""
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import acp
import pi_subagent as cli


class DoctorTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        self.adapter = self.root / 'node_modules' / '.bin' / 'pi-acp'
        self.adapter.parent.mkdir(parents=True)
        self.installed = self.root / 'node_modules' / 'pi-acp' / 'package.json'
        self.installed.parent.mkdir()
        self.registry = self.root / 'agents.json'
        self.session_root = self.root / 'state' / 'pi-acp' / 'sessions'
        self.env = dict(PATH=str(self.bin), HOME=str(self.root), ACP_SESSION_DIR=str(self.session_root))
        for path in (self.bin / 'node', self.bin / 'pi', self.adapter):
            self.executable(path)
        self.write_registry(self.registry, ['pi-acp'])
        self.write_json(self.root / 'package.json', {'dependencies': {'pi-acp': '0.0.36'}})
        self.write_json(self.installed, {'version': '0.0.36'})
        stack.enter_context(patch.dict(os.environ, self.env, clear=True))
        stack.enter_context(patch.object(cli, 'ACP', self.root / 'acp_session.py'))
        stack.enter_context(patch.object(cli, 'ROLES', {
            'sol': {'model': 'test/sol', 'thought': 'high'},
            'astra': {'model': 'test/astra', 'thought': 'max'},
        }))
        stack.enter_context(patch.object(sys, 'argv', ['pi_subagent.py', 'doctor']))

    @staticmethod
    def write_json(path, data):
        path.write_text(json.dumps(data), encoding='utf-8')

    def write_registry(self, path, command, **extra):
        self.write_json(path, {'agents': {'pi': {'command': command, **extra}}})

    @staticmethod
    def executable(path, script='exit 77'):
        path.write_text(f'#!/bin/sh\n{script}\n', encoding='utf-8')
        path.chmod(0o700)

    def run_doctor(self, expected_exit=0, node_output='v22.0.0\n', node_exit=0, node_error=None,
                   node_dir=None, expect_probe=True):
        node_dir = self.bin if node_dir is None else node_dir
        node_cmd = [str(node_dir / 'node'), '--version']
        probe = subprocess.CompletedProcess(node_cmd, node_exit, node_output, 'not for output')
        stdout, stderr = io.StringIO(), io.StringIO()
        with (patch.object(cli.subprocess, 'run', return_value=probe, side_effect=node_error) as run,
              contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr)):
            self.assertEqual(cli.main(), expected_exit)
        if expect_probe:
            run.assert_called_once()
            self.assertEqual(run.call_args.args, (node_cmd,))
            self.assertGreater(run.call_args.kwargs['timeout'], 0)
            self.assertEqual(run.call_args.kwargs['env'], {'PATH': str(node_dir)})
        else:
            run.assert_not_called()
        self.assertEqual(stderr.getvalue(), '')
        result = json.loads(stdout.getvalue())
        self.assertEqual(set(result), {'ok', 'checks'})
        self.assertIs(result['ok'], expected_exit == 0)
        self.assertIsInstance(result['checks'], list)
        for row in result['checks']:
            self.assertIn(set(row), ({'name', 'status', 'detail'}, {'name', 'status', 'detail', 'remediation'}))
            self.assertIn(row['status'], ('pass', 'warn', 'fail'))
            self.assertTrue(all(isinstance(value, str) and value for value in row.values()))
        self.assertEqual([row['name'] for row in result['checks']], [
            'python', 'node', 'pi', 'agents_registry', 'adapter', 'adapter_version', 'session_dir', 'lane_config',
        ])
        return {row['name']: row for row in result['checks']}

    def test_repo_local_adapter_warns_until_on_effective_path(self):
        checks = self.run_doctor()
        self.assertTrue(all(row['status'] == 'pass' for name, row in checks.items()
                            if name != 'adapter'))
        self.assertEqual(checks['adapter']['status'], 'warn')
        self.assertEqual(checks['adapter']['detail'], str(self.adapter))
        self.assertIn('node_modules/.bin', checks['adapter']['remediation'])
        self.assertFalse((self.root / 'state').exists())

    def test_missing_pi_is_a_failure_with_install_remediation(self):
        (self.bin / 'pi').unlink()
        pi = self.run_doctor(expected_exit=1)['pi']
        self.assertEqual(pi['status'], 'fail')
        self.assertIn('npm install -g @earendil-works/pi-coding-agent', pi['remediation'])

    def test_missing_or_nonexecutable_adapter_fails(self):
        self.adapter.chmod(0o600)
        for case in ('nonexecutable', 'missing'):
            with self.subTest(case=case):
                if case == 'missing':
                    self.adapter.unlink()
                adapter = self.run_doctor(expected_exit=1)['adapter']
                self.assertEqual(adapter['status'], 'fail')
                self.assertIn('npm install', adapter['remediation'])
                self.assertIn('ACP_AGENTS_JSON', adapter['remediation'])

    def test_path_adapter_takes_precedence_and_unverified_version_only_warns(self):
        adapter_on_path = self.bin / 'pi-acp'
        self.executable(adapter_on_path)
        self.installed.unlink()
        checks = self.run_doctor()
        self.assertEqual(checks['adapter']['detail'], str(adapter_on_path))
        self.assertNotIn('remediation', checks['adapter'])
        self.assertEqual(checks['adapter_version']['status'], 'warn')

    def test_literal_path_from_override_registry(self):
        override = self.root / 'custom.json'
        self.write_registry(override, [str(self.adapter), '--arg'])
        self.registry.unlink()
        os.environ['ACP_AGENTS_JSON'] = str(override)
        checks = self.run_doctor()
        self.assertEqual(checks['agents_registry']['status'], 'pass')
        self.assertEqual(checks['adapter']['detail'], str(self.adapter))
        self.assertNotIn('remediation', checks['adapter'])

    def test_version_mismatch_warns_and_exits_zero(self):
        self.write_json(self.installed, {'version': '0.0.35'})
        self.assertEqual(self.run_doctor()['adapter_version']['status'], 'warn')

    def test_invalid_registry_fails_without_using_default(self):
        override = self.root / 'custom.json'
        os.environ['ACP_AGENTS_JSON'] = str(override)
        for content in (None, 'not json', '{}', '{"agents":{"pi":{"command":[]}}}',
                        '{"agents":{"pi":{"command":["pi-acp",42]}}}'):
            with self.subTest(content=content):
                if content is not None:
                    override.write_text(content, encoding='utf-8')
                checks = self.run_doctor(expected_exit=1, expect_probe=False)
                self.assertEqual(checks['agents_registry']['status'], 'fail')
                self.assertIn('ACP_AGENTS_JSON', checks['agents_registry']['remediation'])
                self.assertEqual(checks['adapter']['status'], 'fail')

    def test_session_dir_accepts_private_and_private_setgid_modes(self):
        self.session_root.mkdir(parents=True)
        for mode in (0o700, 0o2700):
            with self.subTest(mode=oct(mode)):
                self.session_root.chmod(mode)
                self.assertEqual(self.run_doctor()['session_dir']['status'], 'pass')
                self.assertEqual(stat.S_IMODE(self.session_root.stat().st_mode), mode)

    def test_bad_session_permissions_fail_without_chmod(self):
        self.session_root.mkdir(parents=True)
        self.session_root.chmod(0o755)
        check = self.run_doctor(expected_exit=1)['session_dir']
        self.assertEqual(check['status'], 'fail')
        self.assertIn('chmod', check['remediation'])
        self.assertEqual(stat.S_IMODE(self.session_root.stat().st_mode), 0o755)

    def test_existing_session_root_symlink_fails(self):
        private = self.root / 'private'
        private.mkdir(mode=0o700)
        self.session_root.parent.mkdir(parents=True)
        self.session_root.symlink_to(private, target_is_directory=True)
        self.assertEqual(self.run_doctor(expected_exit=1)['session_dir']['status'], 'fail')

    def test_absent_session_dir_requires_writable_searchable_ancestor(self):
        access = os.access
        with patch.object(cli.os, 'access', side_effect=lambda path, mode: path != self.root and access(path, mode)):
            self.assertEqual(self.run_doctor(expected_exit=1)['session_dir']['status'], 'fail')
        self.assertFalse(self.session_root.parent.exists())

    def test_adapter_command_env_var_expands_like_runtime(self):
        os.environ['ACP_ADAPTER_DIR'] = str(self.bin)
        self.executable(self.bin / 'pi-acp')
        self.write_registry(self.registry, ['$ACP_ADAPTER_DIR/pi-acp'])
        adapter = self.run_doctor()['adapter']
        self.assertEqual(adapter['status'], 'pass')
        self.assertEqual(adapter['detail'], str(self.bin / 'pi-acp'))

    def test_registry_path_override_excluding_adapter_fails(self):
        self.executable(self.bin / 'pi-acp')  # on parent PATH
        self.adapter.unlink()  # no repo-local fallback
        self.write_registry(self.registry, ['pi-acp'], env={'PATH': '/nonexistent-doctor-dir'})
        checks = self.run_doctor(expected_exit=1, expect_probe=False)
        self.assertEqual(checks['adapter']['status'], 'fail')
        self.assertEqual(checks['node']['status'], 'fail')
        self.assertIn('effective PATH', checks['node']['detail'])

    def test_registry_path_override_including_adapter_passes(self):
        custom = self.root / 'custom-bin'
        custom.mkdir()
        self.executable(custom / 'pi-acp')
        self.executable(custom / 'pi')  # Pi resolves on the same effective PATH
        self.executable(custom / 'node')
        (self.bin / 'node').unlink()
        self.adapter.unlink()
        self.write_registry(self.registry, ['pi-acp'], env={'PATH': '$DOCTOR_CUSTOM_BIN'})
        os.environ['DOCTOR_CUSTOM_BIN'] = str(custom)
        checks = self.run_doctor(node_dir=custom)
        self.assertEqual(checks['adapter']['status'], 'pass')
        self.assertEqual(checks['adapter']['detail'], str(custom / 'pi-acp'))
        self.assertEqual(checks['node']['status'], 'pass')

    def test_pi_only_on_registry_path_passes_with_resolved_detail(self):
        (self.bin / 'pi').unlink()  # absent from parent PATH
        custom = self.root / 'custom-bin'
        custom.mkdir()
        self.executable(custom / 'pi')
        self.executable(custom / 'node')
        self.write_registry(self.registry, ['pi-acp'], env={'PATH': '$DOCTOR_CUSTOM_BIN'})
        os.environ['DOCTOR_CUSTOM_BIN'] = str(custom)
        pi = self.run_doctor(node_dir=custom)['pi']
        self.assertEqual(pi['status'], 'pass')
        self.assertEqual(pi['detail'], str(custom / 'pi'))

    def test_pi_only_on_parent_path_fails_when_registry_path_excludes_it(self):
        # bin/pi exists on parent PATH, but the adapter child would not see it.
        self.write_registry(self.registry, ['pi-acp'], env={'PATH': '/nonexistent-doctor-dir'})
        pi = self.run_doctor(expected_exit=1, expect_probe=False)['pi']
        self.assertEqual(pi['status'], 'fail')
        self.assertIn('effective PATH', pi['detail'])
        self.assertIn('effective PATH', pi['remediation'])

    def test_pi_not_passed_from_parent_path_when_registry_invalid(self):
        self.registry.write_text('not json', encoding='utf-8')
        pi = self.run_doctor(expected_exit=1, expect_probe=False)['pi']
        self.assertEqual(pi['status'], 'fail')
        self.assertIn('Cannot verify Pi', pi['detail'])

    def test_pi_path_with_known_credential_is_withheld(self):
        os.environ['PROVIDER_TOKEN'] = 'private-pi-name'
        custom = self.root / 'private-pi-name'
        custom.mkdir()
        self.executable(custom / 'pi')
        self.executable(custom / 'node')
        self.write_registry(self.registry, ['pi-acp'], env={'PATH': str(custom)})
        pi = self.run_doctor(node_dir=custom)['pi']
        self.assertEqual(pi['status'], 'pass')
        self.assertNotIn('private-pi-name', pi['detail'])
        self.assertIn('path withheld', pi['detail'])

    def test_client_info_name_and_package_version(self):
        self.write_json(self.root / 'package.json', {'name': 'pi-acp', 'version': '9.9.9'})
        with patch.object(acp, 'HERE', str(self.root)):
            self.assertEqual(acp.client_info(), {'name': 'pi-acp', 'version': '9.9.9'})

    def test_client_info_version_fallback(self):
        with patch.object(acp, 'HERE', str(self.root)):
            for content in (None, 'not json', '{"version": 42}', '{"version": "  "}'):
                with self.subTest(content=content):
                    package = self.root / 'package.json'
                    if content is None:
                        package.unlink(missing_ok=True)
                    else:
                        package.write_text(content, encoding='utf-8')
                    self.assertEqual(acp.client_info(), {'name': 'pi-acp', 'version': '0.1.0'})

    def test_unqualified_default_models_warn_but_exit_zero(self):
        cli.ROLES['sol']['model'] = 'gpt-6.2-sol'
        cli.ROLES['astra']['model'] = 'gpt-6.3-astra'
        lanes = self.run_doctor(expected_exit=0)['lane_config']
        self.assertEqual(lanes['status'], 'warn')
        self.assertIn('PI_ACP_SOL_MODEL', lanes['detail'])
        self.assertIn('PI_ACP_ASTRA_MODEL', lanes['detail'])
        self.assertIn('provider/model', lanes['remediation'])
        self.assertNotIn('gpt-6.2-sol', lanes['detail'])

    def test_invalid_thought_and_empty_model_fail(self):
        cli.ROLES['sol']['model'] = ' '
        cli.ROLES['astra']['thought'] = 'not-a-thought-level'
        lanes = self.run_doctor(expected_exit=1)['lane_config']
        self.assertEqual(lanes['status'], 'fail')
        self.assertIn('PI_ACP_SOL_MODEL', lanes['detail'])
        self.assertIn('PI_ACP_ASTRA_THOUGHT', lanes['detail'])
        self.assertNotIn('not-a-thought-level', lanes['detail'])

    def test_empty_or_trimmed_models_fail(self):
        # Spawn compares the raw pin against the adapter's report.
        for model in ('', ' \t', ' secret-model', 'secret-model ', ' secret-provider/model',
                      'provider/secret-model ', '/secret-model', ' /secret-model',
                      'secret-provider /model', 'secret-provider/', 'secret-provider/  ',
                      'provider/ secret-model', 'provider/\ufeffsecret-model', 'a/ /b', 'a / /b',
                      ' secret-provider/org/model', 'secret-provider/org/model '):
            with self.subTest(model=model):
                cli.ROLES['sol']['model'] = model
                lanes = self.run_doctor(expected_exit=1)['lane_config']
                self.assertEqual(lanes['status'], 'fail')
                self.assertIn('PI_ACP_SOL_MODEL', lanes['detail'])
                self.assertNotIn('secret', json.dumps(lanes))

    def test_qualified_models_pass_if_any_boundary_is_valid(self):
        for model in ('provider/org/model', 'fixture/alias with space', 'fixture//org/model',
                      'fixture/org/model/', 'my provider/model', 'fixture/\u0085edge\u0085',
                      'fixture /nested/model', 'a/ b/c', 'a/b /c', '/a/b', 'a//b'):
            with self.subTest(model=model):
                cli.ROLES['sol']['model'] = model
                lanes = self.run_doctor()['lane_config']
                self.assertEqual(lanes['status'], 'pass')
                self.assertNotIn(model, lanes['detail'])

    def test_python_below_minimum_fails(self):
        with patch.object(sys, 'version_info', (3, 9, 18)):
            self.assertEqual(self.run_doctor(expected_exit=1)['python']['status'], 'fail')

    def test_node_below_minimum_fails_but_unparsable_output_warns(self):
        self.assertEqual(self.run_doctor(expected_exit=1, node_output='v21.7.3')['node']['status'], 'fail')
        node = self.run_doctor(node_output='unexpected credential-shaped output')['node']
        self.assertEqual(node['status'], 'warn')
        self.assertNotIn('unexpected', node['detail'])

    def test_node_lookup_and_probe_failures(self):
        for error in (None, OSError('private executable path'), subprocess.TimeoutExpired('node', 5)):
            with self.subTest(error=error):
                node = self.run_doctor(expected_exit=1, node_exit=2, node_error=error)['node']
                self.assertEqual(node['status'], 'fail')
                self.assertIn('Install Node.js', node['remediation'])
        (self.bin / 'node').unlink()
        self.assertEqual(self.run_doctor(expected_exit=1, expect_probe=False)['node']['status'], 'fail')

    def test_adapter_path_with_known_credential_is_withheld(self):
        os.environ['PROVIDER_TOKEN'] = 'private-adapter-name'
        secret_path = self.bin / 'private-adapter-name'
        self.executable(secret_path)
        self.write_registry(self.registry, [str(secret_path)])
        adapter = self.run_doctor()['adapter']
        self.assertEqual(adapter['status'], 'pass')
        self.assertNotIn('private-adapter-name', adapter['detail'])

    def test_cli_does_not_create_files_launch_pi_or_run_registry_hooks(self):
        source = Path(cli.__file__).resolve().parent
        for name in ('pi_subagent.py', 'acp_session.py', 'acp.py', 'lane_policy.py'):
            shutil.copyfile(source / name, self.root / name)
        self.executable(self.bin / 'node',
                        '[ "$#" -eq 1 ] && [ "$1" = --version ] && [ -z "${PROVIDER_TOKEN+x}" ] || exit 78\n'
                        'printf "v22.1.0\\n"')
        self.executable(self.bin / 'pi', '>pi-probe')
        self.executable(self.adapter, '>adapter-probe')
        hook = self.root / 'hook.py'
        hook.write_text('open("hook-ran", "w").close()\n', encoding='utf-8')
        self.write_registry(self.registry, ['pi-acp', 'private-command-arg'],
                            surrogate_env='PROVIDER_TOKEN', surrogate_script=str(hook),
                            env={'PROVIDER_TOKEN': 'private-registry-value'})
        env = dict(self.env, PROVIDER_TOKEN='private-env-value',
                   PI_ACP_ASTRA_THOUGHT='private-invalid-thought')
        before = set(self.root.rglob('*'))
        args = [sys.executable, str(self.root / 'pi_subagent.py'), 'doctor']
        proc = subprocess.run(args, env=env, cwd=self.root, capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(proc.stderr, '')
        self.assertIs(json.loads(proc.stdout)['ok'], False)
        self.assertNotIn('private-', proc.stdout)
        env['PI_ACP_ASTRA_THOUGHT'] = 'max'
        proc = subprocess.run(args, env=env, cwd=self.root, capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, '')
        self.assertIs(json.loads(proc.stdout)['ok'], True)
        self.assertNotIn('private-', proc.stdout)
        self.assertEqual(set(self.root.rglob('*')), before)


if __name__ == '__main__':
    unittest.main()
