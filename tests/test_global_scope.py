"""Regressions for global-scope CFG and call-site coverage."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from enforcement.callsite_manifest import collect_manifest
from enforcement.cfg_adapter import adapt_cfg
from enforcement.syscall_resolver import annotate_dfa

ROOT = Path(__file__).resolve().parents[1]


class TestGlobalScope(unittest.TestCase):
    def test_global_calls_are_assigned_to_global_policy(self):
        # The top-level print and function-body print must not be conflated.
        src = '''function f() { print("inside"); }\nprint("outside");\nf();\n'''
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            js = tmp / 'fixture.js'
            js.write_text(src, encoding='utf-8')
            subprocess.run(['node', str(ROOT / 'source_to_apis' / 'ast.js'), str(js)],
                           cwd=tmp, check=True, capture_output=True, text=True)
            subprocess.run(['node', str(ROOT / 'source_to_apis' / 'cfg.js'), str(tmp / 'ast.json')],
                           cwd=tmp, check=True, capture_output=True, text=True)
            ast = json.loads((tmp / 'ast.json').read_text())
            policies = tmp / 'policies'
            for cfg_file, dirname in [('cfg.json', '__global__'), ('f.json', 'f')]:
                cfg = json.loads((tmp / cfg_file).read_text())
                adapted = adapt_cfg(cfg, 'global' if cfg_file == 'cfg.json' else 'f')
                policy = annotate_dfa(adapted, {}, {})
                dest = policies / dirname
                dest.mkdir(parents=True)
                (dest / 'policy.json').write_text(json.dumps(policy))
            manifest = collect_manifest(policies, str(js), ast)
            self.assertEqual(len(manifest['functions']), 2)
            self.assertEqual({f['function_name'] for f in manifest['functions']}, {'__global__', 'f'})
            global_id = next(f['function_id'] for f in manifest['functions'] if f['function_name'] == '__global__')
            global_calls = [c for c in manifest['callsites'] if c['function_id'] == global_id]
            self.assertEqual({c['api_candidate'] for c in global_calls}, {'print', 'f'})
            self.assertTrue(all(c['exact_call_expression_location'] for c in global_calls))
            function_calls = [c for c in manifest['callsites'] if c['function_id'] != global_id]
            self.assertEqual([c['api_candidate'] for c in function_calls], ['print'])
            self.assertEqual(len(set(c['state_id'] for c in manifest['states'])), len(manifest['states']))


if __name__ == '__main__':
    unittest.main()
