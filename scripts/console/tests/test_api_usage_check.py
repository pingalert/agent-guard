import contextlib
import io
import json
from pathlib import Path
import unittest

import yaml

from scripts.console.api_usage_check import load_gaps, main, problems

DATA = Path(__file__).parent / 'testdata'
OPENAPI = yaml.safe_load((DATA / 'spec.yaml').read_text())
BAD = json.loads((DATA / 'usage_bad.json').read_text())
MISSING = 'read: GET /things/1 is not in the spec'
FIELD = 'read: GET /things/{id} has no field items.secret'


class UsageCheck(unittest.TestCase):
    def check(self, usage):
        return problems(OPENAPI, usage, load_gaps((DATA / 'route-gaps.txt').read_text()))

    def test_ok_for_existing_operation_and_fields(self):
        self.assertEqual(self.check(json.loads((DATA / 'usage_ok.json').read_text())), [])

    def test_fails_for_missing_path(self):
        self.assertEqual(self.check([BAD[0]]), [MISSING])

    def test_fails_for_missing_field_through_ref_and_allof(self):
        self.assertEqual(self.check([BAD[1]]), [FIELD])

    def test_auth_route_from_gaps_file_passes(self):
        self.assertEqual(self.check([dict(id='auth', method='GET', path='/auth/session', fields=['role'])]), [])

    def test_gaps_row_must_match_method_and_binary(self):
        rows = [('POST', '/auth/session'), ('GET', '/tool'), ('GET', '/old')]
        self.assertEqual(self.check([dict(id='x', method=m, path=p, fields=[]) for m, p in rows]), [
            'x: POST /auth/session is not in the spec', 'x: GET /tool is not in the spec',
            'x: GET /old is not in the spec',
        ])

    def test_cli_exits_1_and_prints_one_line_per_problem(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = main(['--spec', str(DATA / 'spec.yaml'), '--usage', str(DATA / 'usage_bad.json')])
        self.assertEqual(out.getvalue().splitlines(), [MISSING, FIELD,
            'remove: DELETE /things/{id} has no 2xx JSON response', 'usage.json entry 4 is malformed'])
        self.assertEqual(code, 1)

    def test_real_spec_and_real_usage_pass(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = main([])
        self.assertEqual(out.getvalue().splitlines(), [])
        self.assertEqual(code, 0)
