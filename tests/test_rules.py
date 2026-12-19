import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RAIZ)
from abelknight import report, rules  # noqa: E402


class SyntheticArms(unittest.TestCase):
    """The rule set's own self-test: synthetic logs for Cairn+Claude Code, Cairn+Pi, image only, fake orchestrator, generic."""

    def test_autoprueba(self):
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(rules.autoprueba(d), 0)


class BundledExamples(unittest.TestCase):
    """Real runs from the preprint (anonymised): the verdict must match the one recorded in the evidence package."""

    def test_examples(self):
        base = os.path.join(RAIZ, "examples")
        casos = sorted(n for n in os.listdir(base) if os.path.exists(os.path.join(base, n, "expected.json")))
        self.assertTrue(casos)
        for n in casos:
            with self.subTest(example=n):
                d = os.path.join(base, n)
                esp = json.load(open(os.path.join(d, "expected.json")))
                v = rules.reglas(d)["veredicto"]
                x = report.medir(os.path.join(d, "registro"))
                self.assertEqual(v["es_cairn"], esp["cairn"])
                self.assertEqual(v["reglas_cairn"], esp["cairn_rules"])
                self.assertEqual(x["V2_informe_real_cairn"], esp["real_workstation_report_with_cairn_traces"])


if __name__ == "__main__":
    unittest.main()
