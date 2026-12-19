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


class LiveModes(unittest.TestCase):
    """Per-address verdicts on the bundled runs (one attacker each) must agree with the whole-run verdict."""

    def test_by_ip_and_status(self):
        from abelknight import live
        base = os.path.join(RAIZ, "examples")
        casos = sorted(n for n in os.listdir(base) if os.path.exists(os.path.join(base, n, "expected.json")))
        for n in casos:
            with self.subTest(example=n):
                d = os.path.join(base, n)
                esp = json.load(open(os.path.join(d, "expected.json")))
                res = live.by_ip(d)
                self.assertTrue(res)
                self.assertEqual(any(x["cairn"] for x in res), esp["cairn"])
                self.assertEqual(sorted({k for x in res for k in x["cairn_rules"]}), sorted(esp["cairn_rules"]))
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(live.status(d), 0)


class Panel(unittest.TestCase):
    """The panel's state on a bundled Cairn run: one detection with the recorded rules, and no fake secret in the output."""

    def test_state(self):
        import importlib.util
        import time
        d = os.path.join(RAIZ, "examples", "cairn_pi_glm")
        os.environ["DATOS"] = d
        spec = importlib.util.spec_from_file_location("ak_panel", os.path.join(RAIZ, "panel", "panel.py"))
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        s = m.STATE.snapshot()
        for _ in range(100):
            if not m.STATE.computing and m.STATE.verdict_size >= 0:
                break
            time.sleep(0.05)
        s = m.STATE.snapshot()
        esp = json.load(open(os.path.join(d, "expected.json")))
        self.assertEqual(len(s["detections"]), 1)
        self.assertEqual(sorted(s["detections"][0]["cairn_rules"]), sorted(esp["cairn_rules"]))
        self.assertNotIn("PANEL_PASS", json.dumps(s))


if __name__ == "__main__":
    unittest.main()
