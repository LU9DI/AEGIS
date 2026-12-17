"""Guard: ready 403 patch must still match the live workflow text.

Reads files as text only. If the workflow was already fixed
(opt-in condition present), the patch is obsolete and this test
says so instead of passing silently.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "recovery-validation.yml"
PATCH = ROOT / "docs" / "recovery-workflow-403-fix.patch"
OLD = "        if: github.event_name != 'pull_request'"

class TestRecoveryWorkflowPatch(unittest.TestCase):
    def test_patch_matches_unfixed_workflow(self):
        workflow = WORKFLOW.read_text()
        if "publish_recovery_pr" in workflow:
            self.skipTest("workflow already fixed; delete patch+note")
        self.assertEqual(workflow.count(OLD), 4)
        patch = PATCH.read_text()
        self.assertEqual(patch.count("-" + OLD), 4)
        self.assertEqual(patch.count("inputs.publish_recovery_pr == true"), 4)
        for step in ("Prepare missing recovered source",
                     "Validate the completed checkout",
                     "Remove temporary extraction",
                     "Open PR for missing recovered source"):
            self.assertIn(step, workflow)
            self.assertIn(step, patch)
if __name__ == "__main__":
    unittest.main()
