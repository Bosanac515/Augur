"""The report leads from services, not only nuclei findings."""
import unittest
from unittest import mock

from ctfrecon import report


class TestChecklist(unittest.TestCase):
    def test_services_with_no_findings_still_calls_the_llm(self):
        router = mock.Mock()
        router.generate_report.return_value = ("## Top Leads\n- SMB on 445 (service: 445/microsoft-ds)", "groq")
        services = [{"port": 445, "protocol": "tcp", "service_name": "microsoft-ds"}]
        md, provider = report.generate_checklist_report(router, "checklist", "Box", "10.0.0.5", services, [])
        router.generate_report.assert_called_once()
        self.assertIn("Top Leads", md)
        self.assertEqual(provider, "groq")
        # the services are in the evidence the model gets
        self.assertIn("445", router.generate_report.call_args.args[1])

    def test_nothing_found_short_circuits_without_calling_the_llm(self):
        router = mock.Mock()
        md, provider = report.generate_checklist_report(router, "checklist", "Box", "10.0.0.5", [], [])
        router.generate_report.assert_not_called()
        self.assertEqual(provider, "none (nothing found)")
        self.assertIn("No open services", md)

    def test_top_lead_extraction_bounded_to_the_leads_section(self):
        md = ("## Top Leads\n- uses tid-a here\n\n## Services & Findings\n- tid-b lower down\n")
        findings = [{"template_id": "tid-a"}, {"template_id": "tid-b"}]
        self.assertEqual(report.extract_top_lead_template_ids(md, findings), ["tid-a"])


if __name__ == "__main__":
    unittest.main()
