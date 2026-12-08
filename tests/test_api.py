import unittest
from unittest.mock import patch

from fastapi import HTTPException
from neo4j.exceptions import ServiceUnavailable

from api import main as api


class FakeResult:
    def __init__(self, rows=None, single=None):
        self.rows = rows or []
        self.single_value = single

    def data(self):
        return self.rows

    def single(self):
        return self.single_value

    def consume(self):
        return self


class FakeSession:
    def __init__(self, results=(), error=None):
        self.results = list(results)
        self.error = error
        self.queries = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def run(self, query, **parameters):
        self.queries.append((query, parameters))
        if self.error:
            raise self.error
        return self.results.pop(0)


class FakeDriver:
    def __init__(self, results=(), error=None):
        self.fake_session = FakeSession(results, error)

    def session(self, database):
        return self.fake_session

    def verify_connectivity(self):
        if self.fake_session.error:
            raise self.fake_session.error


class ApiTests(unittest.TestCase):
    def test_health_success_response(self):
        driver = FakeDriver([FakeResult()])
        with patch.object(api, "driver", driver), patch.object(api, "NEO4J_PASSWORD", "test"):
            self.assertEqual(api.health(), {"status": "ok", "neo4j": "accessible"})
        self.assertEqual(driver.fake_session.queries[0][0], "RETURN 1")

    def test_apps_success_response(self):
        rows = [{"id": "app-1", "name": "Example app"}]
        driver = FakeDriver([FakeResult(rows=rows)])
        with patch.object(api, "driver", driver):
            self.assertEqual(api.list_apps(), {"apps": rows, "count": 1})

    def test_graph_statistics_success_response(self):
        counts = {
            "applications": 10,
            "components": 100,
            "vulnerabilities": 5,
            "depends_on": 250,
            "application_to_component": 150,
            "component_to_component": 100,
            "has_vuln": 50,
            "component_to_vulnerability": 50,
        }
        driver = FakeDriver([FakeResult(single=counts)])
        with patch.object(api, "driver", driver):
            response = api.graph_statistics()

        self.assertEqual(response["applications"], counts["applications"])
        self.assertEqual(response["components"], counts["components"])
        self.assertEqual(response["vulnerabilities"], counts["vulnerabilities"])
        self.assertEqual(
            response["relationships"],
            {
                "depends_on": {
                    "total": counts["depends_on"],
                    "application_to_component": counts["application_to_component"],
                    "component_to_component": counts["component_to_component"],
                },
                "has_vuln": {
                    "total": counts["has_vuln"],
                    "component_to_vulnerability": counts["component_to_vulnerability"],
                },
            },
        )
        self.assertIn("count(n)", driver.fake_session.queries[0][0])
        self.assertIn("(:Application)-[r:DEPENDS_ON]->(:Component)", driver.fake_session.queries[0][0])

    def test_vulnerabilities_success_response(self):
        rows = [{"cve_id": "CVE-2024-1234", "description": "Issue", "severity": "HIGH"}]
        driver = FakeDriver([FakeResult(rows=rows)])
        with patch.object(api, "driver", driver):
            self.assertEqual(api.list_vulnerabilities(), {"vulnerabilities": rows, "count": 1})

    def test_impact_count_is_independent_of_path_limit(self):
        paths = [
            {"app_id": f"app-{index}", "path": [f"app-{index}", "component"]}
            for index in range(50)
        ]
        driver = FakeDriver(
            [
                FakeResult(single={"severity": "HIGH", "impacted_apps_count": 57}),
                FakeResult(rows=paths),
            ]
        )

        with patch.object(api, "driver", driver):
            response = api.vulnerability_impact("CVE-2024-1234")

        self.assertEqual(response["impacted_apps_count"], 57)
        self.assertEqual(len(response["impacted_apps"]), 50)
        self.assertIn("count(DISTINCT a.id)", driver.fake_session.queries[0][0])
        self.assertNotIn("LIMIT 50", driver.fake_session.queries[0][0])
        self.assertIn("LIMIT 50", driver.fake_session.queries[1][0])

    def test_missing_cve_returns_404(self):
        driver = FakeDriver([FakeResult(single=None)])
        with patch.object(api, "driver", driver):
            with self.assertRaises(HTTPException) as raised:
                api.vulnerability_impact("CVE-2024-1234")
        self.assertEqual(raised.exception.status_code, 404)

    def test_invalid_identifiers_return_422(self):
        with patch.object(api, "driver", None):
            for call in (
                lambda: api.vulnerability_impact("   "),
                lambda: api.vulnerability_impact("x" * 256),
                lambda: api.dependency_paths("", "component"),
                lambda: api.dependency_paths("application", "x" * 256),
            ):
                with self.subTest(call=call), self.assertRaises(HTTPException) as raised:
                    call()
                self.assertEqual(raised.exception.status_code, 422)

    def test_paths_success_response(self):
        paths = [{"path": ["app-1", "component-1"]}]
        driver = FakeDriver(
            [
                FakeResult(single={"id": "app-1"}),
                FakeResult(single={"id": "component-1"}),
                FakeResult(rows=paths),
            ]
        )
        with patch.object(api, "driver", driver):
            response = api.dependency_paths("Example app", "component-1")
        self.assertEqual(
            response,
            {"app": "Example app", "lib": "component-1", "count": 1, "paths": paths},
        )

    def test_neo4j_unavailable_returns_503(self):
        driver = FakeDriver(error=ServiceUnavailable("database offline"))
        with patch.object(api, "driver", driver), self.assertLogs(api.logger, level="ERROR"):
            with self.assertRaises(HTTPException) as raised:
                api.list_apps()
        self.assertEqual(raised.exception.status_code, 503)
        self.assertEqual(raised.exception.detail, "Neo4j est indisponible.")

    def test_unexpected_error_is_generic_500_and_logged(self):
        driver = FakeDriver(error=RuntimeError("internal detail"))
        with patch.object(api, "driver", driver), self.assertLogs(api.logger, level="ERROR") as logs:
            with self.assertRaises(HTTPException) as raised:
                api.list_apps()
        self.assertEqual(raised.exception.status_code, 500)
        self.assertEqual(raised.exception.detail, "Erreur interne du serveur.")
        self.assertIn("internal detail", "\n".join(logs.output))


if __name__ == "__main__":
    unittest.main()
