import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from web.backend import database
from web.backend.server import app


class EndpointResponseApiTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "endpoint-response.db"
        self.db_patch = patch.object(database, "DB_PATH", self.db_path)
        self.env_patch = patch.dict(
            os.environ,
            {
                "DEFENDNET_TELEMETRY_INGEST_API_KEY": "agent-test-key",
                "DEFENDNET_RESPONSE_API_KEY": "response-test-key",
            },
        )
        # The server prefers the local .defendnet-secrets.cmd over the env var;
        # pin the ingest key so the test does not depend on that file.
        from web.backend import server as server_module
        self.key_patch = patch.object(server_module, "_get_telemetry_ingest_api_key", lambda: "agent-test-key")
        self.key_patch.start()
        self.db_patch.start()
        self.env_patch.start()
        database.init_db()
        self.client = TestClient(app)

    def tearDown(self):
        self.key_patch.stop()
        self.env_patch.stop()
        self.db_patch.stop()
        self.temp_dir.cleanup()

    def test_detection_and_acknowledged_quarantine_lifecycle(self):
        agent_headers = {"Authorization": "Bearer agent-test-key"}
        heartbeat = self.client.post(
            "/api/endpoints/heartbeat",
            headers=agent_headers,
            json={
                "endpoint_id": "judge-laptop-1",
                "hostname": "JUDGE-LAPTOP-1",
                "ip_address": "192.168.1.51",
                "topology": "enterprise_20n",
                "agent_version": "2.0.0",
                "platform": "Windows",
                "quarantined": False,
            },
        )
        self.assertEqual(heartbeat.status_code, 200)

        detection = self.client.post(
            "/api/telemetry/ingest",
            headers=agent_headers,
            json={
                "source": "windows-defender",
                "topology": "enterprise_20n",
                "events": [
                    {
                        "event_id": "defender-42-1116",
                        "timestamp": "2026-09-06T10:00:00Z",
                        "source_node": "judge-laptop-1",
                        "target_node": "judge-laptop-1",
                        "event_type": "malware_detected",
                        "confidence": 1.0,
                        "blocked": False,
                        "reached_critical": False,
                        "raw": {
                            "provider": "Microsoft-Windows-Windows Defender",
                            "windows_event_id": 1116,
                            "threat_name": "Test threat",
                        },
                    }
                ],
            },
        )
        self.assertEqual(detection.status_code, 200)
        self.assertEqual(detection.json()["ingested"], 1)

        command_response = self.client.post(
            "/api/endpoints/judge-laptop-1/commands",
            headers={"Authorization": "Bearer response-test-key"},
            json={
                "action": "quarantine",
                "reason": "Confirmed Defender detection",
                "requested_by": "security_architect",
                "protected_ports": [445, 3389],
            },
        )
        self.assertEqual(command_response.status_code, 200)
        command_id = command_response.json()["command"]["command_id"]

        pending = self.client.get(
            "/api/endpoints/judge-laptop-1/commands/pending",
            headers=agent_headers,
        )
        self.assertEqual(pending.status_code, 200)
        self.assertEqual(pending.json()["commands"][0]["command_id"], command_id)

        acknowledgement = self.client.post(
            f"/api/endpoints/judge-laptop-1/commands/{command_id}/ack",
            headers=agent_headers,
            json={
                "status": "succeeded",
                "quarantined": True,
                "result": {"firewall_group": "DefendNet Endpoint Quarantine"},
            },
        )
        self.assertEqual(acknowledgement.status_code, 200)

        inventory = self.client.get("/api/endpoints?topology=enterprise_20n")
        self.assertEqual(inventory.status_code, 200)
        endpoint = inventory.json()["endpoints"][0]
        self.assertTrue(endpoint["quarantined"])
        self.assertEqual(endpoint["threat_count"], 1)
        self.assertEqual(endpoint["latest_command"]["status"], "succeeded")

    def test_remove_endpoint_needs_key_refuses_quarantined_and_clears_its_data(self):
        agent_headers = {"Authorization": "Bearer agent-test-key"}
        response_headers = {"Authorization": "Bearer response-test-key"}
        for endpoint_id in ("old-test-pc", "keep-pc"):
            self.client.post("/api/endpoints/heartbeat", headers=agent_headers, json={
                "endpoint_id": endpoint_id, "hostname": endpoint_id.upper(),
                "topology": "enterprise_20n", "agent_version": "windows-agent-1.0.0",
            })
            self.client.post("/api/telemetry/ingest", headers=agent_headers, json={
                "source": "windows-agent", "topology": "enterprise_20n",
                "events": [{"event_id": endpoint_id + "-report-1", "timestamp": "2026-12-03T10:00:00Z",
                            "source_node": endpoint_id, "target_node": endpoint_id,
                            "event_type": "user_report", "confidence": 1.0}],
            })

        self.assertEqual(self.client.delete("/api/endpoints/old-test-pc").status_code, 401)
        self.assertEqual(self.client.delete("/api/endpoints/missing-pc", headers=response_headers).status_code, 404)

        import sqlite3
        with sqlite3.connect(database.DB_PATH) as conn:
            conn.execute("UPDATE endpoint_agents SET quarantined = 1 WHERE endpoint_id = 'old-test-pc'")
        self.assertEqual(self.client.delete("/api/endpoints/old-test-pc", headers=response_headers).status_code, 409)
        with sqlite3.connect(database.DB_PATH) as conn:
            conn.execute("UPDATE endpoint_agents SET quarantined = 0 WHERE endpoint_id = 'old-test-pc'")

        removed = self.client.delete(
            "/api/endpoints/old-test-pc?reason=Retired%20test%20machine&requested_by=security_architect",
            headers=response_headers,
        )
        self.assertEqual(removed.status_code, 200)
        notes = self.client.get("/api/notifications").json()
        note_list = notes.get("notifications", notes) if isinstance(notes, dict) else notes
        self.assertTrue(any("Retired test machine" in n["message"] and "security_architect" in n["message"] for n in note_list))
        self.assertEqual(removed.json()["removed"]["endpoint_agents"], 1)
        self.assertEqual(removed.json()["removed"]["telemetry_events"], 1)
        remaining = [e["endpoint_id"] for e in self.client.get("/api/endpoints").json()["endpoints"]]
        self.assertEqual(remaining, ["keep-pc"])
        with sqlite3.connect(database.DB_PATH) as conn:
            sources = [r[0] for r in conn.execute("SELECT source_node FROM telemetry_events")]
        self.assertEqual(sources, ["keep-pc"])

    def test_heartbeat_only_endpoint_rejects_response_commands(self):
        heartbeat = self.client.post(
            "/api/endpoints/heartbeat",
            headers={"Authorization": "Bearer agent-test-key"},
            json={
                "endpoint_id": "macbook-demo",
                "hostname": "MacBook",
                "topology": "enterprise_20n",
                "agent_version": "macos-heartbeat-1.1.0",
                "metadata": {"telemetry_mode": "heartbeat_only", "response_capable": False},
            },
        )
        self.assertEqual(heartbeat.status_code, 200)
        command = self.client.post(
            "/api/endpoints/macbook-demo/commands",
            headers={"Authorization": "Bearer response-test-key"},
            json={"action": "quarantine", "reason": "test", "requested_by": "t"},
        )
        self.assertEqual(command.status_code, 409)
        self.assertIn("heartbeat-only", command.json()["detail"])

    def test_sensitive_routes_fail_closed(self):
        unauthorized_heartbeat = self.client.post(
            "/api/endpoints/heartbeat",
            json={
                "endpoint_id": "judge-laptop-2",
                "hostname": "JUDGE-LAPTOP-2",
                "topology": "enterprise_20n",
                "agent_version": "2.0.0",
            },
        )
        self.assertEqual(unauthorized_heartbeat.status_code, 401)

    def test_response_auth_has_no_localhost_bypass(self):
        from types import SimpleNamespace
        from fastapi import HTTPException
        from web.backend.server import _verify_response_auth

        local = SimpleNamespace(client=SimpleNamespace(host="127.0.0.1"), headers={}, state=SimpleNamespace())
        with patch.dict(os.environ, {"DEFENDNET_RESPONSE_API_KEY": "", "DEFENDNET_ANALYST_API_KEY": ""}):
            with self.assertRaises(HTTPException) as ctx:
                _verify_response_auth(local)
            self.assertEqual(ctx.exception.status_code, 503)
        with self.assertRaises(HTTPException) as ctx:
            _verify_response_auth(local)  # key configured, none presented
        self.assertEqual(ctx.exception.status_code, 401)

    def test_roles_are_enforced_server_side(self):
        with patch.dict(os.environ, {"DEFENDNET_ANALYST_API_KEY": "analyst-test-key"}):
            body = {"node_type_effort_hours": {"server": 4.0}, "critical_asset_multiplier": 1.5}
            analyst = self.client.put("/api/cost-model", json=body, headers={"X-API-Key": "analyst-test-key"})
            self.assertEqual(analyst.status_code, 403)
            wrong = self.client.put("/api/cost-model", json=body, headers={"X-API-Key": "nope"})
            self.assertEqual(wrong.status_code, 401)
            missing = self.client.post(
                "/api/endpoints/whatever/commands",
                json={"action": "quarantine", "reason": "test", "requested_by": "t"},
            )
            self.assertEqual(missing.status_code, 401)


if __name__ == "__main__":
    unittest.main()
