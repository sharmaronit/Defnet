import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from web.backend import database
from web.backend import server as server_module
from web.backend.server import app

SHARED = {"Authorization": "Bearer agent-test-key"}
IT = {"Authorization": "Bearer response-test-key"}


def heartbeat(endpoint_id):
    return {"endpoint_id": endpoint_id, "hostname": endpoint_id.upper(),
            "topology": "enterprise_20n", "agent_version": "windows-agent-1.0.0"}


def report(endpoint_id, event_id):
    return {"source": "windows-agent", "topology": "enterprise_20n",
            "events": [{"event_id": event_id, "timestamp": "2026-12-04T10:00:00Z",
                        "source_node": endpoint_id, "target_node": endpoint_id,
                        "event_type": "user_report", "confidence": 1.0}]}


class EndpointKeyApiTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.patches = [
            patch.object(database, "DB_PATH", Path(self.temp_dir.name) / "keys.db"),
            patch.dict(os.environ, {"DEFENDNET_RESPONSE_API_KEY": "response-test-key",
                                    "DEFENDNET_REQUIRE_ENROLLED_KEYS": ""}),
            patch.object(server_module, "_get_telemetry_ingest_api_key", lambda: "agent-test-key"),
        ]
        for p in self.patches:
            p.start()
        server_module._enroll_failures.clear()
        database.init_db()
        self.client = TestClient(app)

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        server_module._enroll_failures.clear()
        self.temp_dir.cleanup()

    def new_code(self, **extra):
        body = {"label": "Priya's laptop", "requested_by": "it-admin"}
        body.update(extra)
        response = self.client.post("/api/enrollment-codes", headers=IT, json=body)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def enroll(self, code, endpoint_id):
        return self.client.post("/api/enroll", json={"code": code, "endpoint_id": endpoint_id, "hostname": endpoint_id.upper()})

    def test_codes_need_the_it_key_and_are_never_listed(self):
        self.assertEqual(self.client.post("/api/enrollment-codes", json={"requested_by": "x"}).status_code, 401)
        self.assertEqual(self.client.get("/api/enrollment-codes").status_code, 401)
        created = self.new_code()
        self.assertRegex(created["code"], r"^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$")
        listed = self.client.get("/api/enrollment-codes", headers=IT).json()["codes"]
        self.assertEqual(listed[0]["state"], "active")
        self.assertNotIn(created["code"].replace("-", ""), str(listed))
        with sqlite3.connect(database.DB_PATH) as conn:
            stored = str(conn.execute("SELECT * FROM enrollment_codes").fetchall())
        self.assertNotIn(created["code"].replace("-", ""), stored)

    def test_enrolled_laptop_uses_its_own_key_once_and_only_for_itself(self):
        code = self.new_code()["code"]
        # Codes are forgiving about case, spaces and dashes when typed by hand.
        enrolled = self.enroll(" " + code.lower().replace("-", " ") + " ", "priya-pc")
        self.assertEqual(enrolled.status_code, 200, enrolled.text)
        key = enrolled.json()["api_key"]
        self.assertTrue(key.startswith("dnk_"))
        own = {"Authorization": "Bearer " + key}

        self.assertEqual(self.enroll(code, "other-pc").status_code, 401)  # one-time
        self.assertEqual(self.client.get("/api/enrollment-codes", headers=IT).json()["codes"][0]["state"], "used")

        self.assertEqual(self.client.post("/api/endpoints/heartbeat", headers=own, json=heartbeat("priya-pc")).status_code, 200)
        self.assertEqual(self.client.post("/api/endpoints/heartbeat", headers=own, json=heartbeat("ceo-pc")).status_code, 403)
        self.assertEqual(self.client.get("/api/endpoints/ceo-pc/commands/pending", headers=own).status_code, 403)
        self.assertEqual(self.client.get("/api/endpoints/priya-pc/commands/pending", headers=own).status_code, 200)

        # Events sent with a laptop key are always recorded as that laptop.
        self.assertEqual(self.client.post("/api/telemetry/ingest", headers=own, json=report("ceo-pc", "spoof-1")).status_code, 200)
        with sqlite3.connect(database.DB_PATH) as conn:
            self.assertEqual([r[0] for r in conn.execute("SELECT source_node FROM telemetry_events")], ["priya-pc"])

        # The shared key no longer works for a laptop that has its own key.
        self.assertEqual(self.client.post("/api/endpoints/heartbeat", headers=SHARED, json=heartbeat("priya-pc")).status_code, 401)
        self.assertEqual(self.client.post("/api/telemetry/ingest", headers=SHARED, json=report("priya-pc", "spoof-2")).status_code, 401)
        # ...but other laptops on the shared key keep working.
        self.assertEqual(self.client.post("/api/endpoints/heartbeat", headers=SHARED, json=heartbeat("office-pc")).status_code, 200)

        states = {e["endpoint_id"]: e["key_state"] for e in self.client.get("/api/endpoints").json()["endpoints"]}
        self.assertEqual(states, {"priya-pc": "own", "office-pc": "shared"})

    def test_revoke_stops_one_laptop_and_a_new_code_brings_it_back(self):
        key = self.enroll(self.new_code()["code"], "priya-pc").json()["api_key"]
        other = self.enroll(self.new_code()["code"], "sam-pc").json()["api_key"]
        own = {"Authorization": "Bearer " + key}
        self.client.post("/api/endpoints/heartbeat", headers=own, json=heartbeat("priya-pc"))

        self.assertEqual(self.client.post("/api/endpoints/priya-pc/revoke-key", json={"requested_by": "it"}).status_code, 401)
        self.assertEqual(self.client.post("/api/endpoints/nobody/revoke-key", headers=IT, json={"requested_by": "it"}).status_code, 404)
        revoked = self.client.post("/api/endpoints/priya-pc/revoke-key", headers=IT,
                                   json={"requested_by": "it-admin", "reason": "Laptop stolen"})
        self.assertEqual(revoked.status_code, 200)
        self.assertEqual(self.client.post("/api/endpoints/priya-pc/revoke-key", headers=IT, json={"requested_by": "it"}).status_code, 409)

        self.assertEqual(self.client.post("/api/endpoints/heartbeat", headers=own, json=heartbeat("priya-pc")).status_code, 401)
        self.assertEqual(self.client.post("/api/endpoints/heartbeat", headers=SHARED, json=heartbeat("priya-pc")).status_code, 401)
        self.assertEqual(self.client.post("/api/endpoints/heartbeat", headers={"Authorization": "Bearer " + other},
                                          json=heartbeat("sam-pc")).status_code, 200)
        notes = self.client.get("/api/notifications").json()
        notes = notes.get("notifications", notes) if isinstance(notes, dict) else notes
        self.assertTrue(any("Laptop stolen" in n["message"] for n in notes))
        states = {e["endpoint_id"]: e["key_state"] for e in self.client.get("/api/endpoints").json()["endpoints"]}
        self.assertEqual(states["priya-pc"], "revoked")

        fresh = self.enroll(self.new_code()["code"], "priya-pc").json()["api_key"]
        self.assertEqual(self.client.post("/api/endpoints/heartbeat", headers={"Authorization": "Bearer " + fresh},
                                          json=heartbeat("priya-pc")).status_code, 200)
        self.assertEqual(self.client.post("/api/endpoints/heartbeat", headers=own, json=heartbeat("priya-pc")).status_code, 401)

    def test_expired_and_cancelled_codes_fail_and_guessing_is_limited(self):
        cancelled = self.new_code()
        self.assertEqual(self.client.delete("/api/enrollment-codes/" + cancelled["enrollment"]["code_id"], headers=IT).status_code, 200)
        self.assertEqual(self.enroll(cancelled["code"], "a-pc").status_code, 401)

        expired = self.new_code()
        with sqlite3.connect(database.DB_PATH) as conn:
            conn.execute("UPDATE enrollment_codes SET expires_at = '2000-01-01T00:00:00+00:00' WHERE code_id = ?",
                         (expired["enrollment"]["code_id"],))
        self.assertEqual(self.enroll(expired["code"], "a-pc").status_code, 401)

        good = self.new_code()["code"]
        for _ in range(server_module.ENROLL_FAILURE_LIMIT):
            self.enroll("AAAA-BBBB-CCCC", "a-pc")
        self.assertEqual(self.enroll(good, "a-pc").status_code, 429)

    def test_a_code_cannot_take_over_a_laptop_that_has_an_active_key(self):
        key = self.enroll(self.new_code()["code"], "ceo-pc").json()["api_key"]
        second = self.new_code()
        takeover = self.enroll(second["code"], "ceo-pc")
        self.assertEqual(takeover.status_code, 409)
        codes = {c["code_id"]: c["state"] for c in self.client.get("/api/enrollment-codes", headers=IT).json()["codes"]}
        self.assertEqual(codes[second["enrollment"]["code_id"]], "active")  # not used up
        self.assertEqual(server_module._enroll_failures, [])  # not counted as a guess
        self.assertEqual(self.client.post("/api/endpoints/heartbeat", headers={"Authorization": "Bearer " + key},
                                          json=heartbeat("ceo-pc")).status_code, 200)
        # A laptop still on the shared key can move to its own key.
        self.client.post("/api/endpoints/heartbeat", headers=SHARED, json=heartbeat("office-pc"))
        self.assertEqual(self.enroll(second["code"], "office-pc").status_code, 200)

    def test_findings_import_rules(self):
        own = {"Authorization": "Bearer " + self.enroll(self.new_code()["code"], "priya-pc").json()["api_key"]}
        self.client.post("/api/endpoints/heartbeat", headers=own, json=heartbeat("priya-pc"))
        self.client.post("/api/endpoints/heartbeat", headers=SHARED, json=heartbeat("office-pc"))

        def findings(endpoint_id):
            return {"topology": "enterprise_20n", "findings": [{
                "finding_id": "f-" + endpoint_id, "endpoint_id": endpoint_id, "title": "Old OpenSSL",
                "cvss_score": 7.5, "source": "scanner"}]}

        self.assertEqual(self.client.post("/api/vulnerabilities/ingest", headers=own, json=findings("office-pc")).status_code, 403)
        self.assertEqual(self.client.post("/api/vulnerabilities/ingest", headers=own, json=findings("priya-pc")).status_code, 200)
        # A central import may cover enrolled laptops, with the IT key even when the shared key is off.
        with patch.dict(os.environ, {"DEFENDNET_REQUIRE_ENROLLED_KEYS": "1"}):
            self.assertEqual(self.client.post("/api/vulnerabilities/ingest", headers=IT, json=findings("priya-pc")).status_code, 200)
            self.assertEqual(self.client.post("/api/vulnerabilities/ingest", headers=SHARED, json=findings("priya-pc")).status_code, 401)
        self.assertEqual(self.client.post("/api/vulnerabilities/ingest", headers=SHARED, json=findings("priya-pc")).status_code, 200)

    def test_removing_a_laptop_drops_its_key(self):
        key = self.enroll(self.new_code()["code"], "priya-pc").json()["api_key"]
        own = {"Authorization": "Bearer " + key}
        self.client.post("/api/endpoints/heartbeat", headers=own, json=heartbeat("priya-pc"))
        self.assertEqual(self.client.delete("/api/endpoints/priya-pc", headers=IT).status_code, 200)
        self.assertEqual(self.client.post("/api/endpoints/heartbeat", headers=own, json=heartbeat("priya-pc")).status_code, 401)

    def test_shared_key_can_be_switched_off(self):
        with patch.dict(os.environ, {"DEFENDNET_REQUIRE_ENROLLED_KEYS": "1"}):
            self.assertEqual(self.client.post("/api/endpoints/heartbeat", headers=SHARED, json=heartbeat("office-pc")).status_code, 401)
            key = self.enroll(self.new_code()["code"], "priya-pc").json()["api_key"]
            self.assertEqual(self.client.post("/api/endpoints/heartbeat", headers={"Authorization": "Bearer " + key},
                                              json=heartbeat("priya-pc")).status_code, 200)


if __name__ == "__main__":
    unittest.main()
