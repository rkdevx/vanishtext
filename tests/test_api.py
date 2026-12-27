"""Basic API tests with an in-memory fake Redis (no server needed).

Author: Radhakrishan

Run:  pip install fastapi httpx redis pydantic
      python3 -m unittest discover -s tests -v
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import main  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402


class FakeRedis:
    """Just enough Redis: the three Lua scripts, hash reads, ping."""

    def __init__(self):
        self.hashes = {}
        self.counters = {}

    async def ping(self):
        return True

    async def hgetall(self, key):
        return dict(self.hashes.get(key, {}))

    async def eval(self, script, numkeys, key, *args):
        if script is main.CREATE_LUA:
            if key in self.hashes:
                return 0
            self.hashes[key] = {"ciphertext": args[0], "iv": args[1],
                                "verifier": args[2], "created_at": args[3]}
            return 1
        if script is main.CLAIM_LUA:
            if key not in self.hashes:
                return 0
            if self.hashes[key]["verifier"] != args[0]:
                return -1
            del self.hashes[key]
            return 1
        if script is main.RATE_LUA:
            self.counters[key] = self.counters.get(key, 0) + 1
            return [self.counters[key], 60]
        raise AssertionError("unknown script")


SECRET_ID = "a" * 32
VERIFIER = "b" * 64
PAYLOAD = {"secret_id": SECRET_ID, "ciphertext": "Y2lwaGVy", "iv": "aXYtaXYtaXYt",
           "verifier": VERIFIER, "expires_in": 3600}


class TestVanishText(unittest.TestCase):
    def setUp(self):
        main.r = FakeRedis()
        self.client = TestClient(main.app)

    def test_create_read_claim_once(self):
        self.assertEqual(self.client.post("/api/secrets", json=PAYLOAD).status_code, 201)
        got = self.client.get(f"/api/secrets/{SECRET_ID}")
        self.assertEqual(got.status_code, 200)
        self.assertNotIn("verifier", got.json())
        claim = self.client.post(f"/api/secrets/{SECRET_ID}/claim",
                                 json={"verifier": VERIFIER})
        self.assertEqual(claim.status_code, 200)
        again = self.client.post(f"/api/secrets/{SECRET_ID}/claim",
                                 json={"verifier": VERIFIER})
        self.assertEqual(again.status_code, 410)

    def test_wrong_verifier_does_not_consume(self):
        self.client.post("/api/secrets", json=PAYLOAD)
        bad = self.client.post(f"/api/secrets/{SECRET_ID}/claim",
                               json={"verifier": "c" * 64})
        self.assertEqual(bad.status_code, 403)
        good = self.client.post(f"/api/secrets/{SECRET_ID}/claim",
                                json={"verifier": VERIFIER})
        self.assertEqual(good.status_code, 200)

    def test_duplicate_create_conflicts(self):
        self.client.post("/api/secrets", json=PAYLOAD)
        self.assertEqual(self.client.post("/api/secrets", json=PAYLOAD).status_code, 409)

    def test_rate_limit_create(self):
        limit = main.RATE_LIMITS["create"]
        for i in range(limit):
            payload = dict(PAYLOAD, secret_id=f"{i:032x}")
            self.assertEqual(self.client.post("/api/secrets", json=payload).status_code, 201)
        payload = dict(PAYLOAD, secret_id=f"{999:032x}")
        blocked = self.client.post("/api/secrets", json=payload)
        self.assertEqual(blocked.status_code, 429)
        self.assertIn("retry-after", blocked.headers)

    def test_rate_limit_read(self):
        self.client.post("/api/secrets", json=PAYLOAD)
        for _ in range(main.RATE_LIMITS["read"]):
            self.assertEqual(self.client.get(f"/api/secrets/{SECRET_ID}").status_code, 200)
        self.assertEqual(self.client.get(f"/api/secrets/{SECRET_ID}").status_code, 429)

    def test_health_and_bad_id(self):
        self.assertEqual(self.client.get("/health").json(), {"status": "ok"})
        self.assertEqual(self.client.get("/api/secrets/nope").status_code, 404)


if __name__ == "__main__":
    unittest.main()
