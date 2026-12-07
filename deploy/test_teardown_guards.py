#!/usr/bin/env python3
"""Unit tests proving every droplet deletion safety guard refuses unsafe targets."""

from __future__ import annotations

import copy
from pathlib import Path
import tempfile
import unittest

from fleet_lib import REQUIRED_COMMON_TAG, SafetyGuardError, save_fleet_state
from teardown import plan_and_optionally_destroy

CAMPAIGN = "pq-fuzz-20261206-run1"


def sample_recorded(did: str = "650000001", name: str = "pq-fuzz-bonsai") -> dict:
    return {
        "id": did,
        "name": name,
        "region": "nyc3",
        "size_slug": "c2-16vcpu-32gb",
        "public_ipv4": "198.51.100.10",
        "private_ipv4": "10.108.0.2",
        "created_at": "2026-12-06T23:00:00Z",
        "tags": [REQUIRED_COMMON_TAG, CAMPAIGN],
        "campaign_id": CAMPAIGN,
    }


def sample_live(rec: dict) -> dict:
    return {
        "id": int(rec["id"]),
        "name": rec["name"],
        "region": {"slug": rec["region"]},
        "size_slug": rec["size_slug"],
        "created_at": rec["created_at"],
        "tags": list(rec["tags"]),
        "networks": {"v4": [{"type": "public", "ip_address": rec["public_ipv4"]}]},
    }


class TestTeardownSafetyGuards(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.state_dir = Path(self._tmp.name) / "state"
        self.audit_path = self.state_dir / "audit.jsonl"
        self.rec1 = sample_recorded("650000001", "pq-fuzz-bonsai")
        self.rec2 = sample_recorded("650000002", "pq-fuzz-common")
        self.rec2["public_ipv4"] = "198.51.100.11"
        self.state = {
            "campaign_id": CAMPAIGN,
            "droplets": {
                self.rec1["name"]: self.rec1,
                self.rec2["name"]: self.rec2,
            },
        }
        save_fleet_state(self.state, state_dir=self.state_dir, set_current=False)
        self.live_map = {
            self.rec1["id"]: sample_live(self.rec1),
            self.rec2["id"]: sample_live(self.rec2),
        }

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run(self, **kwargs):
        deleted: list[str] = []
        res = plan_and_optionally_destroy(
            campaign_id=kwargs.pop("campaign_id", CAMPAIGN),
            execute_destroy=kwargs.pop("execute_destroy", True),
            confirm_campaign=kwargs.pop("confirm_campaign", CAMPAIGN),
            verified_flag=kwargs.pop("verified_flag", True),
            only_ids=kwargs.pop("only_ids", None),
            state_dir=self.state_dir,
            audit_path=self.audit_path,
            fetcher=kwargs.pop("fetcher", lambda did: self.live_map.get(did)),
            deleter=lambda did: deleted.append(did),
        )
        return res, deleted

    def test_dry_run_never_deletes(self) -> None:
        res, deleted = self._run(execute_destroy=False)
        self.assertEqual(res["mode"], "DRY_RUN")
        self.assertEqual(deleted, [])
        self.assertEqual(len(res["verified_for_deletion"]), 2)

    def test_missing_confirm_campaign_refused(self) -> None:
        with self.assertRaises(SafetyGuardError):
            self._run(confirm_campaign="wrong-campaign")

    def test_missing_verified_flag_refused(self) -> None:
        with self.assertRaises(SafetyGuardError):
            self._run(verified_flag=False)

    def test_happy_path_deletes_exact_verified_ids(self) -> None:
        res, deleted = self._run()
        self.assertEqual(deleted, ["650000001", "650000002"])
        self.assertEqual(len(res["deleted"]), 2)

    def test_refuses_foreign_tag_on_live_droplet(self) -> None:
        self.live_map["650000002"]["tags"].append("production")
        deleted: list[str] = []
        with self.assertRaises(SafetyGuardError):
            plan_and_optionally_destroy(
                campaign_id=CAMPAIGN,
                execute_destroy=True,
                confirm_campaign=CAMPAIGN,
                verified_flag=True,
                state_dir=self.state_dir,
                audit_path=self.audit_path,
                fetcher=lambda did: self.live_map.get(did),
                deleter=lambda did: deleted.append(did),
            )
        # Two-phase verification must abort BEFORE deleting even droplet 1!
        self.assertEqual(deleted, [])

    def test_refuses_missing_campaign_tag(self) -> None:
        self.live_map["650000001"]["tags"] = [REQUIRED_COMMON_TAG]
        with self.assertRaises(SafetyGuardError):
            self._run()

    def test_refuses_wrong_campaign_tag(self) -> None:
        self.live_map["650000001"]["tags"] = [REQUIRED_COMMON_TAG, "pq-fuzz-20261205-old"]
        with self.assertRaises(SafetyGuardError):
            self._run()

    def test_refuses_protected_name_substring(self) -> None:
        for bad_name in ("zakura-sim-nov06", "pq-fuzz-mainnet", "pq-fuzz-validator", "pq-fuzz-prod"):
            live = copy.deepcopy(self.live_map)
            live["650000001"]["name"] = bad_name
            with self.assertRaises(SafetyGuardError):
                self._run(fetcher=lambda did, lm=live: lm.get(did))

    def test_refuses_created_at_mismatch(self) -> None:
        self.live_map["650000001"]["created_at"] = "2026-11-06T00:00:00Z"
        with self.assertRaises(SafetyGuardError):
            self._run()

    def test_refuses_region_mismatch(self) -> None:
        self.live_map["650000001"]["region"] = {"slug": "sfo3"}
        with self.assertRaises(SafetyGuardError):
            self._run()

    def test_refuses_size_mismatch(self) -> None:
        self.live_map["650000001"]["size_slug"] = "c-32"
        with self.assertRaises(SafetyGuardError):
            self._run()

    def test_refuses_ip_mismatch(self) -> None:
        self.live_map["650000001"]["networks"]["v4"][0]["ip_address"] = "203.0.113.99"
        with self.assertRaises(SafetyGuardError):
            self._run()

    def test_refuses_unlisted_only_id(self) -> None:
        with self.assertRaises(SafetyGuardError):
            self._run(only_ids=["999999999"])

    def test_refuses_over_cap(self) -> None:
        big_state = {"campaign_id": CAMPAIGN, "droplets": {}}
        for i in range(7):
            r = sample_recorded(str(650000010 + i), f"pq-fuzz-n{i}")
            big_state["droplets"][r["name"]] = r
        save_fleet_state(big_state, state_dir=self.state_dir, set_current=False)
        with self.assertRaises(SafetyGuardError):
            self._run()


if __name__ == "__main__":
    unittest.main()
