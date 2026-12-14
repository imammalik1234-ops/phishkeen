from pathlib import Path
import unittest

from phishkeen_contracts.validation import ContractError, identifier, validate
from phishkeen_runtime.controller import Controller, Docker, Policy
from phishkeen_runtime.controller_protocol import mac

ROOT = Path(__file__).resolve().parents[2]


class ControllerPolicyTests(unittest.TestCase):
    def setUp(self):
        self.policy = Policy("sha256:" + "a" * 64, "pkapp-123456abcdef-ipc",
                             str(ROOT / "poc/day1-architecture-validation/seccomp/no-ip.json"), "123456abcdef")
        self.key = bytes(range(32))
        self.controller = object.__new__(Controller)
        self.controller.key = self.key
        self.challenge = {"version": 1, "nonce": "a" * 64, "instance": self.policy.instance}

    def request(self, **changes):
        request = self.challenge | {"operation": "create", "application_epoch": identifier("epoch"),
            "investigation_id": identifier("investigation"), "run_id": identifier("run"), "generation": None} | changes
        return request | {"auth": mac(request, self.key)}

    def test_no_request_can_select_image_command_mount_or_flags(self):
        for field in ("image", "command", "mounts", "docker_args", "environment"):
            with self.subTest(field=field), self.assertRaises(ContractError):
                self.controller.authorize(self.request(**{field: "arbitrary"}), self.challenge)

    def test_nonce_auth_scope_and_operation_rejections(self):
        self.controller.authorize(self.request(), self.challenge)
        for changes in ({"nonce": "b" * 64}, {"operation": "exec"}, {"generation": identifier("generation")},
                        {"run_id": "../../path"}, {"application_epoch": "stale"}):
            with self.subTest(changes=changes), self.assertRaises(ContractError):
                self.controller.authorize(self.request(**changes), self.challenge)
        value = self.request(); value["auth"] = "0" * 64
        with self.assertRaises(ContractError):
            self.controller.authorize(value, self.challenge)

    def test_worker_configuration_is_fixed_and_has_no_state_or_docker_mount(self):
        docker = object.__new__(Docker); docker.policy = self.policy
        arguments = docker.worker_args(identifier("generation"))
        self.assertEqual(arguments[arguments.index("--network") + 1], "none")
        self.assertIn("--read-only", arguments)
        self.assertEqual(arguments.count("--mount"), 1)
        self.assertEqual(arguments[arguments.index("--mount") + 1], "type=volume,src=pkapp-123456abcdef-ipc,dst=/ipc,readonly")
        self.assertIn("--log-driver", arguments)
        self.assertNotIn("--env", arguments)

    def test_mutable_images_and_arbitrary_volumes_are_rejected(self):
        for image, volume in (("python:latest", self.policy.ipc_volume), (self.policy.image, "arbitrary")):
            with self.assertRaises(ContractError):
                Policy(image, volume, self.policy.seccomp, self.policy.instance)

    def test_generated_registration_names_and_generation_keys_are_fresh(self):
        class Process:
            def wait(self, timeout): return 0
        class Engine:
            def create(self, generation): return generation
            def provision(self, container, provision): return Process()
            def remove(self, container): pass
        controller = Controller(self.policy, self.key, 1000, Engine())
        seen = set()
        for _ in range(16):
            provision = controller.execute(self.request())
            validate("Name", provision["key_id"])
            self.assertEqual(len(bytes.fromhex(provision["key"])), 32)
            self.assertNotIn(provision["worker_generation"], seen)
            seen.add(provision["worker_generation"])
            controller.stop()
