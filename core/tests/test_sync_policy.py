import gzip
import json
import os
import sys
import tempfile
import unittest
from unittest import mock
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "bin"))

import flowork_sync_policy

updater_path = os.path.join(os.path.dirname(__file__), "..", "bin", "flowork-update")
updater_loader = SourceFileLoader("flowork_update", updater_path)
updater_spec = spec_from_loader("flowork_update", updater_loader)
flowork_update = module_from_spec(updater_spec)
updater_spec.loader.exec_module(flowork_update)

watcher_path = os.path.join(
    os.path.dirname(__file__),
    "..",
    "system",
    "triger",
    "github_update_watch",
    "watcher.py",
)
watcher_loader = SourceFileLoader("github_update_watcher", watcher_path)
watcher_spec = spec_from_loader("github_update_watcher", watcher_loader)
github_update_watcher = module_from_spec(watcher_spec)
watcher_loader.exec_module(github_update_watcher)


class SyncPolicyTests(unittest.TestCase):
    def test_allows_managed_application_and_connector_files(self):
        self.assertFalse(flowork_sync_policy.is_excluded_repo_path("core/apps/new-app/main.py"))
        self.assertTrue(flowork_sync_policy.is_safe_target("/opt/floworkos/apps/new-app/main.py"))
        self.assertTrue(flowork_sync_policy.is_safe_target("/opt/floworkos/connector-rs/src/providers.rs"))

    def test_excludes_personal_data_credentials_and_runtime_data(self):
        excluded_paths = (
            "core/screenshots/session.png",
            "core/config/user_profile.json",
            "core/connector/data/vault.json",
            "core/connector/data/vault.clean.json",
            "core/connector/config/provider_credentials.json",
            "core/apps/example/.env.production",
            "core/apps/example/credentials.json",
            "core/apps/9router/data/token.json",
            "core/apps/9router/config/auth.json",
        )
        for path in excluded_paths:
            with self.subTest(path=path):
                self.assertTrue(flowork_sync_policy.is_excluded_repo_path(path))

        self.assertFalse(
            flowork_sync_policy.is_excluded_repo_path(
                "core/engine/flowork-desktop-hub/src/main.rs"
            )
        )
        self.assertFalse(flowork_sync_policy.is_safe_target("/opt/floworkos/screenshots/session.png"))
        self.assertFalse(flowork_sync_policy.is_safe_target("/opt/floworkos/config/user_profile.json"))
        self.assertFalse(flowork_sync_policy.is_safe_target("/home/alice/Documents/notes.txt"))

    def test_excludes_local_editor_and_telegram_launchers(self):
        excluded_paths = (
            "core/apps/Telegram/Telegram",
            "core/apps/Visual Code/code",
            "core/apps/VSCode/code",
            "core/apps/VSCode-linux-x64/code",
            "core/apps/flowcode/flowcode",
            "core/apps/flowcode.desktop",
            "core/share/golden/Desktop/code.desktop",
            "core/system/applications/code.desktop",
            "skel/Desktop/code.desktop",
            "skel/Desktop/flowcode.desktop",
            "skel/.local/share/applications/com.microsoft.VSCode.desktop",
            "packages/apt-sources/sources.list.d/vscode.list",
            "core/system/bin/code",
            "core/system/bin/flowcode",
            "core/system/bin/telegram",
            "core/system/bin/bun",
            "system/bin/code",
            "system/bin/telegram",
            "system/bin/bun",
        )
        for path in excluded_paths:
            with self.subTest(path=path):
                self.assertTrue(flowork_sync_policy.is_excluded_repo_path(path))

        for target in (
            "/usr/local/bin/code",
            "/usr/local/bin/flowcode",
            "/usr/local/bin/telegram",
            "/usr/local/bin/bun",
            "/usr/share/applications/code.desktop",
            "/usr/share/applications/com.microsoft.VSCode.desktop",
            "/usr/share/applications/telegram.desktop",
        ):
            with self.subTest(target=target):
                self.assertFalse(flowork_sync_policy.is_safe_target(target))

        self.assertFalse(flowork_sync_policy.is_excluded_repo_path("core/apps/9router.desktop"))

    def test_rejects_targets_outside_managed_system_roots(self):
        for target in ("/etc/passwd", "/home/alice/Downloads/file", "/tmp/payload"):
            with self.subTest(target=target):
                self.assertFalse(flowork_sync_policy.is_safe_target(target))

    def test_rejects_escaping_symlinks(self):
        self.assertFalse(
            flowork_sync_policy.is_safe_symlink_target(
                "/opt/floworkos/bin/example",
                "../../../../etc/passwd",
            )
        )
        self.assertFalse(
            flowork_sync_policy.is_safe_symlink_target(
                "/opt/floworkos/bin/example",
                "/home/alice/Pictures/private.png",
            )
        )

    def test_manifest_validation_rejects_private_and_unmanaged_targets(self):
        invalid_manifests = (
            {
                "files": {
                    "core/config/user_profile.json": {
                        "target": "/opt/floworkos/config/user_profile.json"
                    }
                }
            },
            {
                "files": {
                    "core/apps/example/payload": {"target": "/etc/passwd"}
                }
            },
            {
                "symlinks": {
                    "core/apps/example/link": {
                        "target": "/opt/floworkos/apps/example/link",
                        "link_target": "../../../../etc/passwd",
                    }
                }
            },
        )
        for manifest in invalid_manifests:
            with self.subTest(manifest=manifest):
                with self.assertRaises(ValueError):
                    flowork_update.validate_manifest_targets(manifest)

    def test_manifest_validation_accepts_managed_paths(self):
        flowork_update.validate_manifest_targets(
            {
                "files": {
                    "core/apps/example/main.py": {
                        "target": "/opt/floworkos/apps/example/main.py"
                    }
                }
            }
        )

    def test_public_github_download_requests_do_not_add_authorization(self):
        manifest_request = flowork_update.urllib.request.Request(
            "https://raw.githubusercontent.com/owner/repo/main/manifest.json"
        )
        git_request = flowork_update.urllib.request.Request(
            "https://github.com/owner/repo.git/info/refs"
        )
        self.assertIsNone(manifest_request.get_header("Authorization"))
        self.assertIsNone(git_request.get_header("Authorization"))

    def test_updater_targets_desktop_agent_and_pins_stale_manifest_urls(self):
        self.assertEqual(
            flowork_update.DEFAULT_REPO_URL,
            "https://github.com/iffacs2/DESKTOP-AGENT.git",
        )
        self.assertEqual(
            flowork_update.DEFAULT_MANIFEST_URL,
            "https://raw.githubusercontent.com/iffacs2/DESKTOP-AGENT/main/manifest.json.gz",
        )
        remote_manifest = gzip.compress(
            json.dumps(
                {
                    "files": {},
                    "symlinks": {},
                    "raw_base_url": "https://raw.githubusercontent.com/old-owner/old-repo/main",
                }
            ).encode("utf-8")
        )

        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return None

            def read(self):
                return remote_manifest

        with mock.patch.object(flowork_update, "github_urlopen", return_value=FakeResponse()):
            manifest = flowork_update.load_manifest()

        self.assertEqual(
            manifest["raw_base_url"],
            "https://raw.githubusercontent.com/iffacs2/DESKTOP-AGENT/main",
        )
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8") as local_manifest:
            json.dump(
                {
                    "files": {},
                    "symlinks": {},
                    "raw_base_url": "https://raw.githubusercontent.com/old-owner/old-repo/main",
                },
                local_manifest,
            )
            local_manifest.flush()
            local = flowork_update.load_manifest(local_path=local_manifest.name)

        self.assertEqual(
            local["raw_base_url"],
            "https://raw.githubusercontent.com/iffacs2/DESKTOP-AGENT/main",
        )

    def test_update_watcher_uses_configured_repo_not_stale_version_url(self):
        self.assertEqual(
            github_update_watcher.load_trigger_config()["repo"],
            "iffacs2/DESKTOP-AGENT",
        )
        with mock.patch.object(
            github_update_watcher,
            "load_json_safe",
            return_value={
                "branch": "main",
                "remote_url": "https://github.com/old-owner/old-repo.git",
            },
        ):
            repo, branch, _version_data = github_update_watcher.resolve_repo_and_branch(
                {"repo": "iffacs2/DESKTOP-AGENT", "branch": "main"}
            )

        self.assertEqual(repo, "iffacs2/DESKTOP-AGENT")
        self.assertEqual(branch, "main")


if __name__ == "__main__":
    unittest.main()
