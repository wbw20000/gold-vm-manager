"""Cross-platform & Windows-specific tests for PLAN_007 (addon_bridge, WebDAV ETag, davfs2, WebView2)."""
from __future__ import annotations

import base64
import http.client
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import addon_bridge
import debian_launcher
import manager
import platform_compat as pcompat
import win_share_server


def _make_tarball(path: Path, top: str, files: dict[str, bytes]) -> None:
    with tarfile.open(path, 'w:gz') as tf:
        for rel, data in files.items():
            info = tarfile.TarInfo(name=f'{top}/{rel}')
            info.size = len(data)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))


class SafeWindowsComponentTests(unittest.TestCase):
    def test_rejects_reserved_and_hazardous_names(self):
        bad = [
            '', '.', '..', 'CON', 'con', 'NUL', 'nul.txt', 'PRN.log', 'AUX',
            'CONIN$', 'CONOUT$', 'CLOCK$', 'COM1', 'com9.bin', 'LPT1', 'LPT9.dat',
            'COM¹.txt', 'COM².txt', 'COM³', 'LPT¹', 'LPT²', 'LPT³.doc',
            'abc~1', 'PROGRA~1.txt', 'trailing ', 'trailing.', 'a:b', 'a*b',
            'a?b', 'a<b', 'a>b', 'a|b', 'a"b', 'a\\b', 'a/b', 'bad\x01name',
        ]
        for name in bad:
            with self.subTest(name=name):
                self.assertFalse(pcompat.is_safe_windows_component(name))

    def test_accepts_normal_names(self):
        for name in ['entry.py', 'release.json', 'v1.0.7', 'my-vm_01', 'README.md', '.gvm-put-abc']:
            with self.subTest(name=name):
                self.assertTrue(pcompat.is_safe_windows_component(name))
        self.assertFalse(pcompat.is_safe_windows_component('.gvm-put-abc', reject_gvm_put=True))


class WebDavEtagAndPreconditionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='gvm-dav-etag-')).resolve()
        self.rw_dir = self.tmp / 'agent-out'
        self.ro_dir = self.tmp / 'agent-in'
        self.rw_dir.mkdir()
        self.ro_dir.mkdir()
        (self.ro_dir / 'hello.txt').write_bytes(b'hello-world')
        self.srv = win_share_server.LoopbackShareServer([
            {'name': 'agent-in', 'path': str(self.ro_dir), 'read_only': True},
            {'name': 'agent-out', 'path': str(self.rw_dir), 'read_only': False},
        ])
        self.srv.start()
        token = base64.b64encode(f'{self.srv.username}:{self.srv.password}'.encode('utf-8')).decode('ascii')
        self.auth = {'Authorization': f'Basic {token}'}

    def tearDown(self):
        self.srv.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _req(self, method: str, path: str, body: bytes | None = None, headers: dict | None = None):
        conn = http.client.HTTPConnection('127.0.0.1', self.srv.port, timeout=5)
        hdrs = dict(self.auth)
        if headers:
            hdrs.update(headers)
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, resp_hdrs, data

    def test_propfind_get_head_304_and_put_preconditions(self):
        # 1. PROPFIND includes D:getetag
        st, _, body = self._req('PROPFIND', '/agent-in/', headers={'Depth': '1'})
        self.assertEqual(st, 207)
        self.assertIn(b'getetag', body)

        # 2. GET & HEAD return ETag + Cache-Control: no-store
        st, hdrs, data = self._req('GET', '/agent-in/hello.txt')
        self.assertEqual(st, 200)
        self.assertEqual(data, b'hello-world')
        etag = hdrs.get('etag')
        self.assertTrue(etag and etag.startswith('"'))
        self.assertEqual(hdrs.get('cache-control'), 'no-store')

        # 3. If-None-Match returns 304
        st304, hdrs304, data304 = self._req('GET', '/agent-in/hello.txt', headers={'If-None-Match': etag})
        self.assertEqual(st304, 304)
        self.assertEqual(data304, b'')
        self.assertEqual(hdrs304.get('etag'), etag)

        # 4. Read-only share still blocks PUT/DELETE with 403
        st_ro, _, _ = self._req('PUT', '/agent-in/new.txt', body=b'x')
        self.assertEqual(st_ro, 403)

        # 5. PUT returns ETag and enforces If-None-Match: * & If-Match -> 412
        st_put, put_hdrs, _ = self._req('PUT', '/agent-out/item.json', body=b'aaaa', headers={'If-None-Match': '*'})
        self.assertEqual(st_put, 201)
        etag1 = put_hdrs.get('etag')
        self.assertTrue(etag1)

        # Second PUT with If-None-Match: * fails with 412
        st_dup, _, _ = self._req('PUT', '/agent-out/item.json', body=b'bbbb', headers={'If-None-Match': '*'})
        self.assertEqual(st_dup, 412)

        # PUT with wrong If-Match fails with 412
        st_bad, _, _ = self._req('PUT', '/agent-out/item.json', body=b'bbbb', headers={'If-Match': '"wrong-etag"'})
        self.assertEqual(st_bad, 412)

        # PUT with matching If-Match succeeds and changes ETag (even with same size & forced same mtime via new inode)
        st_ok, put2_hdrs, _ = self._req('PUT', '/agent-out/item.json', body=b'bbbb', headers={'If-Match': etag1})
        self.assertEqual(st_ok, 204)
        etag2 = put2_hdrs.get('etag')
        self.assertTrue(etag2 and etag2 != etag1)

        # DELETE with wrong If-Match fails with 412; matching succeeds
        st_del_bad, _, _ = self._req('DELETE', '/agent-out/item.json', headers={'If-Match': etag1})
        self.assertEqual(st_del_bad, 412)
        st_del_ok, _, _ = self._req('DELETE', '/agent-out/item.json', headers={'If-Match': etag2})
        self.assertEqual(st_del_ok, 204)


class Davfs2LauncherScriptTests(unittest.TestCase):
    def test_davfs2_boot_script_has_coherency_and_bounded_retry(self):
        script = debian_launcher._build_guest_boot_script(
            network_mode='offline',
            share_mounts=[('t1', 'agent-in', True), ('t2', 'agent-out', False)],
            clipboard_enabled=False,
            share_transport='qemu-iso-davfs',
            share_port=19999,
            secrets_nonce='nonce123',
        )
        for token in (
            'use_locks 0',
            'delay_upload 0',
            'dir_refresh 1',
            'file_refresh 1',
            'use_proxy 0',
            'timeout 3 mount -t davfs',
            'if mountpoint -q ',
            '/var/run/mount.davfs/mnt-shared-agent-in.pid',
            '/var/run/mount.davfs/mnt-shared-agent-out.pid',
        ):
            self.assertIn(token, script)
        # Never wildcard-delete other mounts' pid files
        self.assertNotIn('/var/run/mount.davfs/*.pid', script)

    def test_share_mount_failure_serial_scanner_whitelists_and_caps(self):
        with tempfile.TemporaryDirectory() as td:
            slog = Path(td) / 'serial.log'
            slog.write_text(
                'booting...\n'
                'gold-share-mount-failed: agent-in\n'
                'gold-share-mount-failed: spoofed-name\n'
                'gold-share-mount-failed: agent-in\n'
                'gold-share-mount-failed: agent-out\n',
                encoding='utf-8',
            )
            off, fails = debian_launcher._scan_serial_for_share_mount_failures(
                slog, 0, {'agent-in', 'agent-out'}, [],
            )
            self.assertGreater(off, 0)
            self.assertEqual(fails, ['agent-in', 'agent-out'])


class AddonBridgeWindowsCrossPlatformTests(unittest.TestCase):
    def test_safe_extract_binary_crlf_0x1a_and_reserved_names(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            # Payload containing CRLF and 0x1A (Ctrl-Z EOF in Windows text mode!)
            binary_blob = b'line1\r\n\x1a\x00line2\r\n\x1aend'
            tar_ok = td_p / 'ok.tar.gz'
            _make_tarball(tar_ok, 'goldvmmanager-mailbox-v1.0.7', {
                'release.json': json.dumps({'version': '1.0.7'}).encode('utf-8'),
                'installer/entry.py': b'print("ok")\n',
                'data.bin': binary_blob,
            })
            dest = td_p / 'out'
            root_dir, ver = addon_bridge.safe_extract_and_check(tar_ok, dest, min_version='1.0.7')
            self.assertEqual(ver, '1.0.7')
            self.assertEqual((Path(root_dir) / 'data.bin').read_bytes(), binary_blob)

            # Reserved Windows device name inside tarball MUST be rejected
            tar_bad = td_p / 'bad.tar.gz'
            _make_tarball(tar_bad, 'goldvmmanager-mailbox-v1.0.7', {
                'release.json': json.dumps({'version': '1.0.7'}).encode('utf-8'),
                'installer/entry.py': b'print("ok")\n',
                'sub/COM¹.txt': b'evil',
            })
            with self.assertRaises(addon_bridge.AddonError) as ctx:
                addon_bridge.safe_extract_and_check(tar_bad, td_p / 'out_bad', min_version='1.0.7')
            self.assertEqual(ctx.exception.code, 'unsafe_archive')

    def test_windows_pointer_resolution_valid_and_invalid(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / 'GoldVMManager-Mailbox'
            root.mkdir()
            pcompat.harden_private_path(root, is_dir=True)
            rel_name = 'v1.0.7.k3x_9a12'
            ep = root / 'releases' / rel_name / 'installer' / 'entry.py'
            ep.parent.mkdir(parents=True)
            ep.write_text('print("{}")\n', encoding='utf-8')
            ptr = root / addon_bridge.WIN_POINTER_FILENAME

            # Valid with random suffix + CRLF
            ptr.write_bytes((rel_name + '\r\n').encode('ascii'))
            resolved = addon_bridge._read_windows_release_pointer(root)
            self.assertEqual(resolved, ep)

            # Reject BOM
            ptr.write_bytes(b'\xef\xbb\xbf' + rel_name.encode('ascii'))
            self.assertIsNone(addon_bridge._read_windows_release_pointer(root))

            # Reject traversal / bad format
            for bad in (b'../evil', b'v1.0.7\nextra', b'v1.0', b'v1.0.7.' + b'a' * 30):
                ptr.write_bytes(bad)
                self.assertIsNone(addon_bridge._read_windows_release_pointer(root))

    def test_license_pick_rejects_unc_and_device_paths(self):
        for bad in (r'\\attacker\share\lic.gvmlic', '//attacker/share/lic.gvmlic', r'\\?\C:\lic.gvmlic', r'\\.\PhysicalDrive0'):
            with self.subTest(bad=bad):
                self.assertFalse(pcompat.is_local_drive_path(bad))
                with self.assertRaises(addon_bridge.AddonError) as ctx:
                    addon_bridge.read_regular_license_file(bad)
                self.assertEqual(ctx.exception.code, 'invalid_license_file')

    def test_compute_alias_candidate_sanitizes_windows_reserved_vm_names(self):
        with tempfile.TemporaryDirectory() as td:
            svc = addon_bridge.AddonUpgradeService(
                lambda _n, default=None: default if default is not None else {},
                lambda _n, _v: None,
                lambda _n: None,
                home_dir=td,
            )
            with mock.patch.object(pcompat, 'IS_WINDOWS', True):
                for bad_vm in ('con', 'NUL', 'a.', 'com1'):
                    _, alias = svc._compute_alias_candidate('debian', bad_vm, f'id-{bad_vm}')
                    self.assertTrue(alias.startswith('vm-'), (bad_vm, alias))
                _, ok_alias = svc._compute_alias_candidate('debian', 'dev-box', 'id-ok')
                self.assertEqual(ok_alias, 'dev-box')

    def test_status_returns_supported_and_platform(self):
        with tempfile.TemporaryDirectory() as td:
            svc = addon_bridge.AddonUpgradeService(
                lambda _n, default=None: default if default is not None else {},
                lambda _n, _v: None,
                lambda _n: None,
                home_dir=td,
            )
            st = svc.status()
            self.assertTrue(st['ok'])
            self.assertTrue(st['supported'])
            self.assertEqual(st['platform'], 'windows' if pcompat.IS_WINDOWS else 'macos')

    def test_kat_rejects_always_zero_stub_and_accepts_real_ssh_keygen(self):
        # 1. Always-0 fake stub MUST fail negative KAT check!
        with tempfile.TemporaryDirectory() as td:
            stub = Path(td) / ('fake_kg.bat' if pcompat.IS_WINDOWS else 'fake_kg.sh')
            if pcompat.IS_WINDOWS:
                stub.write_text('@echo off\r\nexit /b 0\r\n', encoding='ascii')
            else:
                stub.write_text('#!/bin/sh\nexit 0\n', encoding='ascii')
                os.chmod(stub, 0o755)
            self.assertFalse(addon_bridge._verify_ssh_keygen_kat(stub))

        # 2. Real system ssh-keygen on macOS passes both positive & negative KAT
        if not pcompat.IS_WINDOWS and Path('/usr/bin/ssh-keygen').is_file():
            self.assertTrue(addon_bridge._verify_ssh_keygen_kat('/usr/bin/ssh-keygen'))

    def test_windows_minimal_env_preserves_systemroot_and_appdata(self):
        with mock.patch.object(pcompat, 'IS_WINDOWS', True):
            with mock.patch.dict(os.environ, {'SYSTEMROOT': r'C:\Windows', 'APPDATA': r'C:\Users\u\AppData\Roaming', 'LOCALAPPDATA': r'C:\Users\u\AppData\Local'}):
                env = addon_bridge.minimal_env(home=r'C:\Users\u', tmpdir=r'C:\Temp')
                self.assertEqual(env['SYSTEMROOT'], r'C:\Windows')
                self.assertEqual(env['APPDATA'], r'C:\Users\u\AppData\Roaming')
                self.assertEqual(env['LOCALAPPDATA'], r'C:\Users\u\AppData\Local')
                self.assertEqual(env['NoDefaultCurrentDirectoryInExePath'], '1')
                self.assertEqual(env['PYTHONUTF8'], '1')


class ProgramCsContractStaticTests(unittest.TestCase):
    def test_program_cs_enforces_post_bearer_origin_creem_and_nonce(self):
        src = (ROOT / 'windows' / 'GoldVMManager' / 'Program.cs').read_text(encoding='utf-8')
        self.assertIn('--emit-native-nonce', src)
        self.assertIn('Authorization = new AuthenticationHeaderValue("Bearer"', src)
        self.assertIn('TryAddWithoutValidation("Origin", Program.ControllerOrigin)', src)
        self.assertIn('X-Gold-Native-Nonce', src)
        self.assertIn('UseProxy = false', src)
        self.assertIn('AllowAutoRedirect = false', src)
        self.assertIn('UseCookies = false', src)
        self.assertIn('www.creem.io', src)
        self.assertIn('goldvmmanager.com', src)
        self.assertIn('IsWebMessageEnabled = true', src)

    def test_addon_bridge_js_hides_restore_btn_when_unsupported_and_supports_webview2(self):
        js = (ROOT / 'static' / 'addon-bridge.js').read_text(encoding='utf-8')
        self.assertIn('if (st.supported === false)', js)
        self.assertIn('restoreBtn.hidden = true', js)
        self.assertIn('browser.chrome?.webview', js)
        self.assertIn('openExternalCheckout', js)
        self.assertIn('pickLicenseFile', js)


class WindowsControllerNativeNonceTests(unittest.TestCase):
    def test_windows_license_pick_requires_native_nonce(self):
        ctrl = mock.MagicMock()
        ctrl.addon = mock.MagicMock()
        ctrl.addon.status.return_value = {'ok': True, 'supported': True, 'platform': 'windows', 'installed': False}
        ctrl.addon_action.return_value = {'ok': True, 'pick_id': 'p1'}

        srv = manager.AppServer(('127.0.0.1', 0), ctrl, token='tok123456', instance='inst1', native_nonce='nonce-xyz')
        t = threading.Thread(target=srv.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            origin = f'http://127.0.0.1:{port}'
            with mock.patch.object(pcompat, 'IS_WINDOWS', True):
                # 1. GET /api/addon/status works on Windows
                c = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                c.request('GET', '/api/addon/status', headers={'Authorization': 'Bearer tok123456', 'Origin': origin})
                r = c.getresponse()
                body = json.loads(r.read().decode('utf-8'))
                c.close()
                self.assertEqual(r.status, 200)
                self.assertTrue(body['supported'])

                # 2. POST /api/addon/license-pick WITHOUT X-Gold-Native-Nonce -> 403
                c = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                c.request(
                    'POST', '/api/addon/license-pick',
                    body=json.dumps({'path': r'C:\a.gvmlic'}).encode('utf-8'),
                    headers={'Authorization': 'Bearer tok123456', 'Origin': origin, 'Content-Type': 'application/json'},
                )
                r = c.getresponse()
                err = json.loads(r.read().decode('utf-8'))
                c.close()
                self.assertEqual(r.status, 403)
                self.assertEqual(err['code'], 'native_nonce_required')

                # 3. POST /api/addon/license-pick WITH valid X-Gold-Native-Nonce -> 200
                c = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                c.request(
                    'POST', '/api/addon/license-pick',
                    body=json.dumps({'path': r'C:\a.gvmlic'}).encode('utf-8'),
                    headers={
                        'Authorization': 'Bearer tok123456',
                        'Origin': origin,
                        'Content-Type': 'application/json',
                        'X-Gold-Native-Nonce': 'nonce-xyz',
                    },
                )
                r = c.getresponse()
                ok = json.loads(r.read().decode('utf-8'))
                c.close()
                self.assertEqual(r.status, 200)
                self.assertEqual(ok['pick_id'], 'p1')
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == '__main__':
    unittest.main()
