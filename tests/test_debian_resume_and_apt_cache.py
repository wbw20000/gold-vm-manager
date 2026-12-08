"""Comprehensive tests for PLAN_004 v2.1:
- Safe cross-platform HTTP Range resume for Debian cloud images
- Zero-trust persistent APT .deb cache (macOS virtiofs + Windows 4 GiB qcow2)
- Whitelist cache clear API & concurrency locking
- Runtime VM isolation & diagnostics telemetry
"""
from __future__ import annotations

import errno
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import urllib.error

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import debian_artifacts as artifacts
import debian_builder
import debian_engine
import debian_launcher
import diagnostics as diag
import platform_compat as pcompat


class _FakeHTTPResp:
    def __init__(
        self,
        data: bytes,
        *,
        status: int = 200,
        headers: dict | None = None,
        url: str = 'https://cloud.debian.org/images/cloud/trixie/20261130-2678/debian-13-genericcloud-arm64-20261130-2678.tar.xz',
        fail_after: int | None = None,
        fail_exc: BaseException | None = None,
    ) -> None:
        self._data = data
        self._pos = 0
        self.status = status
        self.headers = dict(headers) if headers is not None else {'Content-Length': str(len(data))}
        self._url = url
        self._fail_after = fail_after
        self._fail_exc = fail_exc
        self.read_calls = 0

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def geturl(self):
        return self._url

    def read(self, n: int = -1) -> bytes:
        self.read_calls += 1
        if self._fail_after is not None and self._pos >= self._fail_after:
            raise self._fail_exc or ConnectionResetError(errno.ECONNRESET, 'reset mid-stream')
        if n < 0:
            chunk = self._data[self._pos:]
        else:
            limit = n
            if self._fail_after is not None and self._pos + limit > self._fail_after:
                limit = max(1, self._fail_after - self._pos)
            chunk = self._data[self._pos:self._pos + limit]
        self._pos += len(chunk)
        return chunk


class TestDebianResumePrimitives(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()
        self.payload = (b'GoldVMManager-Debian13-Payload-' * 6000)[:131072]  # 128 KiB
        self.sha = hashlib.sha256(self.payload).hexdigest()
        self.tiny = artifacts.PinnedArtifact(
            key='debian-13-genericcloud-arm64',
            version='13-test',
            url='https://cloud.debian.org/images/cloud/trixie/20261130-2678/debian-13-genericcloud-arm64-20261130-2678.tar.xz',
            size_bytes=len(self.payload),
            sha256=self.sha,
            filename='debian-13-genericcloud-arm64-20261130-2678.tar.xz',
            allowed_hosts=('cloud.debian.org',),
        )

    def tearDown(self):
        self._tmp.cleanup()

    def test_extra_headers_allowlist_and_header_validators(self):
        with self.assertRaises(ValueError):
            artifacts.pinned_urlopen(self.tiny, extra_headers={'Authorization': 'Bearer secret'})
        with self.assertRaises(ValueError):
            artifacts.pinned_urlopen(self.tiny, extra_headers={'Range': 'bytes=0-\r\nX-Injected: 1'})

        self.assertEqual(artifacts.validate_strong_etag('"abc-123"'), '"abc-123"')
        with self.assertRaises(artifacts.DebianArtifactError):
            artifacts.validate_strong_etag('W/"weak"')
        with self.assertRaises(artifacts.DebianArtifactError):
            artifacts.validate_strong_etag('unquoted')

        # Identity encoding works with BOTH dict and HTTPMessage
        artifacts.validate_identity_encoding({'Content-Encoding': 'identity'})
        with self.assertRaises(artifacts.DebianArtifactError):
            artifacts.validate_identity_encoding({'Content-Encoding': 'gzip'})
        msg = http.client.HTTPMessage()
        msg.add_header('Content-Encoding', 'br')
        with self.assertRaises(artifacts.DebianArtifactError):
            artifacts.validate_identity_encoding(msg)

        # Reject multipart/byteranges
        with self.assertRaises(artifacts.DebianArtifactError):
            artifacts.validate_not_multipart({'Content-Type': 'multipart/byteranges; boundary=abc'})

        # Content-Range strict fullmatch
        self.assertEqual(
            artifacts.validate_content_range({'Content-Range': 'bytes 100-199/200'}, expected_offset=100, expected_total=200),
            (100, 199, 200),
        )
        for bad in (
            'bytes 99-199/200',
            'bytes 100-198/200',
            'bytes 100-199/201',
            'bytes 100-199/*',
            'items 100-199/200',
        ):
            with self.assertRaises(artifacts.DebianArtifactError):
                artifacts.validate_content_range({'Content-Range': bad}, expected_offset=100, expected_total=200)

    def test_cross_source_206_resume_and_exact_size_promotion(self):
        sdir = self.root / 'cross-source'
        sdir.mkdir(mode=0o700)
        cut = 40960
        seen_headers: list[dict | None] = []
        seen_urls: list[str] = []

        def fake_open(art, **kw):
            seen_urls.append(art.url)
            seen_headers.append(kw.get('extra_headers'))
            if len(seen_urls) == 1:
                # Mirror drops mid-stream after 40 KiB
                return _FakeHTTPResp(
                    self.payload, status=200, url=art.url,
                    headers={'Content-Length': str(len(self.payload))},
                    fail_after=cut, fail_exc=ConnectionResetError(errno.ECONNRESET, 'reset'),
                )
            # Official resumes from offset=40960 with 206
            self.assertEqual(kw.get('extra_headers'), {'Range': f'bytes={cut}-'})
            tail = self.payload[cut:]
            return _FakeHTTPResp(
                tail, status=206, url=art.url,
                headers={
                    'Content-Length': str(len(tail)),
                    'Content-Range': f'bytes {cut}-{len(self.payload) - 1}/{len(self.payload)}',
                    'Content-Encoding': 'identity',
                },
            )

        rinfo: dict = {}
        with patch.object(artifacts, 'DEBIAN_13_IMAGE', self.tiny), \
                patch.object(artifacts, 'pinned_urlopen', side_effect=fake_open):
            out_path, src = debian_builder.ensure_debian_base_tar(
                sdir, mirror='ustc', return_source=True, resume_info_out=rinfo,
            )
        self.assertEqual(src, 'official')
        self.assertTrue(rinfo.get('resumed'))
        self.assertEqual(out_path.read_bytes(), self.payload)
        self.assertEqual(len(seen_urls), 2)
        self.assertTrue(seen_urls[0].startswith('https://mirrors.ustc.edu.cn/'))
        self.assertEqual(seen_urls[1], self.tiny.url)
        part_p, meta_p, _ = artifacts.part_paths(artifacts.cache_dir(sdir), self.tiny)
        self.assertFalse(part_p.exists())
        self.assertFalse(meta_p.exists())

        # Exact-size .part already on disk promotes with ZERO network calls
        sdir2 = self.root / 'exact-part'
        sdir2.mkdir(mode=0o700)
        cdir2 = artifacts.cache_dir(sdir2)
        debian_builder.registry.private_dir(artifacts.debian_root(sdir2))
        debian_builder.registry.private_dir(cdir2)
        part2, meta2, _ = artifacts.part_paths(cdir2, self.tiny)
        part2.write_bytes(self.payload)
        pcompat.harden_private_path(part2, is_dir=False)
        artifacts.write_part_meta(meta2, self.tiny, len(self.payload))
        rinfo2: dict = {}
        with patch.object(artifacts, 'DEBIAN_13_IMAGE', self.tiny), \
                patch.object(artifacts, 'pinned_urlopen', side_effect=AssertionError('must not hit network')):
            out2, src2 = debian_builder.ensure_debian_base_tar(
                sdir2, mirror='official', return_source=True, resume_info_out=rinfo2,
            )
        self.assertEqual(src2, 'cache')
        self.assertTrue(rinfo2.get('resumed'))
        self.assertEqual(out2.read_bytes(), self.payload)
        self.assertFalse(part2.exists())

    def test_416_retry_200_downgrade_unsolicited_206_and_polluted_prefix_self_heal(self):
        # 1. 416 -> truncate & retry from 0 on same candidate
        sdir = self.root / 'r416'
        sdir.mkdir(mode=0o700)
        cdir = artifacts.cache_dir(sdir)
        debian_builder.registry.private_dir(artifacts.debian_root(sdir))
        debian_builder.registry.private_dir(cdir)
        part, meta, _ = artifacts.part_paths(cdir, self.tiny)
        part.write_bytes(self.payload[:30000])
        pcompat.harden_private_path(part, is_dir=False)
        artifacts.write_part_meta(meta, self.tiny, 30000)
        calls: list[dict | None] = []

        def fake_416(art, **kw):
            calls.append(kw.get('extra_headers'))
            if len(calls) == 1:
                raise urllib.error.HTTPError(art.url, 416, 'Range Not Satisfiable', {}, None)
            return _FakeHTTPResp(self.payload, status=200, url=art.url)

        with patch.object(artifacts, 'DEBIAN_13_IMAGE', self.tiny), \
                patch.object(artifacts, 'pinned_urlopen', side_effect=fake_416):
            p = debian_builder.ensure_debian_base_tar(sdir, mirror='official')
        self.assertEqual(p.read_bytes(), self.payload)
        self.assertEqual(calls, [{'Range': 'bytes=30000-'}, None])

        # 2. HTTP 200 downgrade when Range sent + verified_offset truncation (disk 50k > meta 30k)
        sdir2 = self.root / 'r200'
        sdir2.mkdir(mode=0o700)
        cdir2 = artifacts.cache_dir(sdir2)
        debian_builder.registry.private_dir(artifacts.debian_root(sdir2))
        debian_builder.registry.private_dir(cdir2)
        part2, meta2, _ = artifacts.part_paths(cdir2, self.tiny)
        part2.write_bytes(self.payload[:50000])
        pcompat.harden_private_path(part2, is_dir=False)
        artifacts.write_part_meta(meta2, self.tiny, 30000)
        seen_hdr2: list[dict | None] = []
        rinfo2: dict = {}

        def fake_200(art, **kw):
            seen_hdr2.append(kw.get('extra_headers'))
            return _FakeHTTPResp(self.payload, status=200, url=art.url)

        with patch.object(artifacts, 'DEBIAN_13_IMAGE', self.tiny), \
                patch.object(artifacts, 'pinned_urlopen', side_effect=fake_200):
            p2 = debian_builder.ensure_debian_base_tar(sdir2, mirror='official', resume_info_out=rinfo2)
        self.assertEqual(seen_hdr2, [{'Range': 'bytes=30000-'}])
        self.assertFalse(rinfo2.get('resumed'))
        self.assertEqual(p2.read_bytes(), self.payload)

        # 3. Unsolicited 206 when offset == 0 -> refused
        sdir3 = self.root / 'unsolicited206'
        sdir3.mkdir(mode=0o700)
        with patch.object(artifacts, 'DEBIAN_13_IMAGE', self.tiny), \
                patch.object(artifacts, 'pinned_urlopen', return_value=_FakeHTTPResp(
                    self.payload, status=206, headers={'Content-Range': f'bytes 0-{len(self.payload)-1}/{len(self.payload)}'},
                )):
            with self.assertRaises(artifacts.DebianArtifactError) as ctx:
                debian_builder.ensure_debian_base_tar(sdir3, mirror='official')
        self.assertEqual(ctx.exception.code, 'debian_bad_response')

        # 4. Polluted prefix self-healing (R2-3): retries ONCE on current candidate without falling back
        sdir4 = self.root / 'polluted'
        sdir4.mkdir(mode=0o700)
        cdir4 = artifacts.cache_dir(sdir4)
        debian_builder.registry.private_dir(artifacts.debian_root(sdir4))
        debian_builder.registry.private_dir(cdir4)
        part4, meta4, _ = artifacts.part_paths(cdir4, self.tiny)
        part4.write_bytes(b'X' * 30000)  # Corrupted prefix
        pcompat.harden_private_path(part4, is_dir=False)
        artifacts.write_part_meta(meta4, self.tiny, 30000)
        urls4: list[str] = []
        hdrs4: list[dict | None] = []

        def fake_polluted(art, **kw):
            urls4.append(art.url)
            hdrs4.append(kw.get('extra_headers'))
            if len(urls4) == 1:
                tail = self.payload[30000:]
                return _FakeHTTPResp(
                    tail, status=206, url=art.url,
                    headers={
                        'Content-Length': str(len(tail)),
                        'Content-Range': f'bytes 30000-{len(self.payload)-1}/{len(self.payload)}',
                    },
                )
            return _FakeHTTPResp(self.payload, status=200, url=art.url)

        with patch.object(artifacts, 'DEBIAN_13_IMAGE', self.tiny), \
                patch.object(artifacts, 'pinned_urlopen', side_effect=fake_polluted):
            p4, src4 = debian_builder.ensure_debian_base_tar(sdir4, mirror='ustc', return_source=True)
        self.assertEqual(src4, 'ustc')  # Stayed on USTC without needing fallback!
        self.assertEqual(p4.read_bytes(), self.payload)
        self.assertEqual(hdrs4, [{'Range': 'bytes=30000-'}, None])
        self.assertTrue(all(u.startswith('https://mirrors.ustc.edu.cn/') for u in urls4))

    def test_part_lock_and_symlink_hardlink_rejected(self):
        sdir = self.root / 'lock-test'
        sdir.mkdir(mode=0o700)
        cdir = artifacts.cache_dir(sdir)
        debian_builder.registry.private_dir(artifacts.debian_root(sdir))
        debian_builder.registry.private_dir(cdir)
        part_p, _meta_p, lock_p = artifacts.part_paths(cdir, self.tiny)

        # Single-writer self-enforced part.lock
        with pcompat.file_lock(lock_p, blocking=False):
            with patch.object(artifacts, 'DEBIAN_13_IMAGE', self.tiny):
                with self.assertRaises(artifacts.DebianArtifactError) as ctx:
                    debian_builder.ensure_debian_base_tar(sdir, mirror='official')
        self.assertEqual(ctx.exception.code, 'build_in_progress')

        if not pcompat.IS_WINDOWS:
            # Symlink .part rejected
            victim = self.root / 'victim'
            victim.write_bytes(b'secret')
            part_p.symlink_to(victim)
            with patch.object(artifacts, 'DEBIAN_13_IMAGE', self.tiny):
                with self.assertRaises(artifacts.DebianArtifactError) as ctx:
                    debian_builder.ensure_debian_base_tar(sdir, mirror='official')
            self.assertEqual(ctx.exception.code, 'unsafe_partial_file')
            part_p.unlink()

            # Hardlink .part (st_nlink == 2) rejected
            other = self.root / 'other-link'
            other.write_bytes(b'hello')
            os.link(other, part_p)
            with patch.object(artifacts, 'DEBIAN_13_IMAGE', self.tiny):
                with self.assertRaises(artifacts.DebianArtifactError) as ctx:
                    debian_builder.ensure_debian_base_tar(sdir, mirror='official')
            self.assertEqual(ctx.exception.code, 'unsafe_partial_file')


class TestZeroTrustAptCache(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()

    def tearDown(self):
        self._tmp.cleanup()

    def _make_posix_tool_shims(self, bin_dir: Path) -> None:
        bin_dir.mkdir(parents=True, exist_ok=True)
        # Portable GNU-compatible stat -c %s, sha256sum, cp --no-dereference, df -Pk
        (bin_dir / 'stat').write_text(
            f'#!/usr/bin/env bash\nexec "{sys.executable}" -c "import os,sys; print(os.lstat(sys.argv[1]).st_size)" "$3"\n',
            encoding='utf-8',
        )
        (bin_dir / 'sha256sum').write_text(
            f'#!/usr/bin/env bash\nexec "{sys.executable}" -c "import hashlib,sys; print(hashlib.sha256(open(sys.argv[1], \'rb\').read()).hexdigest(), sys.argv[1])" "$1"\n',
            encoding='utf-8',
        )
        (bin_dir / 'cp').write_text(
            '#!/usr/bin/env bash\nif [ "$1" = "--no-dereference" ]; then shift; fi\nif [ "$1" = "--" ]; then shift; fi\nexec /bin/cp -P "$1" "$2"\n',
            encoding='utf-8',
        )
        for tool in ('stat', 'sha256sum', 'cp'):
            os.chmod(bin_dir / tool, 0o755)

    @unittest.skipIf(pcompat.IS_WINDOWS, 'POSIX bash harness')
    def test_p0_1_tampered_same_size_deb_rejected_and_stage_out_works(self):
        """P0-1: 1-byte flipped same-size .deb is deleted from cache, NEVER reaches archives, rejected>=1."""
        bin_dir = self.root / 'bin'
        self._make_posix_tool_shims(bin_dir)
        mnt_dir = self.root / 'cache-mnt'
        arch_dir = self.root / 'apt-archives'
        stage_dir = self.root / 'apt-stage'
        mnt_dir.mkdir(mode=0o700)
        arch_dir.mkdir(mode=0o700)

        good_name = 'openbox_3.6.1-12_arm64.deb'
        good_bytes = b'GOOD-DEB-PAYLOAD-0123456789' * 20
        good_sha = hashlib.sha256(good_bytes).hexdigest()

        bad_name = 'tint2_17.0.1-1.2_arm64.deb'
        bad_orig = b'ORIG-DEB-PAYLOAD-ABCDEFGHIJ' * 20
        bad_sha = hashlib.sha256(bad_orig).hexdigest()
        bad_flipped = b'X' + bad_orig[1:]  # Exact same byte size, 1 byte flipped!
        self.assertEqual(len(bad_flipped), len(bad_orig))

        miss_name = 'chromium_135.0-1_arm64.deb'
        miss_bytes = b'FRESHLY-DOWNLOADED-BY-APT!' * 30
        miss_sha = hashlib.sha256(miss_bytes).hexdigest()

        # Populate untrusted cache mount: 1 valid, 1 same-size tampered, 1 stale old version, 1 symlink, 1 subdir
        (mnt_dir / good_name).write_bytes(good_bytes)
        (mnt_dir / bad_name).write_bytes(bad_flipped)
        (mnt_dir / 'oldpkg_1.0-1_arm64.deb').write_bytes(b'stale')
        (mnt_dir / 'rogue-dir').mkdir()
        (mnt_dir / 'rogue-dir' / 'x').write_bytes(b'nope')
        (mnt_dir / 'evil_1.0-1_arm64.deb').symlink_to('/etc/hosts')

        # Stub apt-get --print-uris returning signed index manifest
        (bin_dir / 'apt-get').write_text(
            '#!/usr/bin/env bash\n'
            f"echo \"'https://deb.debian.org/debian/pool/{good_name}' {good_name} {len(good_bytes)} SHA256:{good_sha}\"\n"
            f"echo \"'https://deb.debian.org/debian/pool/{bad_name}' {bad_name} {len(bad_orig)} SHA256:{bad_sha}\"\n"
            f"echo \"'https://deb.debian.org/debian/pool/{miss_name}' {miss_name} {len(miss_bytes)} SHA256:{miss_sha}\"\n"
            "echo \"'https://deb.debian.org/debian/pool/../escape_1_arm64.deb' ../escape_1_arm64.deb 123 SHA256:" + ('a' * 64) + "\"\n",
            encoding='utf-8',
        )
        os.chmod(bin_dir / 'apt-get', 0o755)
        # Stub umount & sync to succeed without root
        (bin_dir / 'umount').write_text('#!/usr/bin/env bash\nexit 0\n', encoding='utf-8')
        os.chmod(bin_dir / 'umount', 0o755)
        (bin_dir / 'df').write_text('#!/usr/bin/env bash\necho "Filesystem 1024-blocks Used Available Capacity Mounted on"\necho "/dev/mock 4194304 100 4000000 1% /mnt"\n', encoding='utf-8')
        os.chmod(bin_dir / 'df', 0o755)

        funcs = debian_builder._build_apt_cache_shell_functions('arm64', use_serial_markers=False)
        stats_out = self.root / 'stats.txt'
        manifest = self.root / 'manifest.tsv'
        driver = self.root / 'driver.sh'
        driver.write_text(
            '#!/usr/bin/env bash\nset -euo pipefail\n'
            'emit_step() { :; }\n'
            f'emit_apt_cache_stats() {{ printf "%s %s %s\\n" "$1" "$2" "$3" > "{stats_out}"; }}\n'
            f'{funcs}\n'
            'APT_CACHE_MOUNTED=1\n'
            f'gvm_apt_cache_build_manifest "{manifest}" openbox tint2 chromium\n'
            f'gvm_apt_cache_stage_in "{manifest}"\n'
            # Simulate APT downloading the missing package after stage-in
            f'python3 -c "from pathlib import Path; Path({str(arch_dir / miss_name)!r}).write_bytes({miss_bytes!r})"\n'
            f'gvm_apt_cache_stage_out "{manifest}"\n',
            encoding='utf-8',
        )
        os.chmod(driver, 0o755)

        env = os.environ.copy()
        env['PATH'] = f'{bin_dir}:/usr/bin:/bin'
        env['GVM_APT_CACHE_MNT'] = str(mnt_dir)
        env['GVM_APT_ARCHIVES_DIR'] = str(arch_dir)
        env['GVM_APT_STAGE_DIR'] = str(stage_dir)
        res = subprocess.run(['/bin/bash', str(driver)], env=env, capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual(res.returncode, 0, msg=f'stdout={res.stdout}\nstderr={res.stderr}')

        # Assertions:
        # 1. Valid cached package reached archives; tampered package NEVER reached archives!
        self.assertTrue((arch_dir / good_name).is_file())
        self.assertEqual((arch_dir / good_name).read_bytes(), good_bytes)
        self.assertFalse((arch_dir / bad_name).exists())
        # 2. Tampered, stale, symlink, and rogue dir all deleted from cache mount
        self.assertFalse((mnt_dir / bad_name).exists())
        self.assertFalse((mnt_dir / 'oldpkg_1.0-1_arm64.deb').exists())
        self.assertFalse((mnt_dir / 'rogue-dir').exists())
        self.assertFalse((mnt_dir / 'evil_1.0-1_arm64.deb').is_symlink())
        # 3. Newly downloaded miss_name staged out cleanly with zero .tmp.* leftovers
        self.assertTrue((mnt_dir / miss_name).is_file())
        self.assertEqual((mnt_dir / miss_name).read_bytes(), miss_bytes)
        self.assertEqual(list(mnt_dir.glob('.tmp.*')), [])
        # 4. Stats accurately report hits=1, rejected=1, fallback=0
        self.assertEqual(stats_out.read_text(encoding='utf-8').strip(), '1 1 0')

    @unittest.skipIf(pcompat.IS_WINDOWS, 'POSIX bash harness')
    def test_p1_1_windows_cache_disk_5way_fail_closed_never_calls_mkfs(self):
        """P1-1: Verify all 5 fail-closed cases NEVER invoke mkfs.ext4, and valid empty disk formats WITHOUT -F."""
        funcs = debian_builder._build_apt_cache_shell_functions('amd64', use_serial_markers=True)
        # Also verify builder script syntax
        full_script = debian_builder._build_builder_script(
            proxy_port=7897, mirror='ustc', guest_arch='amd64',
            use_serial_markers=True, build_nonce='a' * 32, apt_cache_enabled=True,
        )
        syn = subprocess.run(['/bin/bash', '-n'], input=full_script, text=True, capture_output=True, check=False)
        self.assertEqual(syn.returncode, 0, msg=syn.stderr)

        scenarios = [
            ('missing_by_id', {'link': False}),
            ('wrong_size', {'link': True, 'size': '1073741824'}),
            ('has_partitions', {'link': True, 'children': 'vdb\nvdb1'}),
            ('has_gpt_pttype', {'link': True, 'blkid_rc': 0, 'blkid_out': 'PTTYPE=gpt\nTYPE=ext4\nLABEL=GVM_APTCACHE'}),
            ('wrong_fs_label', {'link': True, 'blkid_rc': 0, 'blkid_out': 'TYPE=ext4\nLABEL=OTHER'}),
            ('already_mounted', {'link': True, 'findmnt_s': '/mnt/other'}),
            ('is_root_disk', {'link': True, 'root_pk': 'fakeblk'}),
        ]
        for name, cfg in scenarios:
            with self.subTest(scenario=name):
                sroot = self.root / f'win5-{name}'
                bdir = sroot / 'bin'
                bdir.mkdir(parents=True)
                mkfs_log = sroot / 'mkfs.log'
                dev_file = sroot / 'fakeblk'
                dev_file.write_bytes(b'')
                link_path = sroot / 'virtio-GVMAPTCACHE'
                if cfg.get('link'):
                    link_path.symlink_to(dev_file)

                # Mock utilities; override `[ -b ... ]` via patched function copy in driver
                (bdir / 'readlink').write_text(f'#!/usr/bin/env bash\necho "{dev_file}"\n', encoding='utf-8')
                (bdir / 'findmnt').write_text(
                    '#!/usr/bin/env bash\n'
                    f'if [ "$2" = "-o" ]; then echo "/dev/vda1"; else echo "{cfg.get("findmnt_s", "")}"; fi\n',
                    encoding='utf-8',
                )
                children = cfg.get('children', 'fakeblk')
                root_pk = cfg.get('root_pk', 'vda')
                (bdir / 'lsblk').write_text(
                    '#!/usr/bin/env bash\n'
                    f'if [ "$1" = "-no" ]; then echo "{root_pk}"; exit 0; fi\n'
                    'if [ "$1" = "-dn" ]; then echo "disk"; exit 0; fi\n'
                    f'printf "{children}\\n"\n',
                    encoding='utf-8',
                )
                (bdir / 'blockdev').write_text(f'#!/usr/bin/env bash\necho "{cfg.get("size", str(debian_builder._APT_CACHE_QCOW2_BYTES))}"\n', encoding='utf-8')
                b_rc = cfg.get('blkid_rc', 2)
                b_out = cfg.get('blkid_out', '')
                (bdir / 'blkid').write_text(f'#!/usr/bin/env bash\nprintf "{b_out}"\nexit {b_rc}\n', encoding='utf-8')
                (bdir / 'mkfs.ext4').write_text(f'#!/usr/bin/env bash\necho "$@" >> "{mkfs_log}"\nexit 0\n', encoding='utf-8')
                (bdir / 'mount').write_text('#!/usr/bin/env bash\nexit 0\n', encoding='utf-8')
                (bdir / 'e2fsck').write_text('#!/usr/bin/env bash\nexit 0\n', encoding='utf-8')
                for t in ('readlink', 'findmnt', 'lsblk', 'blockdev', 'blkid', 'mkfs.ext4', 'mount', 'e2fsck'):
                    os.chmod(bdir / t, 0o755)

                # Replace `[ -b ` with `[ -e ` ONLY in test harness because non-root cannot mknod block device
                test_funcs = funcs.replace('[ -b ', '[ -e ')
                drv = sroot / 'run.sh'
                drv.write_text(
                    '#!/usr/bin/env bash\nset -euo pipefail\n'
                    'emit_step() { :; }\nemit_apt_cache_stats() { :; }\n'
                    f'{test_funcs}\n'
                    'gvm_mount_apt_cache\n'
                    'echo "MOUNTED=$APT_CACHE_MOUNTED"\n',
                    encoding='utf-8',
                )
                env = os.environ.copy()
                env['PATH'] = f'{bdir}:/usr/bin:/bin'
                env['GVM_APT_CACHE_DEV_LINK'] = str(link_path)
                env['GVM_APT_CACHE_MNT'] = str(sroot / 'mnt')
                res = subprocess.run(['/bin/bash', str(drv)], env=env, capture_output=True, text=True, timeout=15, check=False)
                self.assertEqual(res.returncode, 0, msg=res.stderr)
                self.assertIn('MOUNTED=0', res.stdout)
                self.assertFalse(mkfs_log.exists(), msg=f'mkfs.ext4 MUST NOT be called in scenario {name}')

        # Positive blank disk test: mkfs.ext4 called WITHOUT -F!
        sroot = self.root / 'win5-fresh-ok'
        bdir = sroot / 'bin'
        bdir.mkdir(parents=True)
        mkfs_log = sroot / 'mkfs.log'
        mount_log = sroot / 'mount.log'
        dev_file = sroot / 'fakeblk'
        dev_file.write_bytes(b'')
        link_path = sroot / 'virtio-GVMAPTCACHE'
        link_path.symlink_to(dev_file)
        (bdir / 'readlink').write_text(f'#!/usr/bin/env bash\necho "{dev_file}"\n', encoding='utf-8')
        (bdir / 'findmnt').write_text('#!/usr/bin/env bash\nif [ "$2" = "-o" ]; then echo "/dev/vda1"; fi\n', encoding='utf-8')
        (bdir / 'lsblk').write_text('#!/usr/bin/env bash\nif [ "$1" = "-no" ]; then echo "vda"; elif [ "$1" = "-dn" ]; then echo "disk"; else echo "fakeblk"; fi\n', encoding='utf-8')
        (bdir / 'blockdev').write_text(f'#!/usr/bin/env bash\necho "{debian_builder._APT_CACHE_QCOW2_BYTES}"\n', encoding='utf-8')
        (bdir / 'blkid').write_text('#!/usr/bin/env bash\nexit 2\n', encoding='utf-8')
        (bdir / 'mkfs.ext4').write_text(f'#!/usr/bin/env bash\necho "$@" >> "{mkfs_log}"\nexit 0\n', encoding='utf-8')
        (bdir / 'mount').write_text(f'#!/usr/bin/env bash\necho "$@" >> "{mount_log}"\nexit 0\n', encoding='utf-8')
        for t in ('readlink', 'findmnt', 'lsblk', 'blockdev', 'blkid', 'mkfs.ext4', 'mount'):
            os.chmod(bdir / t, 0o755)
        test_funcs = funcs.replace('[ -b ', '[ -e ')
        drv = sroot / 'run.sh'
        drv.write_text(
            '#!/usr/bin/env bash\nset -euo pipefail\n'
            'emit_step() { :; }\nemit_apt_cache_stats() { :; }\n'
            f'{test_funcs}\ngvm_mount_apt_cache\necho "MOUNTED=$APT_CACHE_MOUNTED"\n',
            encoding='utf-8',
        )
        env = os.environ.copy()
        env['PATH'] = f'{bdir}:/usr/bin:/bin'
        env['GVM_APT_CACHE_DEV_LINK'] = str(link_path)
        env['GVM_APT_CACHE_MNT'] = str(sroot / 'mnt')
        res = subprocess.run(['/bin/bash', str(drv)], env=env, capture_output=True, text=True, timeout=15, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertIn('MOUNTED=1', res.stdout)
        mkfs_args = mkfs_log.read_text(encoding='utf-8').strip()
        self.assertIn('-L GVM_APTCACHE', mkfs_args)
        self.assertIn('-m 0', mkfs_args)
        self.assertNotIn('-F', mkfs_args)
        self.assertIn('nodev,nosuid,noexec,discard', mount_log.read_text(encoding='utf-8'))

    def test_macos_apt_cache_subdir_and_quota_guards(self):
        sdir = self.root / 'macos-apt-guard'
        sdir.mkdir(mode=0o700)
        apt_dir = debian_builder._prepare_macos_apt_cache_dir(sdir)
        self.assertTrue(apt_dir.is_dir())
        (apt_dir / 'curl_8.12.1-1_arm64.deb').write_bytes(b'ok')
        debian_builder._check_macos_apt_cache_live(apt_dir)

        # Subdirectory inside cache triggers immediate abort during live poll and wipe on prebuild
        (apt_dir / 'sub').mkdir()
        with self.assertRaises(artifacts.DebianArtifactError) as ctx:
            debian_builder._check_macos_apt_cache_live(apt_dir)
        self.assertEqual(ctx.exception.code, 'apt_cache_quota_exceeded')
        rebuilt = debian_builder._prepare_macos_apt_cache_dir(sdir)
        self.assertEqual(list(rebuilt.iterdir()), [])

        # Non-.deb file wiped on postbuild prune
        (rebuilt / 'junk.txt').write_bytes(b'junk')
        debian_builder._postbuild_prune_macos_apt_cache(rebuilt)
        self.assertEqual(list(rebuilt.iterdir()), [])

    def test_windows_qcow2_precheck_rejects_backing_data_file_and_dirty_recreates(self):
        sdir = self.root / 'win-qcow2'
        sdir.mkdir(mode=0o700)
        cdir = artifacts.cache_dir(sdir)
        debian_builder.registry.private_dir(artifacts.debian_root(sdir))
        debian_builder.registry.private_dir(cdir)
        qcow2, dirty = debian_builder._windows_apt_cache_paths(sdir)
        qcow2.write_bytes(b'dummy')
        pcompat.harden_private_path(qcow2, is_dir=False)
        fake_qimg = self.root / 'qemu-img'

        # 1. Wrong virtual-size rejected
        with patch.object(debian_builder.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, json.dumps({'format': 'qcow2', 'virtual-size': 1234}), '')):
            self.assertFalse(debian_builder._verify_windows_apt_cache_qcow2(qcow2, qemu_img=fake_qimg, state_dir=sdir))

        # 2. Encrypted qcow2 rejected
        with patch.object(debian_builder.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, json.dumps({'format': 'qcow2', 'virtual-size': debian_builder._APT_CACHE_QCOW2_BYTES, 'encrypted': True}), '')):
            self.assertFalse(debian_builder._verify_windows_apt_cache_qcow2(qcow2, qemu_img=fake_qimg, state_dir=sdir))

        # 3. Backing-filename / data-file rejected via debian_launcher._verify_vm_qcow2_backing_chain
        with patch.object(debian_builder.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, json.dumps({'format': 'qcow2', 'virtual-size': debian_builder._APT_CACHE_QCOW2_BYTES}), '')), \
                patch.object(debian_launcher, '_verify_vm_qcow2_backing_chain', side_effect=debian_launcher.LauncherError('unsafe_backing_chain', 'bad')):
            self.assertFalse(debian_builder._verify_windows_apt_cache_qcow2(qcow2, qemu_img=fake_qimg, state_dir=sdir))

        # 4. Dirty marker forces recreate
        dirty.write_text('{"job_id":"x"}', encoding='utf-8')
        created: list[list[str]] = []

        def fake_run(cmd, **_kw):
            if cmd[1] == 'create':
                created.append(cmd)
                Path(cmd[4]).write_bytes(b'fresh')
                return subprocess.CompletedProcess(cmd, 0, '', '')
            if cmd[1] == 'info':
                return subprocess.CompletedProcess(cmd, 0, json.dumps({'format': 'qcow2', 'virtual-size': debian_builder._APT_CACHE_QCOW2_BYTES}), '')
            return subprocess.CompletedProcess(cmd, 0, '', '')

        with patch.object(debian_builder.subprocess, 'run', side_effect=fake_run), \
                patch.object(debian_launcher, '_verify_vm_qcow2_backing_chain', return_value=[{'format': 'qcow2'}]):
            res_disk = debian_builder._prepare_windows_apt_cache_disk(sdir, qemu_img=fake_qimg)
        self.assertEqual(res_disk, qcow2)
        self.assertEqual(len(created), 1)
        self.assertEqual(created[0][5], str(debian_builder._APT_CACHE_QCOW2_BYTES))
        self.assertFalse(dirty.exists())

    def test_whitelist_cache_clear_preserves_mihomo_and_enforces_locks_and_order(self):
        sdir = self.root / 'clear-cache'
        sdir.mkdir(mode=0o700)
        cdir = artifacts.cache_dir(sdir)
        debian_builder.registry.private_dir(artifacts.debian_root(sdir))
        debian_builder.registry.private_dir(cdir)

        # Populate clearable + protected files
        (cdir / 'debian-13-genericcloud-arm64-20261130-2678.tar.xz').write_bytes(b'A' * 1000)
        (cdir / 'debian-13-genericcloud-arm64.part').write_bytes(b'B' * 500)
        (cdir / 'debian-13-genericcloud-arm64.part.meta.json').write_text('{}', encoding='utf-8')
        apt_dir = cdir / 'apt-archives-arm64'
        apt_dir.mkdir(mode=0o700)
        (apt_dir / 'curl_8.0-1_arm64.deb').write_bytes(b'C' * 700)
        (cdir / 'apt-cache-amd64.qcow2').write_bytes(b'D' * 400)
        (cdir / 'apt-cache-amd64.dirty').write_text('{}', encoding='utf-8')
        # Protected assets: MUST NOT be deleted
        mihomo = cdir / 'mihomo-linux-arm64-v1.19.34.gz'
        mihomo.write_bytes(b'MIHOMO-KEEP')
        gvproxy_marker = cdir / 'gvproxy.receipt.json'
        gvproxy_marker.write_text('{"keep":true}', encoding='utf-8')

        ctrl = debian_engine.DebianController(state_dir=sdir, source_dir=Path(__file__).resolve().parent.parent)

        # 1. Busy when operations['__golden__'] is held
        with ctrl.lock:
            ctrl.operations['__golden__'] = {'action': 'build-golden'}
        try:
            with self.assertRaises(debian_engine.DebianControllerError) as ctx:
                ctrl.clear_golden_cache({})
            self.assertEqual(ctx.exception.status, 409)
            self.assertEqual(ctx.exception.code, 'busy')
        finally:
            with ctrl.lock:
                ctrl.operations.pop('__golden__', None)

        # 2. Busy when build.lock is held by another worker
        lock_path = artifacts.debian_root(sdir) / 'build.lock'
        with pcompat.file_lock(lock_path, blocking=False):
            with self.assertRaises(debian_engine.DebianControllerError) as ctx:
                ctrl.clear_golden_cache({})
            self.assertEqual(ctx.exception.status, 409)
            self.assertEqual(ctx.exception.code, 'busy')

        # 3. N2-3: PermissionError on apt-cache-amd64.qcow2 aborts immediately without deleting other files
        orig_unlink = Path.unlink
        def fail_qcow2(self_path, *a, **kw):
            if self_path.name == 'apt-cache-amd64.qcow2':
                raise PermissionError(errno.EACCES, 'locked by QEMU')
            return orig_unlink(self_path, *a, **kw)
        with patch.object(Path, 'unlink', fail_qcow2):
            with self.assertRaises(debian_engine.DebianControllerError) as ctx:
                ctrl.clear_golden_cache({})
            self.assertEqual(ctx.exception.status, 409)
            self.assertEqual(ctx.exception.code, 'busy')
        self.assertTrue((cdir / 'debian-13-genericcloud-arm64.part').exists())
        self.assertTrue((apt_dir / 'curl_8.0-1_arm64.deb').exists())

        # 4. Clean clear removes whitelisted caches & preserves mihomo + gvproxy
        res = ctrl.clear_golden_cache({})
        self.assertTrue(res['ok'])
        self.assertGreaterEqual(res['freed_bytes'], 2600)
        self.assertFalse((cdir / 'debian-13-genericcloud-arm64-20261130-2678.tar.xz').exists())
        self.assertFalse((cdir / 'debian-13-genericcloud-arm64.part').exists())
        self.assertFalse((cdir / 'apt-cache-amd64.qcow2').exists())
        self.assertFalse(apt_dir.exists())
        self.assertTrue(mihomo.is_file())
        self.assertEqual(mihomo.read_bytes(), b'MIHOMO-KEEP')
        self.assertTrue(gvproxy_marker.is_file())

    def test_runtime_vm_isolation_and_builder_qemu_cmd(self):
        # Builder QEMU argv includes discard=unmap + serial=GVMAPTCACHE and NO bootindex on cache drive
        cmd = debian_builder._build_windows_qemu_cmd(
            qemu_bin=Path('/bin/qemu'),
            ovmf_code=Path('/fw/code.fd'),
            efi=Path('/w/efi.bin'),
            disk=Path('/w/disk.qcow2'),
            seed_iso=Path('/w/seed.iso'),
            relay_port=45000,
            serial_log=Path('/w/serial.log'),
            apt_cache_disk=Path('/state/debian/cache/apt-cache-amd64.qcow2'),
        )
        joined = ' '.join(cmd)
        self.assertIn('id=aptcache,format=qcow2', joined)
        self.assertIn('discard=unmap', joined)
        self.assertIn('virtio-blk-pci,drive=aptcache,serial=GVMAPTCACHE', joined)
        self.assertNotIn('bootindex', joined)

        # Runtime Windows QEMU argv MUST NEVER contain cache disk or GVMAPTCACHE
        rt_cmd = debian_launcher.build_qemu_vm_command(
            qemu_bin=Path('/bin/qemu'),
            ovmf_code=Path('/fw/code.fd'),
            efi_vars=Path('/vm/efi.bin'),
            disk_path=Path('/vm/disk.qcow2'),
            disk_format='qcow2',
            seed_iso=Path('/vm/seed.iso'),
            secrets_iso=Path('/vm/secrets.iso'),
            mac='52:54:00:11:22:33',
            cpus=4,
            memory_mib=4096,
            relay_port=45001,
            qmp_port=45002,
            serial_log=Path('/vm/serial.log'),
        )
        rt_joined = ' '.join(rt_cmd)
        self.assertNotIn('GVMAPTCACHE', rt_joined)
        self.assertNotIn('apt-cache', rt_joined)
        self.assertNotIn('gvm-apt-cache', rt_joined)

        # Runtime macOS launcher source MUST NEVER reference gvm-apt-cache or apt-archives-arm64
        launcher_src = (Path(__file__).resolve().parent.parent / 'debian_launcher.py').read_text(encoding='utf-8')
        self.assertNotIn('gvm-apt-cache', launcher_src)
        self.assertNotIn('apt-archives-arm64', launcher_src)
        self.assertNotIn('GVMAPTCACHE', launcher_src)

    def test_serial_stats_parser_and_diagnostics_telemetry(self):
        nonce = '0123456789abcdef0123456789abcdef'
        slog = self.root / 'serial.log'
        slog.write_text(
            f'boot\nGVM_APTCACHE wrongnonce 99 99 1\nGVM_APTCACHE {nonce} 42 1 0\n',
            encoding='utf-8',
        )
        self.assertEqual(debian_builder._parse_serial_apt_cache_stats(slog, nonce), (42, 1, False))

        sdir = self.root / 'diag-sdir'
        sdir.mkdir(mode=0o700)
        status_file = sdir / 'debian' / 'golden-build.json'
        (sdir / 'debian').mkdir(mode=0o700)
        debian_builder._report_progress(
            status_file,
            job_id='12345678abcdef12',
            phase='completed',
            progress=100,
            message='done',
            started_at='2026-12-08T00:00:00Z',
            debian_image_resumed=True,
            apt_cache_enabled=True,
            apt_cache_hits=42,
            apt_cache_rejected=1,
            apt_cache_fallback=False,
        )
        summary, _prefix = diag._read_golden_build_summary(sdir)
        self.assertIsNotNone(summary)
        self.assertTrue(summary['debian_image_resumed'])
        self.assertTrue(summary['apt_cache_enabled'])
        self.assertEqual(summary['apt_cache_hits'], 42)
        self.assertEqual(summary['apt_cache_rejected'], 1)
        self.assertFalse(summary['apt_cache_fallback'])

        ok = diag.record_download_event(
            component='golden_build',
            stage='success',
            state_dir=sdir,
            debian_image_resumed=True,
            apt_cache_enabled=True,
            apt_cache_hits=42,
            apt_cache_rejected=1,
            apt_cache_fallback=False,
        )
        self.assertTrue(ok)
        ev_line = (sdir / 'logs' / diag.DOWNLOAD_LOG_NAME).read_text(encoding='utf-8').strip().splitlines()[-1]
        ev = json.loads(ev_line)
        self.assertTrue(ev['debian_image_resumed'])
        self.assertTrue(ev['apt_cache_enabled'])
        self.assertEqual(ev['apt_cache_hits'], 42)
        self.assertEqual(ev['apt_cache_rejected'], 1)
        self.assertFalse(ev['apt_cache_fallback'])


class TestClearGoldenCacheHTTPRoute(unittest.TestCase):
    class _FakeController:
        def __init__(self):
            self.calls = []
            self.busy = False

        def debian_clear_golden_cache(self, payload):
            self.calls.append(payload)
            if self.busy:
                import manager
                raise manager.AppError('busy', 'busy', 409)
            return {'ok': True, 'freed_bytes': 12345, 'removed_count': 3}

    def test_clear_golden_cache_route_requires_auth_and_dispatches(self):
        import manager
        import threading
        fake = self._FakeController()
        token = 'cache-clear-test-token-987654'
        srv = manager.AppServer(('127.0.0.1', 0), fake, token, 'cache-test-inst')
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, kwargs={'poll_interval': 0.02}, daemon=True)
        th.start()
        try:
            # 1a. Missing Origin -> 403
            conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
            conn.request('POST', '/api/debian/golden/cache/clear', body=b'{}', headers={'Content-Type': 'application/json'})
            r0 = conn.getresponse()
            r0.read()
            conn.close()
            self.assertEqual(r0.status, 403)

            # 1b. Valid Origin but missing Bearer token -> 401
            conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
            conn.request(
                'POST',
                '/api/debian/golden/cache/clear',
                body=b'{}',
                headers={
                    'Content-Type': 'application/json',
                    'Origin': f'http://127.0.0.1:{port}',
                },
            )
            r1 = conn.getresponse()
            r1.read()
            conn.close()
            self.assertEqual(r1.status, 401)

            # 2. Valid token -> 200
            conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
            conn.request(
                'POST',
                '/api/debian/golden/cache/clear',
                body=b'{}',
                headers={
                    'Content-Type': 'application/json',
                    'Authorization': f'Bearer {token}',
                    'Origin': f'http://127.0.0.1:{port}',
                },
            )
            r2 = conn.getresponse()
            body2 = json.loads(r2.read().decode('utf-8'))
            conn.close()
            self.assertEqual(r2.status, 200)
            self.assertEqual(body2, {'ok': True, 'freed_bytes': 12345, 'removed_count': 3})

            # 3. Busy -> 409
            fake.busy = True
            conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
            conn.request(
                'POST',
                '/api/debian/golden/cache/clear',
                body=b'{}',
                headers={
                    'Content-Type': 'application/json',
                    'Authorization': f'Bearer {token}',
                    'Origin': f'http://127.0.0.1:{port}',
                },
            )
            r3 = conn.getresponse()
            body3 = json.loads(r3.read().decode('utf-8'))
            conn.close()
            self.assertEqual(r3.status, 409)
            self.assertEqual(body3.get('code'), 'busy')
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == '__main__':
    unittest.main()
