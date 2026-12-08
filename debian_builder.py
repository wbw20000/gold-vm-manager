#!/usr/bin/env python3
"""Reproducible builder for the Gold Debian 13 ARM64 + Claude Desktop golden template.

Downloads (or verifies a locally staged) official Debian 13 genericcloud ARM64 image,
installs Openbox + TigerVNC + tigervnc-tools + Chromium + tint2 + lxterminal + Noto CJK
+ official Anthropic signed APT claude-desktop + Claude Code CLI inside an isolated VZ boot,
verifies clean guest poweroff (exit code 0) + post-sync BUILD_OK, and atomically publishes
the new immutable generation to STATE_DIR/debian/golden/.

No import side effects; never touches ~/.tart/vms or host credentials.
"""
from __future__ import annotations

import argparse
import base64
from collections import deque
from datetime import datetime, timezone
import errno
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import traceback
import urllib.error
import urllib.parse

import debian_artifacts as artifacts
import debian_launcher
import debian_policy
import debian_registry
import diagnostics as diag
import iso9660_builder
import managed_registry as registry
import platform_compat as pcompat
import qemu_net_relay

GUEST_MAC = '52:54:00:12:34:5e'
DEFAULT_BUILD_TIMEOUT_SECONDS = 1800
MIN_BUILD_TIMEOUT_SECONDS = 300
MAX_BUILD_TIMEOUT_SECONDS = 7200
MAX_PRESERVED_LOG_BYTES = 1024 * 1024
_SPARSE_CHUNK_SIZE = 64 * 1024
_ZERO_CHUNK = b'\x00' * _SPARSE_CHUNK_SIZE
_MAX_FRAMES_PER_POLL = 64
_PREFLIGHT_HOSTS = ('deb.debian.org', 'security.debian.org', 'downloads.claude.ai', 'claude.ai')
_NETWORK_BLOCK_ABORT_SECONDS = 90.0
_STALL_ABORT_SECONDS = 360.0
_PROXY_PREFLIGHT_CONNECT_TIMEOUT_SECONDS = 5.0
_PROXY_PREFLIGHT_TIMEOUT_SECONDS = 12.0
_MIRROR_CONNECT_TIMEOUT_SECONDS = 30
_OFFICIAL_CONNECT_TIMEOUT_SECONDS = 60
_MIRROR_MIN_RATE_BYTES = 256 * 1024
_MIRROR_SLOW_WINDOW_SECONDS = 60.0
_PART_FSYNC_INTERVAL_BYTES = 8 * 1024 * 1024
_APT_CACHE_ARM64_DIR_NAME = 'apt-archives-arm64'
_APT_CACHE_AMD64_QCOW2_NAME = 'apt-cache-amd64.qcow2'
_APT_CACHE_AMD64_DIRTY_NAME = 'apt-cache-amd64.dirty'
_APT_CACHE_QCOW2_BYTES = 4 * 1024 * 1024 * 1024
_APT_CACHE_MACOS_PREBUILD_MAX_BYTES = int(1.5 * 1024 * 1024 * 1024)
_APT_CACHE_MACOS_LIVE_MAX_BYTES = 2 * 1024 * 1024 * 1024
_APT_CACHE_MACOS_MAX_ENTRIES = 10000
_APT_DEB_FILENAME_RE = re.compile(
    r'^[a-z0-9][a-z0-9.+-]+_[A-Za-z0-9.+~-]+(?:%3a[A-Za-z0-9.+~-]+)?_(arm64|amd64|all)\.deb$'
)
_APT_CACHE_STATS_RE = re.compile(r'^([0-9]{1,6})\s+([0-9]{1,6})\s+([01])$')
_FALLBACK_ARTIFACT_ERROR_CODES = frozenset({
    'disallowed_redirect',
    'debian_size_exceeded',
    'debian_digest_mismatch',
    'debian_short_read',
    'debian_mirror_slow',
    'debian_bad_response',
    'debian_bad_content_range',
})
_DELETE_PART_ERROR_CODES = frozenset({
    'debian_digest_mismatch',
    'debian_size_exceeded',
    'debian_bad_content_range',
    'debian_disk_write_failed',
    'debian_partial_changed',
})


BUILD_STAGE_LABELS = {
    'setup': '初始化',
    'gui_deps': '桌面与 Chromium 依赖安装',
    'signing_key': 'Anthropic 签名密钥下载或校验',
    'claude_desktop': 'Claude Desktop 软件包安装',
    'claude_cli': 'Claude Code CLI 安装及收尾',
}
_GUEST_EXIT_HINTS = {
    '6': '，可能原因：DNS 解析失败',
    '7': '，可能原因：无法连接目标服务器',
    '22': '，可能原因：服务器返回 HTTP 错误',
    '28': '，可能原因：网络请求超时',
    '35': '，可能原因：TLS/SSL 握手失败',
    '100': '，可能原因：APT 软件包下载或安装失败',
    '124': '，可能原因：阶段执行超时',
}

BUILD_STEPS = {
    'STEP=gui_deps': (55, '正在准备桌面和 Chromium'),
    'STEP=claude_desktop': (75, '正在准备 Claude Desktop 签名密钥和软件包'),
    'STEP=claude_cli': (88, '正在安装 Claude Code CLI 并清理缓存'),
}


def _guest_marker(path: Path) -> str:
    # The guest controls this directory. Only read small regular files.
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return ''
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return ''
        return os.read(fd, 128).decode('ascii', errors='replace').strip()
    except OSError:
        return ''
    finally:
        os.close(fd)


def _safe_regular_size(path: Path) -> int:
    try:
        st = path.lstat()
    except OSError:
        return -1
    return st.st_size if stat.S_ISREG(st.st_mode) else -1


def _preflight_proxy_port(
    proxy_port: int,
    *,
    timeout: float = _PROXY_PREFLIGHT_TIMEOUT_SECONDS,
    connect_timeout: float = _PROXY_PREFLIGHT_CONNECT_TIMEOUT_SECONDS,
) -> None:
    """Verify the host loopback proxy accepts HTTP CONNECT before booting the builder VM."""
    if type(proxy_port) is not int or not 1024 <= proxy_port <= 65535:
        raise artifacts.DebianArtifactError('invalid_proxy_port', '下载代理端口必须是 1024 到 65535 之间的整数')
    if proxy_port == 18765 or debian_registry.VNC_PORT_MIN <= proxy_port <= debian_registry.VNC_PORT_MAX:
        raise artifacts.DebianArtifactError('invalid_proxy_port', '下载代理端口不能与管理器控制面或虚拟机 VNC 端口冲突')
    sock = None
    try:
        try:
            sock = socket.create_connection(('127.0.0.1', proxy_port), timeout=connect_timeout)
        except ConnectionRefusedError as exc:
            diag.record_download_event(
                component='golden_build', stage='preflight', url_host='deb.debian.org', url_route='custom',
                proxy_configured=True, proxy_port=proxy_port, error_code='proxy_port_not_listening', exc=exc,
            )
            raise artifacts.DebianArtifactError(
                'proxy_port_not_listening',
                f'本机 127.0.0.1:{proxy_port} 未在监听（连接被拒绝），请确认代理软件已开启并监听该端口',
            ) from None
        except PermissionError as exc:
            diag.record_download_event(
                component='golden_build', stage='preflight', url_host='deb.debian.org', url_route='custom',
                proxy_configured=True, proxy_port=proxy_port, error_code='proxy_port_not_listening', exc=exc,
            )
            raise artifacts.DebianArtifactError(
                'proxy_port_not_listening',
                f'连接本机 127.0.0.1:{proxy_port} 被系统防火墙或安全软件拒绝，请检查本机权限与代理监听设置',
            ) from None
        except (TimeoutError, socket.timeout) as exc:
            diag.record_download_event(
                component='golden_build', stage='preflight', url_host='deb.debian.org', url_route='custom',
                proxy_configured=True, proxy_port=proxy_port, error_code='proxy_connect_timeout', exc=exc,
            )
            raise artifacts.DebianArtifactError(
                'proxy_connect_timeout',
                f'连接本机端口 127.0.0.1:{proxy_port} 超时，请检查本机防火墙或代理软件状态',
            ) from None
        except OSError as exc:
            diag.record_download_event(
                component='golden_build', stage='preflight', url_host='deb.debian.org', url_route='custom',
                proxy_configured=True, proxy_port=proxy_port, error_code='proxy_preflight_failed', exc=exc,
            )
            raise artifacts.DebianArtifactError(
                'proxy_preflight_failed',
                f'无法连接本机 HTTP 代理 127.0.0.1:{proxy_port}，请确认代理软件已开启并监听 127.0.0.1:{proxy_port}',
            ) from None

        try:
            deadline = time.monotonic() + float(timeout)
            sock.settimeout(max(0.1, deadline - time.monotonic()))
            sock.sendall(b'CONNECT deb.debian.org:443 HTTP/1.1\r\nHost: deb.debian.org:443\r\n\r\n')
            data = b''
            while b'\r\n' not in data and len(data) < 512:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError('proxy response overall deadline exceeded')
                sock.settimeout(max(0.1, remaining))
                chunk = sock.recv(512 - len(data))
                if not chunk:
                    break
                data += chunk
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError) as exc:
            diag.record_download_event(
                component='golden_build', stage='preflight', url_host='deb.debian.org', url_route='custom',
                proxy_configured=True, proxy_port=proxy_port, error_code='proxy_not_http_protocol', exc=exc,
            )
            raise artifacts.DebianArtifactError(
                'proxy_not_http_protocol',
                f'端口 127.0.0.1:{proxy_port} 已监听，但连接被代理立即断开，请确认填写的是 HTTP/混合端口（不是 SOCKS5 端口）',
            ) from None
        except (TimeoutError, socket.timeout) as exc:
            diag.record_download_event(
                component='golden_build', stage='preflight', url_host='deb.debian.org', url_route='custom',
                proxy_configured=True, proxy_port=proxy_port, error_code='proxy_response_timeout', exc=exc,
            )
            raise artifacts.DebianArtifactError(
                'proxy_response_timeout',
                f'端口 127.0.0.1:{proxy_port} 已监听，但在 {int(round(timeout))} 秒内未返回 HTTP 代理响应，请确认填的是 HTTP/混合端口且代理未卡死',
            ) from None
        except OSError as exc:
            diag.record_download_event(
                component='golden_build', stage='preflight', url_host='deb.debian.org', url_route='custom',
                proxy_configured=True, proxy_port=proxy_port, error_code='proxy_preflight_failed', exc=exc,
            )
            raise artifacts.DebianArtifactError(
                'proxy_preflight_failed',
                f'无法通过本机 HTTP 代理 127.0.0.1:{proxy_port} 完成预检，请检查代理软件状态',
            ) from None

        first_line = data.split(b'\r\n', 1)[0]
        if re.match(rb'^HTTP/1\.[01]\s+2[0-9]{2}\b', first_line):
            return
        m_status = re.match(rb'^HTTP/1\.[01]\s+([1-5][0-9]{2})\b', first_line)
        if m_status:
            status_code = int(m_status.group(1))
            diag.record_download_event(
                component='golden_build', stage='preflight', url_host='deb.debian.org', url_route='custom',
                proxy_configured=True, proxy_port=proxy_port, http_status=status_code,
                error_code='proxy_http_rejected',
            )
            if status_code == 407:
                msg = f'本机 HTTP 代理 127.0.0.1:{proxy_port} 要求代理认证（HTTP 407），请关闭本地代理认证或改用免认证本地混合端口'
            elif status_code in (400, 404, 405, 501):
                msg = f'端口 127.0.0.1:{proxy_port} 返回 HTTP {status_code}，不支持 HTTP CONNECT 代理协议（疑似填成了普通 Web 服务端口），请改填代理软件的 HTTP/混合端口'
            else:
                msg = f'本机 HTTP 代理 127.0.0.1:{proxy_port} 转发 CONNECT 请求失败（HTTP {status_code}），请检查代理节点连通性或切换节点后重试'
            raise artifacts.DebianArtifactError('proxy_http_rejected', msg)
        diag.record_download_event(
            component='golden_build', stage='preflight', url_host='deb.debian.org', url_route='custom',
            proxy_configured=True, proxy_port=proxy_port, error_code='proxy_not_http_protocol',
        )
        raise artifacts.DebianArtifactError(
            'proxy_not_http_protocol',
            f'端口 127.0.0.1:{proxy_port} 已监听，但返回的不是 HTTP 代理协议（疑似填成了 SOCKS5 端口），请改填代理软件的 HTTP/混合端口',
        )
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _host_resolves_public_ipv4(host: str, *, timeout: float = 5.0) -> bool:
    """Return True iff host resolves >=1 IPv4 A record and all are public unicast within timeout."""
    result: dict[str, object] = {'ok': False}

    def _lookup() -> None:
        try:
            infos = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
            ips = {info[4][0] for info in infos}
            if not ips:
                return
            for ip in ips:
                if not debian_policy._is_public_unicast_ipv4(socket.inet_aton(ip)):
                    return
            result['ok'] = True
        except OSError:
            return

    t = threading.Thread(target=_lookup, daemon=True)
    t.start()
    t.join(timeout=timeout)
    return bool(result['ok'])


def _preflight_build_network(*, proxy_port: int | None, mirror: str = 'official') -> bool:
    """Fail fast before booting VM on invalid proxy port or host Fake-IP DNS without proxy_port.

    Returns a best-effort host hint indicating whether the selected non-official APT mirror
    currently resolves to public IPv4 (guest still re-verifies with getent ahostsv4).
    """
    mirror_key = artifacts.validate_debian_mirror(mirror)
    if proxy_port is not None:
        _preflight_proxy_port(proxy_port)
        if mirror_key != 'official':
            return _host_resolves_public_ipv4(artifacts.DEBIAN_MIRRORS[mirror_key].apt_host)
        return False
    hosts = list(_PREFLIGHT_HOSTS)
    if mirror_key != 'official':
        mirror_host = artifacts.DEBIAN_MIRRORS[mirror_key].apt_host
        if mirror_host not in hosts:
            hosts.append(mirror_host)
    for host in hosts:
        try:
            infos = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
        except OSError:
            continue
        for info in infos:
            ip = info[4][0]
            try:
                raw = socket.inet_aton(ip)
            except OSError:
                continue
            if not debian_policy._is_public_unicast_ipv4(raw):
                diag.record_download_event(
                    component='golden_build', stage='preflight', url_host=host, url_route='custom',
                    mirror_key=mirror_key, proxy_configured=False, error_code='fake_ip_dns_detected',
                )
                raise artifacts.DebianArtifactError(
                    'fake_ip_dns_detected',
                    '检测到本机代理/TUN 使用了 Fake-IP 或非公网 DNS 解析，未填代理端口时构建虚拟机无法直连；请点击「重新准备」并在「下载时用的本机代理端口」填入代理软件的 HTTP 端口（如 7897 / 7890）后重试',
                )
    return False


def _format_build_diagnostics(
    base_message: str,
    *,
    last_step: str,
    avg_rate_mib: float,
    packet_stats: dict | None,
    job_id: str,
    proxy_port: int | None,
) -> str:
    details: list[str] = []
    if last_step:
        details.append(f'最后阶段：{last_step}')
    details.append(f'近期平均接收 {avg_rate_mib:.2f} MiB/s')
    counters = (packet_stats or {}).get('counters') or {}
    drops = [
        f'{k.removeprefix("drop.")}={counters[k]}'
        for k in ('drop.non_public_ip', 'drop.flow_cache_full', 'drop.tcp_unexpected_syn')
        if counters.get(k)
    ]
    if drops:
        details.append('策略丢包：' + ', '.join(drops))
    safe_job = ''.join(c for c in str(job_id)[:24] if c.isalnum() or c in '-_') or 'build'
    details.append(f'日志：logs/debian-golden-{safe_job}-*')
    hint = '建议在准备弹窗中填写本机代理软件的 HTTP 端口（如 7897 / 7890）后重试。' if proxy_port is None else '请检查本机代理节点连通性或切换更快节点后重试。'
    return f'{base_message}（{"；".join(details)}）。{hint}'


def _format_guest_failure(raw_marker: str) -> artifacts.DebianArtifactError:
    fields = (raw_marker or '').split()
    stage = BUILD_STAGE_LABELS.get(fields[0], '环境准备') if fields else '环境准备'
    code = fields[1] if len(fields) == 2 and re.fullmatch(r'[0-9]{1,3}', fields[1]) else '未知'
    hint = _GUEST_EXIT_HINTS.get(code, '')
    return artifacts.DebianArtifactError('golden_build_failed', f'{stage}失败（退出码 {code}{hint}）')


def _format_unmarked_failure(last_step_marker: str) -> artifacts.DebianArtifactError:
    key = (last_step_marker or '').strip()
    if key.startswith('STEP='):
        key = key[len('STEP='):]
    label = BUILD_STAGE_LABELS.get(key)
    if label:
        return artifacts.DebianArtifactError(
            'golden_build_failed',
            f'Debian 13 母镜像构建未正常完成（最后到达：{label}），已保留上一代模板',
        )
    return artifacts.DebianArtifactError('golden_build_failed', 'Debian 13 母镜像构建未正常完成，已保留上一代模板')


def _guest_failure(path: Path) -> artifacts.DebianArtifactError:
    return _format_guest_failure(_guest_marker(path))


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _build_timeout_seconds() -> float:
    raw = os.environ.get('GOLD_DEBIAN_BUILD_TIMEOUT_SECONDS', '').strip()
    if not raw:
        return float(DEFAULT_BUILD_TIMEOUT_SECONDS)
    try:
        val = int(raw)
    except ValueError:
        return float(DEFAULT_BUILD_TIMEOUT_SECONDS)
    return float(max(MIN_BUILD_TIMEOUT_SECONDS, min(MAX_BUILD_TIMEOUT_SECONDS, val)))


def _acquire_build_lock(state_dir: Path) -> int:
    root = artifacts.debian_root(state_dir)
    registry.private_dir(root)
    lock_path = root / 'build.lock'
    if pcompat.is_reparse_or_symlink(lock_path):
        raise artifacts.DebianArtifactError('unsafe_build_lock', '构建锁路径异常')
    fd = pcompat.open_nofollow(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        if pcompat.IS_WINDOWS:
            pcompat.harden_private_path(lock_path, is_dir=False)
            if not pcompat.verify_windows_owner(lock_path, is_dir=False):
                os.close(fd)
                raise artifacts.DebianArtifactError('unsafe_build_lock', '构建锁权限异常')
        pcompat.lock_fd_exclusive(fd, blocking=False)
    except BlockingIOError:
        os.close(fd)
        raise artifacts.DebianArtifactError('build_in_progress', '已有 Debian 13 母镜像构建任务正在执行') from None
    return fd


def _cleanup_stale_builder_dirs(work_base: Path, *, exclude: Path | None = None) -> int:
    """Remove unlocked leftover gold-deb-builder-* workdirs under debian/tmp."""
    removed = 0
    if not work_base.is_dir() or pcompat.is_reparse_or_symlink(work_base):
        return 0
    uid = None if pcompat.IS_WINDOWS else os.getuid()
    for entry in sorted(work_base.glob('gold-deb-builder-*')):
        if exclude is not None and entry == exclude:
            continue
        if pcompat.is_reparse_or_symlink(entry):
            continue
        try:
            info = entry.lstat()
        except OSError:
            continue
        if not stat.S_ISDIR(info.st_mode):
            continue
        if pcompat.IS_WINDOWS:
            if not pcompat.verify_windows_owner(entry, is_dir=True):
                continue
        elif info.st_uid != uid:
            continue
        dir_lock = entry / 'build.lock'
        if dir_lock.exists() and not pcompat.is_reparse_or_symlink(dir_lock):
            try:
                lfd = pcompat.open_nofollow(dir_lock, os.O_RDWR)
            except OSError:
                continue
            try:
                try:
                    pcompat.lock_fd_exclusive(lfd, blocking=False)
                except BlockingIOError:
                    continue
                pcompat.unlock_fd(lfd)
            finally:
                os.close(lfd)
        shutil.rmtree(entry, ignore_errors=True)
        removed += 1
    return removed


def _preserve_failure_logs(state_dir: Path, work: Path, gvm_out: Path | None, job_id: str) -> list[Path]:
    """Copy up to 1 MiB (tail) of build/serial/gvproxy logs to STATE_DIR/logs with private perms."""
    logs_dir = Path(state_dir) / 'logs'
    registry.private_dir(logs_dir)
    safe_job = ''.join(c for c in str(job_id)[:24] if c.isalnum() or c in '-_') or 'build'
    sources: list[tuple[str, Path]] = []
    if gvm_out is not None:
        sources.append(('build.log', gvm_out / 'build.log'))
    sources.extend([
        ('serial.log', work / 'serial.log'),
        ('gvproxy.log', work / 'gvproxy.log'),
    ])
    saved: list[Path] = []
    for label, src in sources:
        if not src.exists() or pcompat.is_reparse_or_symlink(src):
            continue
        try:
            open_flags = os.O_RDONLY | (0 if pcompat.IS_WINDOWS else os.O_NONBLOCK)
            sfd = pcompat.open_nofollow(src, open_flags)
        except OSError:
            continue
        try:
            st = os.fstat(sfd)
            if not stat.S_ISREG(st.st_mode):
                continue
            size = st.st_size
            if size > MAX_PRESERVED_LOG_BYTES:
                os.lseek(sfd, size - MAX_PRESERVED_LOG_BYTES, os.SEEK_SET)
            chunks: list[bytes] = []
            remaining = MAX_PRESERVED_LOG_BYTES
            while remaining > 0:
                buf = os.read(sfd, min(65536, remaining))
                if not buf:
                    break
                chunks.append(buf)
                remaining -= len(buf)
            data = b''.join(chunks)
        finally:
            os.close(sfd)

        dst = logs_dir / f'debian-golden-{safe_job}-{label}'
        if pcompat.is_reparse_or_symlink(dst):
            continue
        dfd = pcompat.open_nofollow(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            if not pcompat.IS_WINDOWS:
                os.fchmod(dfd, 0o600)
            view = memoryview(data)
            written = 0
            while written < len(view):
                n = os.write(dfd, view[written:])
                if n <= 0:
                    break
                written += n
        finally:
            os.close(dfd)
        if pcompat.IS_WINDOWS:
            pcompat.harden_private_path(dst, is_dir=False)
        saved.append(dst)
    return saved


def _extract_sparse_disk_raw(
    tar_path: Path,
    dst_path: Path,
    *,
    disk_gib: int,
    cancel_check=None,
) -> None:
    """Single-pass streaming tar.xz extraction of disk.raw skipping all-zero chunks."""
    target_bytes = disk_gib * (1024 ** 3)
    found = False
    with tarfile.open(tar_path, 'r:xz') as tf:
        for member in tf:
            if callable(cancel_check) and cancel_check():
                raise artifacts.DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消')
            if member.name == 'disk.raw' or member.name.endswith('/disk.raw'):
                if not member.isfile():
                    raise artifacts.DebianArtifactError('invalid_disk_raw', 'Debian 镜像归档中的 disk.raw 不是普通文件')
                src = tf.extractfile(member)
                if src is None:
                    raise artifacts.DebianArtifactError('invalid_disk_raw', '无法读取 Debian 镜像归档中的 disk.raw')
                with src, dst_path.open('wb') as dst:
                    offset = 0
                    while True:
                        if callable(cancel_check) and cancel_check():
                            raise artifacts.DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消')
                        chunk = src.read(_SPARSE_CHUNK_SIZE)
                        if not chunk:
                            break
                        is_zero = (
                            chunk == _ZERO_CHUNK
                            if len(chunk) == _SPARSE_CHUNK_SIZE
                            else not any(chunk)
                        )
                        if is_zero:
                            offset += len(chunk)
                        else:
                            dst.seek(offset)
                            dst.write(chunk)
                            offset += len(chunk)
                    dst.truncate(max(offset, target_bytes))
                found = True
                break
    if not found:
        raise artifacts.DebianArtifactError('missing_disk_raw', 'Debian 镜像归档中未找到 disk.raw')


def _report_progress(
    status_file: Path | None,
    *,
    job_id: str,
    phase: str,
    progress: int,
    message: str,
    started_at: str,
    error: str | None = None,
    packet_stats: dict | None = None,
    apt_mirror: str | None = None,
    proxy_port_configured: bool | None = None,
    debian_image_resumed: bool | None = None,
    apt_cache_enabled: bool | None = None,
    apt_cache_hits: int | None = None,
    apt_cache_rejected: int | None = None,
    apt_cache_fallback: bool | None = None,
) -> None:
    if status_file is None:
        return
    payload = {
        'version': 1,
        'job_id': job_id,
        'pid': os.getpid(),
        'phase': phase,
        'progress': max(0, min(100, int(progress))),
        'message': message,
        'started_at': started_at,
        'updated_at': _now_iso(),
        'error': error,
    }
    if packet_stats is not None:
        payload['packet_stats'] = packet_stats
    if apt_mirror is not None:
        payload['apt_mirror'] = apt_mirror
    if proxy_port_configured is not None:
        payload['proxy_port_configured'] = bool(proxy_port_configured)
    if type(debian_image_resumed) is bool:
        payload['debian_image_resumed'] = debian_image_resumed
    if type(apt_cache_enabled) is bool:
        payload['apt_cache_enabled'] = apt_cache_enabled
    if type(apt_cache_hits) is int and apt_cache_hits >= 0:
        payload['apt_cache_hits'] = apt_cache_hits
    if type(apt_cache_rejected) is int and apt_cache_rejected >= 0:
        payload['apt_cache_rejected'] = apt_cache_rejected
    if type(apt_cache_fallback) is bool:
        payload['apt_cache_fallback'] = apt_cache_fallback
    registry.write_private(status_file, payload)


def _short_download_error(exc: Exception) -> str:
    if isinstance(exc, artifacts.DebianArtifactError):
        return exc.code
    code = getattr(exc, 'code', None)
    if isinstance(code, int):
        return f'http_{code}'
    reason = getattr(exc, 'reason', None)
    if isinstance(exc, (TimeoutError, socket.timeout)) or isinstance(reason, (TimeoutError, socket.timeout)):
        return 'timeout'
    if isinstance(exc, ssl.SSLError) or isinstance(reason, ssl.SSLError):
        return 'tls'
    return type(exc).__name__


def _write_all_fd(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError(errno.EIO, 'short write to partial file')
        written += n


def _unlink_safe_no_symlink(path: Path) -> None:
    try:
        st = path.lstat()
    except FileNotFoundError:
        return
    except OSError:
        return
    if stat.S_ISDIR(st.st_mode) and not pcompat.is_reparse_or_symlink(path):
        return
    try:
        path.unlink()
    except OSError:
        pass


def ensure_debian_base_image(
    state_dir: Path,
    *,
    arch: str | None = None,
    staged_file: Path | None = None,
    proxy_port: int | None = None,
    mirror: str = 'official',
    progress_cb=None,
    cancel_check=None,
    return_source: bool = False,
    resume_info_out: dict | None = None,
) -> Path | tuple[Path, str]:
    target_arch = arch or artifacts.active_guest_arch()
    artifact = artifacts.select_debian_image(target_arch)
    mirror_key = artifacts.validate_debian_mirror(mirror)
    cdir = artifacts.cache_dir(state_dir)
    registry.private_dir(artifacts.debian_root(state_dir))
    registry.private_dir(cdir)
    target = cdir / artifact.filename
    if callable(cancel_check) and cancel_check():
        raise artifacts.DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消')
    if staged_file is not None:
        try:
            copied = artifacts.copy_staged_verified(staged_file, cdir, artifact)
            if resume_info_out is not None:
                resume_info_out['resumed'] = False
            return (copied, 'staged') if return_source else copied
        except artifacts.DebianArtifactError as exc:
            raise artifacts.DebianArtifactError('debian_digest_mismatch', str(exc)) from None

    part_path, meta_path, lock_path = artifacts.part_paths(cdir, artifact)

    def _remove_part_and_meta() -> None:
        _unlink_safe_no_symlink(part_path)
        _unlink_safe_no_symlink(meta_path)

    def _promote_verified_part(source_key_val: str, *, resumed: bool, http_status: int, redir_count: int, duration_ms: int) -> Path:
        try:
            pcompat.harden_private_path(part_path, is_dir=False)
            pcompat.safe_replace(part_path, target)
            if pcompat.IS_WINDOWS:
                pcompat.harden_private_path(target, is_dir=False)
            registry.sync_directory(cdir)
        except OSError as exc:
            raise artifacts.DebianArtifactError('debian_disk_write_failed', f'保存 Debian 13 镜像缓存失败（{exc.errno or type(exc).__name__}）') from None
        _unlink_safe_no_symlink(meta_path)
        if resume_info_out is not None:
            resume_info_out['resumed'] = resumed
        diag.record_download_event(
            component='debian_image', stage='success', state_dir=state_dir,
            mirror_key=source_key_val, artifact_key=artifact.key, url=artifact.url, url_route='debian_cloud_image',
            proxy_configured=proxy_port is not None, proxy_port=proxy_port,
            http_status=http_status, redirect_count=redir_count,
            bytes_downloaded=artifact.size_bytes, expected_bytes=artifact.size_bytes,
            duration_ms=duration_ms, sha256_matched=True,
            debian_image_resumed=resumed,
        )
        return target

    try:
        lock_ctx = pcompat.file_lock(lock_path, blocking=False)
    except Exception:
        raise artifacts.DebianArtifactError('unsafe_partial_file', '下载锁初始化失败') from None

    try:
        with lock_ctx:
            if target.is_file() and not pcompat.is_reparse_or_symlink(target):
                if artifacts.verify_digest(artifact, target):
                    if resume_info_out is not None:
                        resume_info_out['resumed'] = False
                    diag.record_download_event(
                        component='debian_image', stage='cache_hit', state_dir=state_dir,
                        mirror_key=mirror_key, artifact_key=artifact.key, url=artifact.url, url_route='debian_cloud_image',
                        proxy_configured=proxy_port is not None, proxy_port=proxy_port,
                        expected_bytes=artifact.size_bytes, sha256_matched=True,
                        debian_image_resumed=False,
                    )
                    if callable(progress_cb):
                        algo_label = artifact.hash_algo.upper()
                        progress_cb('downloading_debian', 37, f'已命中本地缓存且 {algo_label} 校验通过的 Debian 13 ({target_arch.upper()}) 官方镜像')
                    return (target, 'cache') if return_source else target

            # Inspect existing .part BEFORE making network calls:
            # exact-size .part is hashed directly and promoted if valid!
            if part_path.exists() or pcompat.is_reparse_or_symlink(part_path):
                fd_chk, st_chk = artifacts.open_verified_part_fd(part_path)
                try:
                    if st_chk.st_size > artifact.size_bytes:
                        os.close(fd_chk)
                        fd_chk = -1
                        _remove_part_and_meta()
                    elif st_chk.st_size == artifact.size_bytes:
                        try:
                            got_dig, got_sz = artifacts.hash_open_fd(fd_chk, artifact.size_bytes, artifact.hash_algo)
                        finally:
                            os.close(fd_chk)
                            fd_chk = -1
                        if got_sz == artifact.size_bytes and got_dig == artifact.digest:
                            _promote_verified_part('cache', resumed=True, http_status=200, redir_count=0, duration_ms=0)
                            if callable(progress_cb):
                                algo_label = artifact.hash_algo.upper()
                                progress_cb('downloading_debian', 37, f'已从断点文件校验并恢复 Debian 13 ({target_arch.upper()}) 官方镜像（{algo_label} 通过）')
                            return (target, 'cache') if return_source else target
                        _remove_part_and_meta()
                finally:
                    if fd_chk >= 0:
                        os.close(fd_chk)

            def _prepare_resume_offset() -> int:
                if not part_path.exists() and not pcompat.is_reparse_or_symlink(part_path):
                    return 0
                fd_r, st_r = artifacts.open_verified_part_fd(part_path)
                try:
                    if st_r.st_size > artifact.size_bytes or st_r.st_size == artifact.size_bytes:
                        os.close(fd_r)
                        fd_r = -1
                        _remove_part_and_meta()
                        return 0
                    if st_r.st_size == 0:
                        return 0
                    meta = artifacts.read_part_meta(meta_path, artifact)
                    if meta is None:
                        os.ftruncate(fd_r, 0)
                        os.fsync(fd_r)
                        artifacts.write_part_meta(meta_path, artifact, 0)
                        return 0
                    offset_val = min(st_r.st_size, meta['verified_offset'])
                    if offset_val < st_r.st_size:
                        os.ftruncate(fd_r, offset_val)
                        os.fsync(fd_r)
                    if offset_val != meta['verified_offset']:
                        artifacts.write_part_meta(meta_path, artifact, offset_val)
                    return offset_val
                except OSError as exc:
                    raise artifacts.DebianArtifactError('debian_disk_write_failed', f'准备断点缓存失败（{exc.errno or type(exc).__name__}）') from None
                finally:
                    if fd_r >= 0:
                        os.close(fd_r)

            candidates = artifacts.debian_cloud_image_candidates(mirror_key, arch=target_arch)
            failures: list[str] = []
            arch_label = target_arch.upper()
            algo_label = artifact.hash_algo.upper()
            for idx, (source_key, candidate) in enumerate(candidates):
                has_fallback = idx + 1 < len(candidates)
                if callable(cancel_check) and cancel_check():
                    diag.record_download_event(
                        component='debian_image', stage='cancelled', state_dir=state_dir,
                        mirror_key=source_key, artifact_key=candidate.key, url=candidate.url, url_route='debian_cloud_image',
                        proxy_configured=proxy_port is not None, proxy_port=proxy_port, error_code='golden_build_cancelled',
                    )
                    raise artifacts.DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消')
                source_label = '官方源' if source_key == 'official' else artifacts.DEBIAN_MIRRORS[source_key].label
                req_timeout = _OFFICIAL_CONNECT_TIMEOUT_SECONDS if source_key == 'official' else _MIRROR_CONNECT_TIMEOUT_SECONDS
                t_cand = time.monotonic()
                written = 0
                resp_status = None
                redir_count = 0
                resumed_this = False
                diag.record_download_event(
                    component='debian_image', stage='mirror_try', state_dir=state_dir,
                    mirror_key=source_key, artifact_key=candidate.key, url=candidate.url, url_route='debian_cloud_image',
                    proxy_configured=proxy_port is not None, proxy_port=proxy_port, expected_bytes=candidate.size_bytes,
                )
                try:
                    force_fresh = False
                    for attempt in range(2):
                        if callable(cancel_check) and cancel_check():
                            raise artifacts.DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消')
                        offset = 0 if force_fresh else _prepare_resume_offset()
                        extra_headers = {'Range': f'bytes={offset}-'} if offset > 0 else None
                        open_kwargs: dict[str, object] = {
                            'timeout': req_timeout,
                            'proxy_port': proxy_port,
                            'cancel_check': cancel_check,
                        }
                        if extra_headers is not None:
                            open_kwargs['extra_headers'] = extra_headers
                        try:
                            resp_ctx = artifacts.pinned_urlopen(candidate, **open_kwargs)
                        except urllib.error.HTTPError as http_exc:
                            if http_exc.code == 416 and offset > 0 and attempt == 0:
                                _remove_part_and_meta()
                                force_fresh = True
                                continue
                            raise

                        with resp_ctx as resp:
                            if callable(cancel_check) and cancel_check():
                                raise artifacts.DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消')
                            status = getattr(resp, 'status', 200)
                            if status is None:
                                status = 200
                            resp_status = status if isinstance(status, int) else None
                            redir_count = getattr(resp, '_gvm_redirect_count', 0)
                            final_url = resp.geturl() if callable(getattr(resp, 'geturl', None)) else None
                            if isinstance(final_url, str) and final_url:
                                parsed_final = urllib.parse.urlparse(final_url)
                                if parsed_final.scheme != 'https' or not artifacts._host_allowed(parsed_final.hostname or '', candidate.allowed_hosts):
                                    raise artifacts.DebianArtifactError('disallowed_redirect', '下载重定向到未授权地址，已拒绝')
                            headers = getattr(resp, 'headers', None)
                            if offset == 0:
                                if status == 206:
                                    raise artifacts.DebianArtifactError('debian_bad_response', '未请求续传却收到 HTTP 206 响应，已拒绝')
                                if status != 200:
                                    raise artifacts.DebianArtifactError('debian_bad_response', f'镜像返回状态码 {status}')
                                artifacts.validate_identity_encoding(headers)
                                artifacts.validate_not_multipart(headers)
                                artifacts.validate_content_length(headers, expected_length=candidate.size_bytes)
                                write_offset = 0
                                resumed_this = False
                            else:
                                if status == 206:
                                    artifacts.validate_identity_encoding(headers)
                                    artifacts.validate_not_multipart(headers)
                                    artifacts.validate_content_range(
                                        headers,
                                        expected_offset=offset,
                                        expected_total=candidate.size_bytes,
                                    )
                                    artifacts.validate_content_length(headers, expected_length=candidate.size_bytes - offset)
                                    write_offset = offset
                                    resumed_this = True
                                elif status == 200:
                                    artifacts.validate_identity_encoding(headers)
                                    artifacts.validate_not_multipart(headers)
                                    artifacts.validate_content_length(headers, expected_length=candidate.size_bytes)
                                    write_offset = 0
                                    resumed_this = False
                                else:
                                    raise artifacts.DebianArtifactError('debian_bad_response', f'镜像返回状态码 {status}')

                            fd, open_st = artifacts.open_verified_part_fd(part_path)
                            delete_part_on_error = False
                            checkpoint_on_error = False
                            written = write_offset
                            got_digest = ''
                            got_size = 0
                            try:
                                if write_offset == 0:
                                    try:
                                        os.lseek(fd, 0, os.SEEK_SET)
                                        os.ftruncate(fd, 0)
                                        os.fsync(fd)
                                        artifacts.write_part_meta(meta_path, candidate, 0)
                                    except OSError as exc:
                                        delete_part_on_error = True
                                        raise artifacts.DebianArtifactError('debian_disk_write_failed', f'初始化本地缓存盘失败（{exc.errno or type(exc).__name__}）') from None
                                else:
                                    if open_st.st_size != write_offset:
                                        delete_part_on_error = True
                                        raise artifacts.DebianArtifactError('debian_partial_changed', '下载断点文件在打开期间发生变化')
                                    os.lseek(fd, write_offset, os.SEEK_SET)

                                checkpoint_on_error = True
                                now_init = time.monotonic()
                                last_report = now_init
                                last_total = written
                                slow_since: float | None = None
                                slow_bytes = 0
                                since_fsync = 0
                                read_fn = getattr(resp, 'read1', None)
                                if not callable(read_fn):
                                    read_fn = resp.read
                                while True:
                                    if callable(cancel_check) and cancel_check():
                                        raise artifacts.DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消')
                                    chunk = read_fn(64 * 1024)
                                    if not chunk:
                                        break
                                    if written + len(chunk) > candidate.size_bytes:
                                        delete_part_on_error = True
                                        raise artifacts.DebianArtifactError('debian_size_exceeded', 'Debian 镜像下载体积超出预期')
                                    if os.fstat(fd).st_size != written:
                                        delete_part_on_error = True
                                        raise artifacts.DebianArtifactError('debian_partial_changed', '下载断点文件在写入期间被外部修改')
                                    try:
                                        _write_all_fd(fd, chunk)
                                    except OSError as exc:
                                        delete_part_on_error = True
                                        raise artifacts.DebianArtifactError('debian_disk_write_failed', f'写入本地缓存盘失败（{exc.errno or type(exc).__name__}）') from None
                                    written += len(chunk)
                                    since_fsync += len(chunk)
                                    if since_fsync >= _PART_FSYNC_INTERVAL_BYTES:
                                        try:
                                            os.fsync(fd)
                                            artifacts.write_part_meta(meta_path, candidate, written)
                                        except OSError as exc:
                                            delete_part_on_error = True
                                            raise artifacts.DebianArtifactError('debian_disk_write_failed', f'刷盘保存断点缓存失败（{exc.errno or type(exc).__name__}）') from None
                                        since_fsync = 0
                                    now = time.monotonic()
                                    if has_fallback:
                                        if slow_since is None:
                                            slow_since = now_init
                                        slow_bytes += len(chunk)
                                        elapsed_slow = now - slow_since
                                        if elapsed_slow >= _MIRROR_SLOW_WINDOW_SECONDS:
                                            if slow_bytes / elapsed_slow < _MIRROR_MIN_RATE_BYTES:
                                                raise artifacts.DebianArtifactError('debian_mirror_slow', f'{source_label}下载速率过低，切换回退源')
                                            slow_since = now
                                            slow_bytes = 0
                                    if callable(progress_cb) and (now - last_report >= 1.5 or written == candidate.size_bytes):
                                        fraction = min(1.0, written / candidate.size_bytes)
                                        pct = 26 + int(11 * fraction)
                                        speed = (written - last_total) / max(now - last_report, 0.001) / 1048576
                                        mib = written / (1024 * 1024)
                                        resume_tag = '（断点续传）' if resumed_this else ''
                                        prefix = f'正在下载官方 Debian 13 {arch_label} 镜像{resume_tag}' if source_key == 'official' else f'正在经 {source_label} 下载 Debian 13 {arch_label} 官方镜像{resume_tag}（完成后校验 {algo_label}）'
                                        progress_cb('downloading_debian', pct, f'{prefix}（{fraction:.1%}，{mib:.1f} / {candidate.size_bytes / 1048576:.1f} MiB，{speed:.2f} MiB/s）')
                                        last_report = now
                                        last_total = written
                                try:
                                    os.fsync(fd)
                                except OSError as exc:
                                    delete_part_on_error = True
                                    raise artifacts.DebianArtifactError('debian_disk_write_failed', f'刷盘保存本地缓存失败（{exc.errno or type(exc).__name__}）') from None
                                if written < candidate.size_bytes:
                                    try:
                                        artifacts.write_part_meta(meta_path, candidate, written)
                                    except OSError:
                                        pass
                                    checkpoint_on_error = False
                                    raise artifacts.DebianArtifactError('debian_short_read', 'Debian 13 镜像下载不完整（连接提前中断）')
                                got_digest, got_size = artifacts.hash_open_fd(fd, candidate.size_bytes, candidate.hash_algo)
                                checkpoint_on_error = False
                            except BaseException:
                                if checkpoint_on_error and not delete_part_on_error and written > 0:
                                    try:
                                        os.fsync(fd)
                                        artifacts.write_part_meta(meta_path, candidate, written)
                                    except OSError:
                                        delete_part_on_error = True
                                os.close(fd)
                                if delete_part_on_error:
                                    _remove_part_and_meta()
                                raise
                            else:
                                os.close(fd)

                        if got_size != candidate.size_bytes or got_digest != candidate.digest:
                            _remove_part_and_meta()
                            if resumed_this and attempt == 0:
                                # R2-3 polluted prefix self-healing: retry once from 0 on current candidate
                                force_fresh = True
                                continue
                            raise artifacts.DebianArtifactError('debian_digest_mismatch', 'Debian 13 官方镜像校验和不匹配')

                        _promote_verified_part(
                            source_key,
                            resumed=resumed_this,
                            http_status=resp_status or (206 if resumed_this else 200),
                            redir_count=redir_count,
                            duration_ms=int((time.monotonic() - t_cand) * 1000),
                        )
                        return (target, source_key) if return_source else target
                except artifacts.DebianArtifactError as exc:
                    if exc.code in _DELETE_PART_ERROR_CODES:
                        _remove_part_and_meta()
                    st_kind = 'cancelled' if exc.code == 'golden_build_cancelled' else (
                        'mirror_fallback' if (exc.code in _FALLBACK_ARTIFACT_ERROR_CODES and has_fallback) else 'error'
                    )
                    diag.record_download_event(
                        component='debian_image', stage=st_kind, state_dir=state_dir,
                        mirror_key=source_key, artifact_key=candidate.key, url=candidate.url, url_route='debian_cloud_image',
                        proxy_configured=proxy_port is not None, proxy_port=proxy_port,
                        http_status=resp_status, redirect_count=redir_count,
                        error_code=exc.code, exc=exc, bytes_downloaded=written, expected_bytes=candidate.size_bytes,
                        duration_ms=int((time.monotonic() - t_cand) * 1000),
                        sha256_matched=False if exc.code == 'debian_digest_mismatch' else None,
                        debian_image_resumed=resumed_this,
                    )
                    if exc.code not in _FALLBACK_ARTIFACT_ERROR_CODES or not has_fallback:
                        if len(candidates) > 1 and exc.code in _FALLBACK_ARTIFACT_ERROR_CODES:
                            failures.append(f'{source_key}:{_short_download_error(exc)}')
                            raise artifacts.DebianArtifactError('debian_download_failed', f'Debian 13 镜像下载失败（{", ".join(failures)}）') from None
                        raise
                    failures.append(f'{source_key}:{_short_download_error(exc)}')
                    if callable(progress_cb):
                        progress_cb('downloading_debian', 26, f'{source_label}下载失败（{_short_download_error(exc)}），改用官方源下载…')
                except (OSError, http.client.HTTPException) as exc:
                    diag.record_download_event(
                        component='debian_image', stage='mirror_fallback' if has_fallback else 'error', state_dir=state_dir,
                        mirror_key=source_key, artifact_key=candidate.key, url=candidate.url, url_route='debian_cloud_image',
                        proxy_configured=proxy_port is not None, proxy_port=proxy_port,
                        http_status=getattr(exc, 'code', None) if isinstance(getattr(exc, 'code', None), int) else resp_status,
                        redirect_count=redir_count,
                        error_code=_short_download_error(exc).lower(), exc=exc,
                        bytes_downloaded=written, expected_bytes=candidate.size_bytes,
                        duration_ms=int((time.monotonic() - t_cand) * 1000),
                        debian_image_resumed=resumed_this,
                    )
                    reason = _short_download_error(exc)
                    failures.append(f'{source_key}:{reason}')
                    if not has_fallback:
                        if len(candidates) == 1:
                            raise
                        raise artifacts.DebianArtifactError('debian_download_failed', f'Debian 13 镜像下载失败（{", ".join(failures)}）') from None
                    if callable(progress_cb):
                        progress_cb('downloading_debian', 26, f'{source_label}下载失败（{reason}），改用官方源下载…')
            raise artifacts.DebianArtifactError('debian_download_failed', f'Debian 13 镜像下载失败（{", ".join(failures)}）')
    except BlockingIOError:
        raise artifacts.DebianArtifactError('build_in_progress', '已有 Debian 13 镜像下载任务正在执行') from None
    except (ValueError, PermissionError) as exc:
        if isinstance(exc, artifacts.DebianArtifactError):
            raise
        raise artifacts.DebianArtifactError('unsafe_partial_file', '下载缓存锁权限或路径异常') from None


def ensure_debian_base_tar(
    state_dir: Path,
    *,
    staged_tar: Path | None = None,
    proxy_port: int | None = None,
    mirror: str = 'official',
    progress_cb=None,
    cancel_check=None,
    return_source: bool = False,
    resume_info_out: dict | None = None,
) -> Path | tuple[Path, str]:
    return ensure_debian_base_image(
        state_dir,
        arch='arm64',
        staged_file=staged_tar,
        proxy_port=proxy_port,
        mirror=mirror,
        progress_cb=progress_cb,
        cancel_check=cancel_check,
        return_source=return_source,
        resume_info_out=resume_info_out,
    )


def _macos_apt_cache_dir(state_dir: Path) -> Path:
    return artifacts.cache_dir(state_dir) / _APT_CACHE_ARM64_DIR_NAME


def _scan_macos_apt_cache_dir(
    apt_dir: Path,
    *,
    max_bytes: int,
    allow_tmp_files: bool = False,
) -> tuple[bool, int, int]:
    """Scan apt-archives-arm64 without following symlinks or opening files.

    Returns (ok, entry_count, total_bytes).
    """
    if pcompat.is_reparse_or_symlink(apt_dir):
        return False, 0, 0
    try:
        st = apt_dir.lstat()
    except OSError:
        return False, 0, 0
    if not stat.S_ISDIR(st.st_mode):
        return False, 0, 0
    if not pcompat.IS_WINDOWS and st.st_uid != os.getuid():
        return False, 0, 0
    count = 0
    total = 0
    try:
        with os.scandir(apt_dir) as it:
            for entry in it:
                count += 1
                if count > _APT_CACHE_MACOS_MAX_ENTRIES:
                    return False, count, total
                if entry.is_symlink():
                    return False, count, total
                try:
                    est = entry.stat(follow_symlinks=False)
                except OSError:
                    return False, count, total
                if stat.S_ISDIR(est.st_mode) or not stat.S_ISREG(est.st_mode) or est.st_nlink != 1:
                    return False, count, total
                name = entry.name
                if allow_tmp_files and name.startswith('.tmp.'):
                    base_name = name[len('.tmp.'):]
                    if _APT_DEB_FILENAME_RE.fullmatch(base_name) is None:
                        return False, count, total
                elif _APT_DEB_FILENAME_RE.fullmatch(name) is None:
                    return False, count, total
                total += est.st_size
                if total > max_bytes:
                    return False, count, total
    except OSError:
        return False, count, total
    return True, count, total


def _recreate_macos_apt_cache_dir(apt_dir: Path) -> Path:
    artifacts.safe_rmtree_nofollow(apt_dir)
    apt_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    pcompat.harden_private_path(apt_dir, is_dir=True)
    return apt_dir


def _prepare_macos_apt_cache_dir(state_dir: Path) -> Path:
    """Validate or cleanly rebuild STATE_DIR/debian/cache/apt-archives-arm64/ before build."""
    cdir = artifacts.cache_dir(state_dir)
    registry.private_dir(artifacts.debian_root(state_dir))
    registry.private_dir(cdir)
    apt_dir = _macos_apt_cache_dir(state_dir)
    if not apt_dir.exists() and not pcompat.is_reparse_or_symlink(apt_dir):
        apt_dir.mkdir(mode=0o700)
        pcompat.harden_private_path(apt_dir, is_dir=True)
        return apt_dir
    ok, _cnt, _tot = _scan_macos_apt_cache_dir(
        apt_dir,
        max_bytes=_APT_CACHE_MACOS_PREBUILD_MAX_BYTES,
        allow_tmp_files=False,
    )
    if not ok:
        return _recreate_macos_apt_cache_dir(apt_dir)
    pcompat.harden_private_path(apt_dir, is_dir=True)
    return apt_dir


def _check_macos_apt_cache_live(apt_dir: Path) -> None:
    """1s poll guard during macOS builder VM run: abort immediately on subdirs/symlinks/>2 GiB."""
    ok, _cnt, _tot = _scan_macos_apt_cache_dir(
        apt_dir,
        max_bytes=_APT_CACHE_MACOS_LIVE_MAX_BYTES,
        allow_tmp_files=True,
    )
    if not ok:
        raise artifacts.DebianArtifactError(
            'apt_cache_quota_exceeded',
            '构建期间 APT 缓存目录超出容量配额或出现非法条目，已中止构建',
        )


def _postbuild_prune_macos_apt_cache(apt_dir: Path) -> None:
    """Post-build cleanup: wipe and recreate if any non-.deb, subdir, symlink, or >1.5 GiB remains."""
    if not apt_dir.exists() and not pcompat.is_reparse_or_symlink(apt_dir):
        return
    ok, _cnt, _tot = _scan_macos_apt_cache_dir(
        apt_dir,
        max_bytes=_APT_CACHE_MACOS_PREBUILD_MAX_BYTES,
        allow_tmp_files=False,
    )
    if not ok:
        _recreate_macos_apt_cache_dir(apt_dir)


def _parse_apt_cache_stats_text(raw: str) -> tuple[int, int, bool] | None:
    m = _APT_CACHE_STATS_RE.fullmatch((raw or '').strip())
    if m is None:
        return None
    return int(m.group(1)), int(m.group(2)), (m.group(3) == '1')


def _read_macos_apt_cache_stats(gvm_out: Path) -> tuple[int, int, bool] | None:
    return _parse_apt_cache_stats_text(_guest_marker(gvm_out / 'apt-cache-stats.txt'))


def _windows_apt_cache_paths(state_dir: Path) -> tuple[Path, Path]:
    cdir = artifacts.cache_dir(state_dir)
    return cdir / _APT_CACHE_AMD64_QCOW2_NAME, cdir / _APT_CACHE_AMD64_DIRTY_NAME


def _verify_windows_apt_cache_qcow2(qcow2_path: Path, *, qemu_img: Path, state_dir: Path) -> bool:
    """Fail-closed 3-step verification of apt-cache-amd64.qcow2 (R2-7 order):

    1. Regular single-link owned file (non-symlink/reparse).
    2. `qemu-img info -f qcow2 --output=json`: format=='qcow2', virtual-size==4 GiB, not encrypted.
    3. `debian_launcher._verify_vm_qcow2_backing_chain(..., expected_backing_generation=None)` + `qemu-img check -f qcow2`.
    """
    if pcompat.is_reparse_or_symlink(qcow2_path):
        return False
    try:
        st = qcow2_path.lstat()
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        return False
    if pcompat.IS_WINDOWS:
        if not pcompat.verify_windows_owner(qcow2_path, is_dir=False):
            return False
    elif st.st_uid != os.getuid():
        return False

    info_res = subprocess.run(
        [str(qemu_img), 'info', '-f', 'qcow2', '--output=json', str(qcow2_path)],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20, check=False,
        env=pcompat.clean_subprocess_env(), **pcompat.popen_hidden_kwargs(),
    )
    if info_res.returncode != 0:
        return False
    try:
        info = json.loads(info_res.stdout)
    except ValueError:
        return False
    if not isinstance(info, dict):
        return False
    if info.get('format') != 'qcow2':
        return False
    if info.get('virtual-size') != _APT_CACHE_QCOW2_BYTES:
        return False
    if info.get('encrypted'):
        return False

    try:
        debian_launcher._verify_vm_qcow2_backing_chain(
            qcow2_path,
            qemu_img_bin=qemu_img,
            state_dir=state_dir,
            expected_backing_generation=None,
        )
    except (debian_launcher.LauncherError, ValueError, OSError):
        return False

    chk_res = subprocess.run(
        [str(qemu_img), 'check', '-f', 'qcow2', str(qcow2_path)],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30, check=False,
        env=pcompat.clean_subprocess_env(), **pcompat.popen_hidden_kwargs(),
    )
    return chk_res.returncode == 0


def _prepare_windows_apt_cache_disk(state_dir: Path, *, qemu_img: Path) -> Path | None:
    """Ensure a clean, verified 4 GiB sparse qcow2 APT cache disk for Windows builds.

    If `.dirty` exists from a previous unclean/failed build, or any verification gate fails,
    discards and recreates a fresh empty 4 GiB qcow2 disk. Returns None if creation fails
    so the build gracefully falls back to uncached mode.
    """
    cdir = artifacts.cache_dir(state_dir)
    registry.private_dir(artifacts.debian_root(state_dir))
    registry.private_dir(cdir)
    qcow2_path, dirty_path = _windows_apt_cache_paths(state_dir)

    if pcompat.is_reparse_or_symlink(qcow2_path) or pcompat.is_reparse_or_symlink(dirty_path):
        raise artifacts.DebianArtifactError('unsafe_cache_file', '构建缓存盘路径为符号链接，已拒绝')

    def _recreate() -> Path | None:
        _unlink_safe_no_symlink(qcow2_path)
        _unlink_safe_no_symlink(dirty_path)
        res = subprocess.run(
            [str(qemu_img), 'create', '-f', 'qcow2', str(qcow2_path), str(_APT_CACHE_QCOW2_BYTES)],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30, check=False,
            env=pcompat.clean_subprocess_env(), **pcompat.popen_hidden_kwargs(),
        )
        if res.returncode != 0:
            _unlink_safe_no_symlink(qcow2_path)
            return None
        try:
            pcompat.harden_private_path(qcow2_path, is_dir=False)
        except OSError:
            _unlink_safe_no_symlink(qcow2_path)
            return None
        if not _verify_windows_apt_cache_qcow2(qcow2_path, qemu_img=qemu_img, state_dir=state_dir):
            _unlink_safe_no_symlink(qcow2_path)
            return None
        return qcow2_path

    if dirty_path.exists():
        return _recreate()
    if qcow2_path.exists():
        if _verify_windows_apt_cache_qcow2(qcow2_path, qemu_img=qemu_img, state_dir=state_dir):
            return qcow2_path
        return _recreate()
    return _recreate()


def _parse_serial_apt_cache_stats(serial_path: Path, expected_nonce: str) -> tuple[int, int, bool] | None:
    """Parse nonce-authenticated GVM_APTCACHE <nonce> <hits> <rejected> <fallback> from serial log."""
    if not serial_path.is_file() or not expected_nonce:
        return None
    pat = re.compile(
        rf'(?:^|\s)GVM_APTCACHE\s+{re.escape(expected_nonce)}\s+([0-9]{{1,6}})\s+([0-9]{{1,6}})\s+([01])(?:\s|$)'
    )
    found: tuple[int, int, bool] | None = None
    try:
        with serial_path.open('r', encoding='utf-8', errors='replace') as fin:
            for raw in fin:
                m = pat.search(raw)
                if m:
                    found = (int(m.group(1)), int(m.group(2)), m.group(3) == '1')
    except OSError:
        return None
    return found


def _build_ok_token(build_nonce: str) -> str:
    """Compute the expected runtime BUILD_OK token so raw script echoes cannot forge success."""
    return hashlib.sha256(f'{build_nonce}:BUILD_OK'.encode('ascii')).hexdigest()


def _build_apt_cache_shell_functions(
    guest_arch: str,
    *,
    use_serial_markers: bool,
    expected_qcow2_bytes: int = _APT_CACHE_QCOW2_BYTES,
) -> str:
    """Return guest-side zero-trust APT .deb cache shell functions (PLAN_004 v2.1).

    The persistent host cache is NEVER used directly as Dir::Cache::archives.
    It is mounted nodev,nosuid,noexec and treated as an untrusted staging area:
    only files matching signed `apt-get install --print-uris` (filename, size, SHA256)
    are copied to root 0700 local staging, verified with sha256sum on the local copy,
    and atomically moved into /var/cache/apt/archives/.
    """
    if guest_arch not in ('arm64', 'amd64'):
        raise artifacts.DebianArtifactError('invalid_arch', f'不支持的构建架构：{guest_arch}')
    if use_serial_markers:
        mount_impl = f"""gvm_mount_apt_cache() {{
  APT_CACHE_MOUNTED=0
  local _dev_link="${{GVM_APT_CACHE_DEV_LINK:-/dev/disk/by-id/virtio-GVMAPTCACHE}}"
  [ -L "$_dev_link" ] || return 0
  [ -b "$_dev_link" ] || return 0
  local _dev
  _dev="$(readlink -f "$_dev_link" 2>/dev/null || true)"
  [ -n "$_dev" ] && [ -b "$_dev" ] || return 0
  local _root_src _root_pk _dev_name _dev_type _child_cnt _dev_bytes _mnt_check
  _root_src="$(findmnt -n -o SOURCE / 2>/dev/null || true)"
  _root_pk="$(lsblk -no PKNAME "$_root_src" 2>/dev/null | head -n 1 | tr -d '[:space:]' || true)"
  _dev_name="$(basename "$_dev" 2>/dev/null || true)"
  _dev_type="$(lsblk -dn -o TYPE "$_dev" 2>/dev/null | tr -d '[:space:]' || true)"
  _child_cnt="$(lsblk -rn -o NAME "$_dev" 2>/dev/null | wc -l | tr -d '[:space:]' || true)"
  _dev_bytes="$(blockdev --getsize64 "$_dev" 2>/dev/null | tr -d '[:space:]' || true)"
  _mnt_check="$(findmnt -rn -S "$_dev" 2>/dev/null || true)"
  [ "$_dev_type" = "disk" ] || return 0
  [ "$_child_cnt" = "1" ] || return 0
  [ "$_dev_bytes" = "{int(expected_qcow2_bytes)}" ] || return 0
  [ "$_dev" != "$_root_src" ] || return 0
  if [ -n "$_root_pk" ] && [ "$_dev_name" = "$_root_pk" ]; then
    return 0
  fi
  [ -z "$_mnt_check" ] || return 0
  local _blkid_out="" _blkid_rc=0
  _blkid_out="$(blkid -p -o export "$_dev" 2>/dev/null)" || _blkid_rc=$?
  if [ "$_blkid_rc" -eq 2 ] && [ -z "$_blkid_out" ]; then
    # Fresh empty cache disk: format WITHOUT -F
    if mkfs.ext4 -L GVM_APTCACHE -m 0 "$_dev" >/dev/null 2>&1; then
      mkdir -p "$APT_CACHE_MNT"
      if mount -t ext4 -o nodev,nosuid,noexec,discard "$_dev" "$APT_CACHE_MNT" 2>/dev/null; then
        APT_CACHE_MOUNTED=1
      fi
    fi
  elif [ "$_blkid_rc" -eq 0 ]; then
    local _fs_type _fs_label _pt_type _fsck_rc=0
    _fs_type="$(printf '%s\\n' "$_blkid_out" | awk -F= '$1=="TYPE"{{print $2; exit}}')"
    _fs_label="$(printf '%s\\n' "$_blkid_out" | awk -F= '$1=="LABEL"{{print $2; exit}}')"
    _pt_type="$(printf '%s\\n' "$_blkid_out" | awk -F= '$1=="PTTYPE"{{print $2; exit}}')"
    if [ -z "$_pt_type" ] && [ "$_fs_type" = "ext4" ] && [ "$_fs_label" = "GVM_APTCACHE" ]; then
      e2fsck -p "$_dev" >/dev/null 2>&1 || _fsck_rc=$?
      if [ "$_fsck_rc" -ge 4 ]; then
        mkfs.ext4 -F -L GVM_APTCACHE -m 0 "$_dev" >/dev/null 2>&1 || return 0
      fi
      mkdir -p "$APT_CACHE_MNT"
      if mount -t ext4 -o nodev,nosuid,noexec,discard "$_dev" "$APT_CACHE_MNT" 2>/dev/null; then
        APT_CACHE_MOUNTED=1
      fi
    fi
  fi
  return 0
}}"""
    else:
        mount_impl = """gvm_mount_apt_cache() {
  APT_CACHE_MOUNTED=0
  mkdir -p "$APT_CACHE_MNT"
  if mount -t virtiofs -o nodev,nosuid,noexec gvm-apt-cache "$APT_CACHE_MNT" 2>/dev/null; then
    APT_CACHE_MOUNTED=1
  fi
  return 0
}"""
    return f"""GVM_GUEST_ARCH="{guest_arch}"
APT_CACHE_MNT="${{GVM_APT_CACHE_MNT:-/mnt/gvm-apt-cache}}"
APT_ARCHIVES_DIR="${{GVM_APT_ARCHIVES_DIR:-/var/cache/apt/archives}}"
APT_STAGE_DIR="${{GVM_APT_STAGE_DIR:-/var/cache/apt/gvm-stage}}"
APT_CACHE_MOUNTED=0
APT_CACHE_HITS=0
APT_CACHE_REJECTED=0
APT_CACHE_FALLBACK=0
APT_CACHE_STATS_EMITTED=0

{mount_impl}

gvm_emit_apt_cache_stats_once() {{
  if [ "$APT_CACHE_STATS_EMITTED" -eq 0 ]; then
    APT_CACHE_STATS_EMITTED=1
    emit_apt_cache_stats "$APT_CACHE_HITS" "$APT_CACHE_REJECTED" "$APT_CACHE_FALLBACK"
  fi
}}

gvm_unmount_apt_cache() {{
  gvm_emit_apt_cache_stats_once
  if [ "$APT_CACHE_MOUNTED" -eq 1 ]; then
    sync 2>/dev/null || true
    umount "$APT_CACHE_MNT" 2>/dev/null || true
    APT_CACHE_MOUNTED=0
  fi
}}

gvm_apt_cache_build_manifest() {{
  local _manifest="$1"
  shift
  : > "$_manifest"
  apt-get install --print-uris -qq --no-install-recommends "$@" 2>/dev/null \\
    | awk -v arch="$GVM_GUEST_ARCH" '
        NF == 4 && $3 ~ /^[1-9][0-9]{{0,11}}$/ && $4 ~ /^SHA256:[0-9a-f]{{64}}$/ {{
          fn = $2
          if (fn ~ /^[a-z0-9][a-z0-9.+-]+_[A-Za-z0-9.+~-]+(%3a[A-Za-z0-9.+~-]+)?_(arm64|amd64|all)\\.deb$/) {{
            if (fn ~ ("_(" arch "|all)\\.deb$")) {{
              print fn "\\t" $3 "\\t" substr($4, 8)
            }}
          }}
        }}
      ' > "$_manifest" || true
}}

gvm_apt_cache_stage_in() {{
  local _manifest="$1"
  [ "$APT_CACHE_MOUNTED" -eq 1 ] && [ -s "$_manifest" ] || return 0
  rm -rf "$APT_STAGE_DIR"
  mkdir -p "$APT_STAGE_DIR" "$APT_ARCHIVES_DIR"
  chmod 0700 "$APT_STAGE_DIR"
  : > "$APT_STAGE_DIR/.imported.list"
  awk -F'\\t' '{{print $1}}' "$_manifest" > "$APT_STAGE_DIR/.wanted.list"

  # Prune stale/unrelated/unsafe entries in untrusted cache mount
  local _entry _base
  while IFS= read -r -d '' _entry; do
    _base="$(basename "$_entry")"
    [ "$_base" = "lost+found" ] && continue
    if [ -L "$_entry" ] || [ -d "$_entry" ] || ! grep -Fqx -- "$_base" "$APT_STAGE_DIR/.wanted.list"; then
      rm -rf -- "$_entry" 2>/dev/null || true
    fi
  done < <(find "$APT_CACHE_MNT" -mindepth 1 -maxdepth 1 -print0 2>/dev/null)

  # Copy into local root 0700 staging FIRST, verify size + sha256sum on local copy, then mv into archives
  local _fn _exp_sz _exp_sha _src _src_sz _tmp _tmp_sz _got_sha _checked=0
  while IFS=$'\\t' read -r _fn _exp_sz _exp_sha; do
    [ -n "$_fn" ] || continue
    _src="$APT_CACHE_MNT/$_fn"
    if [ ! -e "$_src" ] && [ ! -L "$_src" ]; then
      continue
    fi
    if [ -L "$_src" ] || [ ! -f "$_src" ]; then
      rm -rf -- "$_src" 2>/dev/null || true
      APT_CACHE_REJECTED=$((APT_CACHE_REJECTED + 1))
      continue
    fi
    _src_sz="$(stat -c %s "$_src" 2>/dev/null || echo -1)"
    if [ "$_src_sz" != "$_exp_sz" ]; then
      rm -f -- "$_src" 2>/dev/null || true
      APT_CACHE_REJECTED=$((APT_CACHE_REJECTED + 1))
      continue
    fi
    _tmp="$APT_STAGE_DIR/$_fn"
    rm -f -- "$_tmp"
    if ! cp --no-dereference -- "$_src" "$_tmp" 2>/dev/null; then
      rm -f -- "$_tmp" "$_src" 2>/dev/null || true
      APT_CACHE_REJECTED=$((APT_CACHE_REJECTED + 1))
      continue
    fi
    _tmp_sz="$(stat -c %s "$_tmp" 2>/dev/null || echo -1)"
    _got_sha="$(sha256sum "$_tmp" 2>/dev/null | awk '{{print $1}}')"
    if [ "$_tmp_sz" = "$_exp_sz" ] && [ "$_got_sha" = "$_exp_sha" ]; then
      mv -f -- "$_tmp" "$APT_ARCHIVES_DIR/$_fn"
      printf '%s\\n' "$_fn" >> "$APT_STAGE_DIR/.imported.list"
      APT_CACHE_HITS=$((APT_CACHE_HITS + 1))
    else
      rm -f -- "$_tmp" "$_src" 2>/dev/null || true
      APT_CACHE_REJECTED=$((APT_CACHE_REJECTED + 1))
    fi
    _checked=$((_checked + 1))
    if [ $((_checked % 20)) -eq 0 ]; then
      emit_step gui_deps
    fi
  done < "$_manifest"
}}

gvm_apt_cache_clear_imported() {{
  if [ -f "$APT_STAGE_DIR/.imported.list" ]; then
    local _fn
    while IFS= read -r _fn; do
      [ -n "$_fn" ] && rm -f -- "$APT_ARCHIVES_DIR/$_fn" 2>/dev/null || true
    done < "$APT_STAGE_DIR/.imported.list"
  fi
  rm -f -- "$APT_ARCHIVES_DIR/partial/"* 2>/dev/null || true
  rm -rf "$APT_STAGE_DIR"
}}

gvm_apt_cache_stage_out() {{
  local _manifest="$1"
  if [ "$APT_CACHE_MOUNTED" -eq 1 ] && [ -s "$_manifest" ]; then
    local _fn _exp_sz _exp_sha _avail_kb _local _dst _loc_sz _loc_sha
    while IFS=$'\\t' read -r _fn _exp_sz _exp_sha; do
      [ -n "$_fn" ] || continue
      _avail_kb="$(df -Pk "$APT_CACHE_MNT" 2>/dev/null | awk 'NR==2{{print $4}}')"
      if ! [[ "$_avail_kb" =~ ^[0-9]+$ ]] || [ "$_avail_kb" -lt 524288 ]; then
        break
      fi
      _dst="$APT_CACHE_MNT/$_fn"
      if [ -f "$_dst" ] && [ ! -L "$_dst" ] && [ "$(stat -c %s "$_dst" 2>/dev/null || echo -1)" = "$_exp_sz" ] \\
         && [ -f "$APT_STAGE_DIR/.imported.list" ] && grep -Fqx -- "$_fn" "$APT_STAGE_DIR/.imported.list"; then
        continue
      fi
      _local="$APT_ARCHIVES_DIR/$_fn"
      if [ -f "$_local" ] && [ ! -L "$_local" ]; then
        _loc_sz="$(stat -c %s "$_local" 2>/dev/null || echo -1)"
        if [ "$_loc_sz" = "$_exp_sz" ]; then
          _loc_sha="$(sha256sum "$_local" 2>/dev/null | awk '{{print $1}}')"
          if [ "$_loc_sha" = "$_exp_sha" ]; then
            if cp --no-dereference -- "$_local" "$APT_CACHE_MNT/.tmp.$_fn" 2>/dev/null; then
              mv -f -- "$APT_CACHE_MNT/.tmp.$_fn" "$_dst" 2>/dev/null || rm -f -- "$APT_CACHE_MNT/.tmp.$_fn" 2>/dev/null || true
            fi
          fi
        fi
      fi
    done < "$_manifest"
    rm -f -- "$APT_CACHE_MNT"/.tmp.* 2>/dev/null || true
  fi
  gvm_unmount_apt_cache
  rm -rf "$APT_STAGE_DIR" "$_manifest"
}}
"""


def _build_builder_script(
    *,
    proxy_port: int | None,
    mirror: str = 'official',
    mirror_direct: bool = False,
    guest_arch: str = 'arm64',
    use_serial_markers: bool = False,
    build_nonce: str = '',
    apt_cache_enabled: bool = False,
) -> str:
    if guest_arch not in ('arm64', 'amd64'):
        raise artifacts.DebianArtifactError('invalid_arch', f'不支持的构建架构：{guest_arch}')
    mirror_key = artifacts.validate_debian_mirror(mirror)
    proxy_lines = ''
    if proxy_port:
        proxy_lines = (
            f'export http_proxy="http://192.168.127.254:{proxy_port}"\n'
            f'export https_proxy="http://192.168.127.254:{proxy_port}"\n'
            'export HTTP_PROXY="$http_proxy"\n'
            'export HTTPS_PROXY="$https_proxy"\n'
            'export no_proxy="127.0.0.1,localhost"\n'
            'export NO_PROXY="$no_proxy"\n'
        )
    extra_pkgs = ' davfs2' if use_serial_markers else ''
    gui_pkgs = (
        "  ca-certificates curl gnupg dbus-x11 xauth x11-xserver-utils \\\n"
        "  openbox tint2 lxterminal tigervnc-standalone-server tigervnc-tools \\\n"
        f"  {' '.join(artifacts.PINYIN_PACKAGES)}{extra_pkgs} chromium xdg-utils fonts-liberation fonts-dejavu-core fonts-noto-cjk \\\n"
        "  libnss3 libatk1.0-0 libatk-bridge2.0-0 libcups2 libdrm2 libgbm1 libasound2t64 libgtk-3-0"
    )
    apt_cache_unmount_trap = 'declare -F gvm_unmount_apt_cache >/dev/null 2>&1 && gvm_unmount_apt_cache; ' if apt_cache_enabled else ''
    if use_serial_markers:
        if not build_nonce or not re.fullmatch(r'[0-9a-f]{16,64}', build_nonce):
            raise ValueError('build_nonce must be a 16..64 char lowercase hex token for serial markers')
        setup_io = (
            f'BUILD_NONCE="{build_nonce}"\n'
            'exec > >(tee /dev/ttyS0) 2>&1\n'
            'stage=setup\n'
            f'trap \'rc=$?; set +e; {apt_cache_unmount_trap}if ((rc)); then printf "\\nGVM_FAILED=%s %s %s\\n" "$BUILD_NONCE" "$stage" "$rc" > /dev/ttyS0; sync; poweroff -ff 2>/dev/null || {{ echo 1 > /proc/sys/kernel/sysrq 2>/dev/null; echo o > /proc/sysrq-trigger 2>/dev/null; }}; fi\' EXIT\n'
            'emit_step() { printf "\\nGVM_STEP=%s\\n" "$1" > /dev/ttyS0; }\n'
            'emit_apt() { printf "\\nGVM_APT=%s %s %s\\n" "$1" "$2" "$3" > /dev/ttyS0; }\n'
            'emit_apt_cache_stats() { printf "\\nGVM_APTCACHE %s %s %s %s\\n" "$BUILD_NONCE" "$1" "$2" "$3" > /dev/ttyS0; }\n'
        )
        emit_ok_final = (
            'sync\n'
            '_ok_tok="$(printf \'%s:BUILD_OK\' "$BUILD_NONCE" | sha256sum | awk \'{print $1}\')"\n'
            'printf "\\nGVM_BUILD_OK=%s\\n" "${_ok_tok}" > /dev/ttyS0\n'
            'sync\n'
            'sleep 1\n'
        )
        davfs_cleanup = (
            'command -v mount.davfs >/dev/null\n'
            'rm -f /etc/davfs2/secrets\n'
            'if [ -f /etc/davfs2/secrets ] || grep -qE \'\\bdavfs\\b\' /etc/fstab 2>/dev/null; then\n'
            '  echo "ERROR: davfs2 residue detected" >&2\n'
            '  exit 1\n'
            'fi\n'
        )
    else:
        setup_io = (
            'stage=setup\n'
            f'trap \'rc=$?; set +e; {apt_cache_unmount_trap}if ((rc)); then echo "$stage $rc" > /mnt/gvm-out/failed.tmp 2>/dev/null && mv /mnt/gvm-out/failed.tmp /mnt/gvm-out/failed 2>/dev/null; sync; poweroff -ff 2>/dev/null || {{ echo 1 > /proc/sys/kernel/sysrq 2>/dev/null; echo o > /proc/sysrq-trigger 2>/dev/null; }}; fi\' EXIT\n'
            'mkdir -p /mnt/gvm-out\n'
            'mount -t virtiofs gvm-out /mnt/gvm-out\n'
            'exec > >(tee /mnt/gvm-out/build.log /dev/hvc0) 2>&1\n'
            'emit_step() { echo "STEP=$1" > /mnt/gvm-out/step.txt; }\n'
            'emit_apt() { echo "$1 $2 $3" > /mnt/gvm-out/apt.tmp 2>/dev/null && mv /mnt/gvm-out/apt.tmp /mnt/gvm-out/apt 2>/dev/null; }\n'
            'emit_apt_cache_stats() { printf "%s %s %s\\n" "$1" "$2" "$3" > /mnt/gvm-out/apt-cache-stats.tmp 2>/dev/null && mv /mnt/gvm-out/apt-cache-stats.tmp /mnt/gvm-out/apt-cache-stats.txt 2>/dev/null; }\n'
        )
        emit_ok_final = 'sync\necho "OK" > /mnt/gvm-out/BUILD_OK\nsync\n'
        davfs_cleanup = ''

    apt_cache_funcs = (
        _build_apt_cache_shell_functions(guest_arch, use_serial_markers=use_serial_markers) + '\n'
        if apt_cache_enabled else ''
    )
    apt_cache_verify = (
        'gvm_unmount_apt_cache\n'
        'rm -rf /var/cache/apt/gvm-stage /tmp/gvm-gui-manifest.tsv\n'
        'rmdir /mnt/gvm-apt-cache 2>/dev/null || true\n'
        if apt_cache_enabled else ''
    )

    mirror_setup = ''
    mirror_restore = ''
    mirror_verify = ''
    if apt_cache_enabled:
        gui_install_block = (
            'gvm_mount_apt_cache\n'
            'for _i in 1 2 3; do apt-get update -y && break || { rc=$?; [ "$_i" -eq 3 ] && exit "$rc"; sleep 3; }; done\n'
            'gvm_apt_cache_build_manifest /tmp/gvm-gui-manifest.tsv \\\n'
            f'{gui_pkgs}\n'
            'gvm_apt_cache_stage_in /tmp/gvm-gui-manifest.tsv\n'
            'if ! install_packages --no-install-recommends \\\n'
            f'{gui_pkgs}; then\n'
            '  rc=$?\n'
            '  if [ "$APT_CACHE_HITS" -gt 0 ]; then\n'
            '    echo "Cached APT install failed, retrying uncached" >&2\n'
            '    APT_CACHE_FALLBACK=1\n'
            '    dpkg --configure -a || true\n'
            '    gvm_apt_cache_clear_imported\n'
            '    install_packages --no-install-recommends \\\n'
            f'{gui_pkgs}\n'
            '  else\n'
            '    exit "$rc"\n'
            '  fi\n'
            'fi\n'
            'gvm_apt_cache_stage_out /tmp/gvm-gui-manifest.tsv'
        )
    else:
        gui_install_block = (
            'for _i in 1 2 3; do apt-get update -y && break || { rc=$?; [ "$_i" -eq 3 ] && exit "$rc"; sleep 3; }; done\n'
            'install_packages --no-install-recommends \\\n'
            f'{gui_pkgs}'
        )
    if mirror_key != 'official':
        mirror_host = artifacts.DEBIAN_MIRRORS[mirror_key].apt_host
        all_mirror_hosts_re = '|'.join(
            spec.apt_host.replace('.', r'\.')
            for k, spec in artifacts.DEBIAN_MIRRORS.items()
            if k != 'official'
        )
        direct_block = ''
        if proxy_port and mirror_direct:
            direct_block = (
                f'MIRROR_IPS="$(getent ahostsv4 {mirror_host} 2>/dev/null | awk \'{{print $1}}\' | sort -u || true)"\n'
                'if [ -n "$MIRROR_IPS" ] && ! printf "%s\\n" "$MIRROR_IPS" | grep -qE '
                '\'^(0\\.|10\\.|127\\.|169\\.254\\.|172\\.(1[6-9]|2[0-9]|3[0-1])\\.|192\\.168\\.|100\\.(6[4-9]|[7-9][0-9]|1[0-1][0-9]|12[0-7])\\.|198\\.1[89]\\.|22[4-9]\\.|23[0-9]\\.|24[0-9]\\.|25[0-5]\\.)\'; then\n'
                '  cat <<\'DIRECTCFG\' > /etc/apt/apt.conf.d/79gold-mirror-direct\n'
                f'Acquire::https::Proxy::{mirror_host} "DIRECT";\n'
                f'Acquire::http::Proxy::{mirror_host} "DIRECT";\n'
                'DIRECTCFG\n'
                'fi\n'
            )
        mirror_setup = (
            'MIRROR_ACTIVE=0\n'
            'restore_official_mirrors() {\n'
            '  if [ -f /root/.gold-apt-mirrors.orig/debian.list ]; then\n'
            '    cp -f /root/.gold-apt-mirrors.orig/debian.list /etc/apt/mirrors/debian.list\n'
            '  fi\n'
            '  if [ -f /root/.gold-apt-mirrors.orig/debian-security.list ]; then\n'
            '    cp -f /root/.gold-apt-mirrors.orig/debian-security.list /etc/apt/mirrors/debian-security.list\n'
            '  fi\n'
            '  rm -f /etc/apt/apt.conf.d/79gold-mirror-direct\n'
            '}\n'
            'if [ -f /etc/apt/mirrors/debian.list ] && [ -f /etc/apt/mirrors/debian-security.list ] && grep -q "mirror+file:/etc/apt/mirrors/debian.list" /etc/apt/sources.list.d/debian.sources 2>/dev/null; then\n'
            '  mkdir -p /root/.gold-apt-mirrors.orig\n'
            '  cp -a /etc/apt/mirrors/debian.list /root/.gold-apt-mirrors.orig/debian.list\n'
            '  cp -a /etc/apt/mirrors/debian-security.list /root/.gold-apt-mirrors.orig/debian-security.list\n'
            f"  printf 'https://{mirror_host}/debian\\tpriority:1\\nhttps://deb.debian.org/debian\\tpriority:2\\n' > /etc/apt/mirrors/debian.list\n"
            f"  printf 'https://{mirror_host}/debian-security\\tpriority:1\\nhttps://deb.debian.org/debian-security\\tpriority:2\\n' > /etc/apt/mirrors/debian-security.list\n"
            '  MIRROR_ACTIVE=1\n'
            f'{direct_block}'
            'else\n'
            '  echo "WARNING: /etc/apt/mirrors/*.list unavailable; continuing with official Debian mirrors" >&2\n'
            'fi\n\n'
        )
        if apt_cache_enabled:
            gui_install_block = (
                'gvm_mount_apt_cache\n'
                'if [ "$MIRROR_ACTIVE" -eq 1 ]; then\n'
                '  _mirror_ok=0\n'
                '  if apt-get -o Acquire::Retries=2 update -y; then\n'
                '    gvm_apt_cache_build_manifest /tmp/gvm-gui-manifest.tsv \\\n'
                f'{gui_pkgs}\n'
                '    gvm_apt_cache_stage_in /tmp/gvm-gui-manifest.tsv\n'
                '    if install_packages -o Acquire::Retries=2 --no-install-recommends \\\n'
                f'{gui_pkgs}; then\n'
                '      _mirror_ok=1\n'
                '    fi\n'
                '  fi\n'
                '  if [ "$_mirror_ok" -eq 0 ]; then\n'
                '    echo "Mirror APT failed, falling back to official Debian mirrors" >&2\n'
                '    if [ "$APT_CACHE_HITS" -gt 0 ]; then\n'
                '      APT_CACHE_FALLBACK=1\n'
                '    fi\n'
                '    restore_official_mirrors\n'
                '    dpkg --configure -a || true\n'
                '    gvm_apt_cache_clear_imported\n'
                '    rm -rf /var/lib/apt/lists/*\n'
                '    apt-get update -y\n'
                '    gvm_apt_cache_build_manifest /tmp/gvm-gui-manifest.tsv \\\n'
                f'{gui_pkgs}\n'
                '    install_packages --no-install-recommends \\\n'
                f'{gui_pkgs}\n'
                '  fi\n'
                'else\n'
                '  apt-get update -y\n'
                '  gvm_apt_cache_build_manifest /tmp/gvm-gui-manifest.tsv \\\n'
                f'{gui_pkgs}\n'
                '  gvm_apt_cache_stage_in /tmp/gvm-gui-manifest.tsv\n'
                '  if ! install_packages --no-install-recommends \\\n'
                f'{gui_pkgs}; then\n'
                '    rc=$?\n'
                '    if [ "$APT_CACHE_HITS" -gt 0 ]; then\n'
                '      APT_CACHE_FALLBACK=1\n'
                '      dpkg --configure -a || true\n'
                '      gvm_apt_cache_clear_imported\n'
                '      install_packages --no-install-recommends \\\n'
                f'{gui_pkgs}\n'
                '    else\n'
                '      exit "$rc"\n'
                '    fi\n'
                '  fi\n'
                'fi\n'
                'gvm_apt_cache_stage_out /tmp/gvm-gui-manifest.tsv'
            )
        else:
            gui_install_block = (
                'if [ "$MIRROR_ACTIVE" -eq 1 ]; then\n'
                '  if ! (apt-get -o Acquire::Retries=2 update -y && install_packages -o Acquire::Retries=2 --no-install-recommends \\\n'
                f'{gui_pkgs}); then\n'
                '    echo "Mirror APT failed, falling back to official Debian mirrors" >&2\n'
                '    restore_official_mirrors\n'
                '    dpkg --configure -a || true\n'
                '    rm -rf /var/lib/apt/lists/*\n'
                '    apt-get update -y\n'
                '    install_packages --no-install-recommends \\\n'
                f'{gui_pkgs}\n'
                '  fi\n'
                'else\n'
                '  apt-get update -y\n'
                '  install_packages --no-install-recommends \\\n'
                f'{gui_pkgs}\n'
                'fi'
            )
        mirror_restore = (
            'restore_official_mirrors\n'
            'if [ "$MIRROR_ACTIVE" -eq 1 ]; then\n'
            '  for _f in debian.list debian-security.list; do\n'
            '    if ! cmp -s "/root/.gold-apt-mirrors.orig/$_f" "/etc/apt/mirrors/$_f"; then\n'
            '      echo "ERROR: $_f not restored to official mirror" >&2\n'
            '      exit 1\n'
            '    fi\n'
            '  done\n'
            'fi\n'
            'rm -rf /root/.gold-apt-mirrors.orig\n'
        )
        mirror_verify = (
            f"if [ -e /etc/apt/apt.conf.d/79gold-mirror-direct ] || grep -rqE '{all_mirror_hosts_re}' /etc/apt/ || ( [ \"$MIRROR_ACTIVE\" -eq 1 ] && ( ! grep -q 'deb.debian.org' /etc/apt/mirrors/debian.list || ! grep -q 'deb.debian.org' /etc/apt/mirrors/debian-security.list ) ); then\n"
            '  echo "ERROR: apt mirror residue detected" >&2\n'
            '  exit 1\n'
            'fi\n'
        )
    return f"""#!/usr/bin/env bash
set -euo pipefail
set +x
{setup_io}export DEBIAN_FRONTEND=noninteractive
{proxy_lines}
sysctl -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1 2>/dev/null || true
systemctl stop --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service 2>/dev/null || true
if [ -f /etc/apt/sources.list.d/debian.sources ]; then
  sed -i 's/^Types: deb deb-src$/Types: deb/' /etc/apt/sources.list.d/debian.sources
  sed -i 's/ trixie-backports//g' /etc/apt/sources.list.d/debian.sources
fi
cat <<'APTCFG' > /etc/apt/apt.conf.d/80gold-retries
Acquire::Retries "5";
Acquire::http::Timeout "30";
Acquire::https::Timeout "30";
Acquire::ForceIPv4 "true";
Acquire::Languages "none";
DPkg::Lock::Timeout "600";
APTCFG

install_packages() {{
  apt-get -o APT::Status-Fd=3 install -y "$@" 3> >(set +e; while IFS=: read -r kind pkg pct rest; do
    if [[ $kind == dlstatus || $kind == pmstatus ]]; then
      emit_apt "$stage" "$kind" "$pct"
    fi
  done)
}}

{apt_cache_funcs}{mirror_setup}stage=gui_deps
emit_step gui_deps
{gui_install_block}

stage=signing_key
emit_step claude_desktop
mkdir -p /etc/apt/keyrings
curl --connect-timeout 15 --max-time 90 --retry 5 --retry-all-errors --retry-delay 2 -fsSL https://downloads.claude.ai/claude-desktop/key.asc -o /tmp/anthropic.asc
# Enforce exact single primary key fingerprint matching pinned Anthropic signing key
PRIMARY_FPRS="$(gpg --show-keys --with-colons /tmp/anthropic.asc | awk -F: '/^pub:/ {{want=1; next}} want && /^fpr:/ {{print $10; want=0}}')"
if [ "$PRIMARY_FPRS" != "{artifacts.ANTHROPIC_APT_GPG_FPR}" ]; then
  echo "ERROR: Anthropic primary GPG fingerprint mismatch: $PRIMARY_FPRS"
  exit 1
fi
gpg --dearmor < /tmp/anthropic.asc > /etc/apt/keyrings/anthropic-claude.gpg
chmod 0644 /etc/apt/keyrings/anthropic-claude.gpg
rm -f /tmp/anthropic.asc

cat <<'REPO' > /etc/apt/sources.list.d/anthropic-claude.sources
Types: deb
URIs: https://downloads.claude.ai/claude-desktop/apt/stable
Suites: stable
Components: main
Architectures: {guest_arch}
Signed-By: /etc/apt/keyrings/anthropic-claude.gpg
REPO

stage=claude_desktop
for _i in 1 2 3; do apt-get update -y && break || {{ rc=$?; [ "$_i" -eq 3 ] && exit "$rc"; sleep 3; }}; done
install_packages claude-desktop

stage=claude_cli
emit_step claude_cli
id -u golduser >/dev/null 2>&1 || useradd -m -s /bin/bash golduser
cat <<'CURLRC' > /home/golduser/.curlrc
connect-timeout = 30
speed-limit = 10240
speed-time = 60
retry = 3
CURLRC
chown golduser:golduser /home/golduser/.curlrc
chmod 0600 /home/golduser/.curlrc
for _i in 1 2 3; do timeout 900 runuser -u golduser -- env http_proxy="${{http_proxy:-}}" https_proxy="${{https_proxy:-}}" HTTP_PROXY="${{HTTP_PROXY:-}}" HTTPS_PROXY="${{HTTPS_PROXY:-}}" no_proxy="${{no_proxy:-}}" NO_PROXY="${{NO_PROXY:-}}" bash -c 'curl -fsSL --connect-timeout 30 --max-time 300 https://claude.ai/install.sh | bash' && break || {{ rc=$?; [ "$_i" -eq 3 ] && exit "$rc"; sleep 5; }}; done
rm -f /home/golduser/.curlrc
su - golduser -c 'export PATH="$HOME/.local/bin:$PATH"; command -v claude >/dev/null'
command -v vncpasswd >/dev/null

cat <<'DESK' > /usr/share/applications/gold-browser.desktop
[Desktop Entry]
Name=Chromium (Gold VM)
Exec=/usr/local/bin/gold-browser %U
Terminal=false
Type=Application
Categories=Network;WebBrowser;
MimeType=text/html;text/xml;application/xhtml+xml;x-scheme-handler/http;x-scheme-handler/https;
DESK
update-desktop-database /usr/share/applications 2>/dev/null || true

{apt_cache_verify}{mirror_restore}apt-get clean
rm -rf /var/lib/apt/lists/*
cloud-init clean --logs --machine-id || {{ echo "cloud-init clean failed, using shell fallback" >&2; rm -rf /var/lib/cloud/instances /var/lib/cloud/instance /var/lib/cloud/sem /var/lib/cloud/data /var/log/cloud-init*; }}
truncate -s 0 /etc/machine-id
rm -f /var/lib/dbus/machine-id /var/lib/systemd/random-seed /etc/ssh/ssh_host_*
rm -rf /home/golduser/.cache /tmp/*
find /var/log -type f -delete
{davfs_cleanup}{mirror_verify}{emit_ok_final}trap - EXIT
set +e
timeout 10 systemctl --no-block poweroff 2>/dev/null || true
sleep 5
sync
echo 1 > /proc/sys/kernel/sysrq 2>/dev/null || true
echo s > /proc/sysrq-trigger 2>/dev/null || true
sleep 1
echo u > /proc/sysrq-trigger 2>/dev/null || true
sleep 1
poweroff -ff 2>/dev/null || echo o > /proc/sysrq-trigger 2>/dev/null || poweroff
"""


def _make_builder_seed(
    seed_iso: Path,
    *,
    work_root: Path,
    proxy_port: int | None,
    mirror: str = 'official',
    mirror_direct: bool = False,
    guest_arch: str = 'arm64',
    use_serial_markers: bool = False,
    build_nonce: str = '',
    apt_cache_enabled: bool = False,
) -> None:
    script = _build_builder_script(
        proxy_port=proxy_port,
        mirror=mirror,
        mirror_direct=mirror_direct,
        guest_arch=guest_arch,
        use_serial_markers=use_serial_markers,
        build_nonce=build_nonce,
        apt_cache_enabled=apt_cache_enabled,
    )
    meta_data = f'instance-id: gold-build-{int(time.time())}\nlocal-hostname: gold-golden\n'
    b64 = base64.b64encode(script.encode('utf-8')).decode('ascii')
    user_data = (
        '#cloud-config\n'
        'write_files:\n'
        '  - path: /usr/local/bin/gold-build-golden.sh\n'
        "    permissions: '0755'\n"
        '    encoding: b64\n'
        f'    content: {b64}\n'
        'runcmd:\n'
        '  - [bash, /usr/local/bin/gold-build-golden.sh]\n'
    )
    if use_serial_markers or pcompat.IS_WINDOWS or not Path('/usr/bin/hdiutil').is_file():
        iso9660_builder.write_iso_file(
            seed_iso,
            'cidata',
            {
                'meta-data': meta_data.encode('utf-8'),
                'user-data': user_data.encode('utf-8'),
            },
        )
        return
    tmp = Path(tempfile.mkdtemp(prefix='seed-', dir=str(work_root)))
    os.chmod(tmp, 0o700)
    try:
        (tmp / 'meta-data').write_text(meta_data, encoding='utf-8')
        (tmp / 'user-data').write_text(user_data, encoding='utf-8')
        subprocess.run(
            ['/usr/bin/hdiutil', 'makehybrid', '-iso', '-joliet', '-default-volume-name', 'cidata', '-o', str(seed_iso), str(tmp)],
            check=True, capture_output=True, text=True, timeout=60,
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _parse_serial_markers(serial_path: Path, expected_nonce: str) -> tuple[str, str | None, str | None, bool]:
    """Parse structured GVM_* markers from builder serial log.

    Returns (last_step, last_apt, failed_marker, ok_matched).
    `ok_matched` requires the runtime-computed SHA-256(nonce:BUILD_OK) token so
    raw script echoes can never forge build success.
    """
    if not serial_path.is_file():
        return '', None, None, False
    last_step = ''
    last_apt: str | None = None
    failed_marker: str | None = None
    ok_matched = False
    ok_token = _build_ok_token(expected_nonce)
    ok_re = re.compile(r'(?:^|\s)GVM_BUILD_OK=([0-9a-f]{64})(?:\s|$)')
    step_re = re.compile(r'(?:^|\s)GVM_STEP=([A-Za-z0-9_.-]+)')
    apt_re = re.compile(r'(?:^|\s)GVM_APT=([^\r\n]+)')
    fail_re = re.compile(rf'(?:^|\s)GVM_FAILED={re.escape(expected_nonce)}\s+([^\r\n]+)')
    try:
        with serial_path.open('r', encoding='utf-8', errors='replace') as fin:
            for raw in fin:
                m_step = step_re.search(raw)
                if m_step:
                    last_step = 'STEP=' + m_step.group(1).strip()
                m_apt = apt_re.search(raw)
                if m_apt:
                    last_apt = m_apt.group(1).strip()
                m_fail = fail_re.search(raw)
                if m_fail:
                    failed_marker = m_fail.group(1).strip()
                m_ok = ok_re.search(raw)
                if m_ok and m_ok.group(1) == ok_token:
                    ok_matched = True
    except OSError:
        pass
    return last_step, last_apt, failed_marker, ok_matched


def _qemu_escape(path: Path) -> str:
    """Escape commas in QEMU QemuOpts file= values."""
    return str(path).replace(',', ',,')


def _build_windows_qemu_cmd(
    *,
    qemu_bin: Path,
    ovmf_code: Path,
    efi: Path,
    disk: Path,
    seed_iso: Path,
    relay_port: int,
    serial_log: Path,
    apt_cache_disk: Path | None = None,
) -> list[str]:
    """Build fail-closed QEMU argv for Windows golden image build (-nodefaults, single netdev, no -no-shutdown)."""
    cmd = [
        str(qemu_bin),
        '-no-user-config',
        '-machine', f'q35,accel={pcompat.windows_qemu_accel()}',
        '-cpu', pcompat.windows_qemu_cpu(),
        '-smp', '4',
        '-m', '4096',
        '-nodefaults',
        '-display', 'none',
        '-monitor', 'none',
        '-drive', f'if=pflash,format=raw,readonly=on,file={_qemu_escape(ovmf_code)}',
        '-drive', f'if=pflash,format=raw,file={_qemu_escape(efi)}',
        '-drive', f'if=virtio,format=qcow2,file={_qemu_escape(disk)}',
    ]
    if apt_cache_disk is not None:
        cmd.extend([
            '-drive', f'if=none,id=aptcache,format=qcow2,file={_qemu_escape(apt_cache_disk)},discard=unmap',
            '-device', 'virtio-blk-pci,drive=aptcache,serial=GVMAPTCACHE',
        ])
    cmd.extend([
        '-drive', f'id=cd-seed,if=none,media=cdrom,readonly=on,format=raw,file={_qemu_escape(seed_iso)}',
        '-device', 'ide-cd,bus=ide.0,drive=cd-seed',
        '-netdev', f'socket,id=net0,connect=127.0.0.1:{relay_port}',
        '-device', f'virtio-net-pci,netdev=net0,mac={GUEST_MAC}',
        '-device', 'virtio-rng-pci',
        '-serial', f'file:{serial_log}',
    ])
    return cmd


def _build_golden_windows_qemu(
    state_dir: Path,
    source_dir: Path,
    *,
    staged_file: Path | None,
    disk_gib: int,
    proxy_port: int | None,
    mirror: str,
    mirror_direct: bool,
    job_id: str,
    build_timeout_seconds: float | None,
    cancel_check,
    set_policy_cb,
    report,
    telemetry_out: dict | None = None,
) -> dict:
    def _check_cancel() -> None:
        if callable(cancel_check) and cancel_check():
            raise artifacts.DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消')

    tcg_dev = pcompat.windows_tcg_dev_enabled()
    accel_label = 'TCG 软件模拟（开发测试模式）' if tcg_dev else 'WHPX 加速'
    report('preparing_tools', 5, f'正在检查 QEMU 虚拟化引擎、OVMF 固件与 {accel_label}')
    if pcompat.IS_WINDOWS and not tcg_dev and not pcompat.check_whpx_available():
        raise artifacts.DebianArtifactError(
            'whpx_unavailable',
            'Windows 虚拟机监控程序平台（WHPX）未启用；请在“启用或关闭 Windows 功能”中开启后重启电脑',
        )
    qemu_bin = artifacts.locate_qemu_binary(state_dir, source_dir=source_dir)
    qemu_img = artifacts.locate_qemu_img_binary(state_dir, source_dir=source_dir)
    ovmf = artifacts.locate_ovmf_firmware(state_dir, source_dir=source_dir)
    if qemu_bin is None or qemu_img is None or ovmf is None:
        raise artifacts.DebianArtifactError('qemu_missing', '缺少 QEMU 或 OVMF UEFI 固件组件')
    ovmf_code, ovmf_vars_tpl = ovmf
    _check_cancel()

    report('preparing_tools', 12, '正在校验并准备官方 Windows gvproxy 网络后端')
    gvproxy_bin = artifacts.ensure_debian_gvproxy(
        state_dir, allow_download=True, source_dir=source_dir, proxy_port=proxy_port, cancel_check=cancel_check
    )
    _check_cancel()

    report('preparing_tools', 20, '正在下载并校验官方 Linux AMD64 Mihomo 核心')
    artifacts.ensure_mihomo_linux(
        state_dir, allow_download=True, proxy_port=proxy_port, cancel_check=cancel_check, arch='amd64'
    )
    _check_cancel()

    dl_source_label = '官方源' if mirror == 'official' else artifacts.DEBIAN_MIRRORS[artifacts.DEBIAN_MIRRORS[mirror].cloud_mirror_key or 'official'].label
    report('downloading_debian', 26, f'正在获取并校验官方 Debian 13 AMD64 镜像（来源：{dl_source_label}）')
    img_resume_info: dict = {}
    img_res = ensure_debian_base_image(
        state_dir,
        arch='amd64',
        staged_file=staged_file,
        proxy_port=proxy_port,
        mirror=mirror,
        progress_cb=report,
        cancel_check=cancel_check,
        return_source=True,
        resume_info_out=img_resume_info,
    )
    base_qcow2, cloud_source = img_res if isinstance(img_res, tuple) else (img_res, 'official')
    if telemetry_out is not None:
        telemetry_out['debian_image_resumed'] = bool(img_resume_info.get('resumed', False))
    _check_cancel()

    apt_cache_disk = _prepare_windows_apt_cache_disk(state_dir, qemu_img=qemu_img)
    apt_cache_enabled = apt_cache_disk is not None
    _qcow2_path_unused, dirty_path = _windows_apt_cache_paths(state_dir)
    if telemetry_out is not None:
        telemetry_out['apt_cache_enabled'] = apt_cache_enabled

    work_base = artifacts.tmp_root(state_dir)
    work = Path(tempfile.mkdtemp(prefix='gold-deb-builder-', dir=str(work_base))).resolve(strict=True)
    pcompat.harden_private_path(work, is_dir=True)
    build_succeeded = False
    try:
        report('extracting_disk', 38, f'正在准备 qcow2 系统盘并调整容量至 {disk_gib} GiB')
        disk = work / 'disk.qcow2'
        efi = work / 'efi-vars.bin'
        shutil.copyfile(base_qcow2, disk)
        shutil.copyfile(ovmf_vars_tpl, efi)
        pcompat.harden_private_path(disk, is_dir=False)
        pcompat.harden_private_path(efi, is_dir=False)

        resize_res = subprocess.run(
            [str(qemu_img), 'resize', str(disk), f'{disk_gib}G'],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, check=False,
            env=pcompat.clean_subprocess_env(), **pcompat.popen_hidden_kwargs(),
        )
        if resize_res.returncode != 0:
            raise artifacts.DebianArtifactError('qcow2_resize_failed', '无法调整 Debian qcow2 磁盘容量')
        _check_cancel()

        build_nonce = secrets.token_hex(16)
        seed_iso = work / 'seed.iso'
        _make_builder_seed(
            seed_iso,
            work_root=work,
            proxy_port=proxy_port,
            mirror=mirror,
            mirror_direct=mirror_direct,
            guest_arch='amd64',
            use_serial_markers=True,
            build_nonce=build_nonce,
            apt_cache_enabled=apt_cache_enabled,
        )
        _check_cancel()

        build_policy = debian_policy.DebianBuildPacketPolicy(proxy_port=proxy_port, guest_mac=GUEST_MAC)
        set_policy_cb(build_policy)

        gv_port = qemu_net_relay.reserve_loopback_port()
        gv_cfg = work / 'gv.yaml'
        gv_cfg.write_text(
            'stack:\n'
            '  subnet: "192.168.127.0/24"\n'
            '  gatewayIP: "192.168.127.1"\n'
            '  deviceIP: "192.168.127.2"\n'
            '  hostIP: "192.168.127.254"\n'
            '  gatewayMacAddress: "5a:94:ef:e4:0c:dd"\n'
            '  dhcpStaticLeases:\n'
            f'    "192.168.127.2": "{GUEST_MAC}"\n',
            encoding='utf-8',
        )

        job_obj: pcompat.WindowsJobObject | None = None
        backend_log = None
        backend: subprocess.Popen | None = None
        relay: qemu_net_relay.QemuPacketRelay | None = None
        child: subprocess.Popen | None = None
        serial_log = work / 'serial.log'
        try:
            job_obj = pcompat.WindowsJobObject()
            backend_log = (work / 'gvproxy.log').open('wb')
            backend = pcompat.popen_in_job(
                [str(gvproxy_bin), '--config', str(gv_cfg),
                 '--listen-qemu', f'tcp://127.0.0.1:{gv_port}',
                 '--mtu', '1500'],
                job_obj,
                stdin=subprocess.DEVNULL, stdout=backend_log, stderr=subprocess.STDOUT,
                env=pcompat.clean_subprocess_env(), **pcompat.popen_hidden_kwargs(),
            )
            relay = qemu_net_relay.QemuPacketRelay(
                gvproxy_port=gv_port,
                policy=build_policy,
                expected_peer_pid_fn=lambda: child.pid if child is not None else None,
                peer_pid_lookup_fn=pcompat.lookup_loopback_peer_pid if pcompat.IS_WINDOWS else None,
            )
            relay.connect_backend(timeout=15.0, expected_backend_pid=backend.pid)
            eta_hint = '（TCG 软件模拟开发模式，耗时较长）' if tcg_dev else '（通常 5-15 分钟）'
            report('installing_desktop_claude', 45, f'正在启动隔离 QEMU VM 安装桌面环境、Chromium 与官方 Claude Desktop{eta_hint}')
            qemu_cmd = _build_windows_qemu_cmd(
                qemu_bin=qemu_bin,
                ovmf_code=ovmf_code,
                efi=efi,
                disk=disk,
                seed_iso=seed_iso,
                relay_port=relay.listen_port,
                serial_log=serial_log,
                apt_cache_disk=apt_cache_disk,
            )
            if apt_cache_disk is not None:
                # R2-7: write dirty marker BEFORE launching QEMU; only cleared after clean exit + BUILD_OK
                registry.write_private(dirty_path, {'job_id': job_id, 'started_at': _now_iso()})
            child = pcompat.popen_in_job(
                qemu_cmd,
                job_obj,
                stdin=subprocess.DEVNULL, cwd=str(qemu_bin.parent),
                env=pcompat.clean_subprocess_env(), **pcompat.popen_hidden_kwargs(),
            )

            default_timeout = 3600.0 if tcg_dev else _build_timeout_seconds()
            timeout_secs = float(build_timeout_seconds) if build_timeout_seconds is not None else default_timeout
            t_start = time.monotonic()
            t_end = t_start + timeout_secs
            stall_limit = _STALL_ABORT_SECONDS * 2.0 if tcg_dev else _STALL_ABORT_SECONDS
            last_step = ''
            last_poll = t_start - 2
            received = 0
            total_received = 0
            rate_window: deque[tuple[float, int]] = deque()
            last_activity_at = t_start
            last_progress_sig = ('', '', -1)
            blocked_since: float | None = None

            while child.poll() is None and time.monotonic() < t_end:
                _check_cancel()
                if backend.poll() is not None:
                    raise artifacts.DebianArtifactError('gvproxy_exited', '构建网络后端 gvproxy 异常退出')
                try:
                    step_rx = relay.step(timeout=0.05)
                except Exception as exc:
                    # Fail closed: any relay/policy/protocol error kills the VM immediately.
                    job_obj.terminate_all()
                    raise artifacts.DebianArtifactError('relay_error', f'构建网络中继异常中止（{type(exc).__name__}）') from None
                received += step_rx
                total_received += step_rx
                now = time.monotonic()
                if now - last_poll >= 1.0:
                    _check_cancel()
                    cur, apt_line, failed_marker, _ok = _parse_serial_markers(serial_log, build_nonce)
                    serial_size = _safe_regular_size(serial_log)
                    progress_sig = (cur, apt_line or '', serial_size)
                    if received >= 4096 or progress_sig != last_progress_sig:
                        last_activity_at = now
                        last_progress_sig = progress_sig
                    rate_window.append((now, received))
                    while rate_window and now - rate_window[0][0] > 60.0:
                        rate_window.popleft()
                    if failed_marker is not None:
                        raise _format_guest_failure(failed_marker)
                    if cur in BUILD_STEPS:
                        pct, message = BUILD_STEPS[cur]
                        if apt_line:
                            fields = apt_line.split()
                            if len(fields) == 3 and fields[0] == cur.removeprefix('STEP='):
                                try:
                                    percent = float(fields[2])
                                except ValueError:
                                    percent = -1
                                if 0 <= percent <= 100 and fields[1] in ('dlstatus', 'pmstatus'):
                                    action = '软件包下载' if fields[1] == 'dlstatus' else '软件包安装'
                                    message += f' · {action} {percent:.1f}%'
                        rate = received / (now - last_poll) / 1048576
                        message += f' · 虚拟机接收 {rate:.2f} MiB/s'
                        if message != last_step:
                            report('installing_desktop_claude', pct, message)
                            last_step = message
                    snap = build_policy.snapshot()
                    counters = snap.get('counters') or {}
                    if (proxy_port is None or mirror_direct) and counters.get('drop.non_public_ip', 0) >= 5 and total_received < 16384:
                        if blocked_since is None:
                            blocked_since = now
                        elif now - blocked_since >= _NETWORK_BLOCK_ABORT_SECONDS:
                            avg_rate = sum(b for _, b in rate_window) / max(1.0, min(60.0, now - t_start)) / 1048576
                            block_msg = (
                                '国内镜像直连出站被策略拦截（疑似本机代理 Fake-IP），请改用官方源后重试'
                                if proxy_port is not None
                                else '构建虚拟机出站被策略拦截（疑似本机代理 Fake-IP 或非公网 DNS 解析）'
                            )
                            diag.record_download_event(
                                component='golden_build', stage='error', state_dir=state_dir,
                                mirror_key=mirror, proxy_configured=proxy_port is not None, proxy_port=proxy_port,
                                error_code='packet_drop_non_public_ip',
                            )
                            raise artifacts.DebianArtifactError(
                                'fake_ip_dns_detected',
                                _format_build_diagnostics(
                                    block_msg,
                                    last_step=last_step,
                                    avg_rate_mib=avg_rate,
                                    packet_stats=snap,
                                    job_id=job_id,
                                    proxy_port=proxy_port,
                                ),
                            )
                    else:
                        blocked_since = None
                    if now - last_activity_at >= stall_limit:
                        avg_rate = sum(b for _, b in rate_window) / max(1.0, min(60.0, now - t_start)) / 1048576
                        raise artifacts.DebianArtifactError(
                            'golden_build_stalled',
                            _format_build_diagnostics(
                                'Debian 13 母镜像构建长时间无进展，已提前中止且未发布不完整磁盘',
                                last_step=last_step,
                                avg_rate_mib=avg_rate,
                                packet_stats=snap,
                                job_id=job_id,
                                proxy_port=proxy_port,
                            ),
                        )
                    received = 0
                    last_poll = now

            _check_cancel()

            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)
                now = time.monotonic()
                avg_rate = sum(b for _, b in rate_window) / max(1.0, min(60.0, now - t_start)) / 1048576
                raise artifacts.DebianArtifactError(
                    'golden_build_timeout',
                    _format_build_diagnostics(
                        'Debian 13 母镜像构建超时，未发布不完整磁盘',
                        last_step=last_step,
                        avg_rate_mib=avg_rate,
                        packet_stats=build_policy.snapshot(),
                        job_id=job_id,
                        proxy_port=proxy_port,
                    ),
                )

            _cur, _apt, failed_marker, ok_matched = _parse_serial_markers(serial_log, build_nonce)
            cache_stats = _parse_serial_apt_cache_stats(serial_log, build_nonce)
            if cache_stats is not None and telemetry_out is not None:
                telemetry_out['apt_cache_hits'] = cache_stats[0]
                telemetry_out['apt_cache_rejected'] = cache_stats[1]
                telemetry_out['apt_cache_fallback'] = cache_stats[2]
            if failed_marker is not None:
                raise _format_guest_failure(failed_marker)
            if child.returncode != 0 or not ok_matched:
                raise _format_unmarked_failure(_cur)

            if apt_cache_disk is not None:
                _unlink_safe_no_symlink(dirty_path)

            report('importing_golden', 95, '正在校验并发布新代际 Debian 13 AMD64 母镜像')
            meta = artifacts.import_golden_template(
                state_dir,
                disk,
                efi,
                disk_format='qcow2',
                guest_os='debian-13-amd64',
                logical_gib_override=float(disk_gib),
                qemu_img_bin=qemu_img,
                features={
                    'claude_desktop': True,
                    'claude_cli': True,
                    'chromium': True,
                    'tint2': True,
                    'lxterminal': True,
                    'cjk_fonts': True,
                    'apt_mirror': mirror,
                    'cloud_image_source': cloud_source,
                    'debian_image_resumed': bool(img_resume_info.get('resumed', False)),
                    'apt_cache_enabled': apt_cache_enabled,
                    'apt_cache_hits': cache_stats[0] if cache_stats is not None else 0,
                    'apt_cache_rejected': cache_stats[1] if cache_stats is not None else 0,
                    'apt_cache_fallback': cache_stats[2] if cache_stats is not None else False,
                },
            )
            build_succeeded = True
            diag.record_download_event(
                component='golden_build',
                stage='success',
                state_dir=state_dir,
                mirror_key=mirror,
                proxy_configured=proxy_port is not None,
                proxy_port=proxy_port,
                debian_image_resumed=bool(img_resume_info.get('resumed', False)),
                apt_cache_enabled=apt_cache_enabled,
                apt_cache_hits=cache_stats[0] if cache_stats is not None else 0,
                apt_cache_rejected=cache_stats[1] if cache_stats is not None else 0,
                apt_cache_fallback=cache_stats[2] if cache_stats is not None else False,
            )
            report('completed', 100, f'Debian 13 AMD64 母镜像已构建完成（实占 {meta["allocated_mib"]} MiB）')
            return meta
        except Exception:
            try:
                cur_step, _apt, fail_m, ok_m = _parse_serial_markers(serial_log, build_nonce)
                print(
                    f'[debian_builder] Diagnostic: backend_rc={backend.poll() if backend else None} child_rc={child.poll() if child else None} '
                    f'relay_connected={relay.connected if relay else None} vm_closed={relay.vm_closed if relay else None} '
                    f'step={cur_step!r} failed_marker={fail_m!r} ok_matched={ok_m} policy={build_policy.snapshot()}',
                    file=sys.stderr,
                    flush=True,
                )
            except Exception:
                pass
            raise
        finally:
            if relay is not None:
                relay.close()
            if child and child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)
            if backend is not None and backend.poll() is None:
                backend.terminate()
                try:
                    backend.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    backend.kill()
                    backend.wait(timeout=5)
            if job_obj is not None:
                job_obj.terminate_all()
                job_obj.close()
            if backend_log is not None:
                backend_log.close()
    finally:
        if not build_succeeded:
            try:
                _preserve_failure_logs(state_dir, work, None, job_id)
            except OSError:
                pass
        shutil.rmtree(work, ignore_errors=True)


def build_golden_template(
    state_dir: Path,
    source_dir: Path,
    *,
    staged_tar: Path | None = None,
    disk_gib: int = 16,
    proxy_port: int | None = None,
    mirror: str = 'official',
    status_file: Path | None = None,
    job_id: str = 'cli-build',
    build_timeout_seconds: float | None = None,
    cancel_file: Path | None = None,
) -> dict:
    mirror_key = artifacts.validate_debian_mirror(mirror)
    started_at = _now_iso()
    cancel_requested = False
    prev_sigterm = None
    prev_sigint = None
    installed_signals = False
    build_policy: debian_policy.DebianBuildPacketPolicy | None = None
    build_telemetry: dict[str, object] = {
        'debian_image_resumed': None,
        'apt_cache_enabled': None,
        'apt_cache_hits': None,
        'apt_cache_rejected': None,
        'apt_cache_fallback': None,
    }

    def is_cancelled() -> bool:
        nonlocal cancel_requested
        if cancel_requested:
            return True
        if cancel_file is not None and cancel_file.exists() and not pcompat.is_reparse_or_symlink(cancel_file):
            cancel_requested = True
            return True
        return False

    def _check_cancelled() -> None:
        if is_cancelled():
            raise artifacts.DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消')

    def _on_signal(_signum: int, _frame: object) -> None:
        nonlocal cancel_requested
        cancel_requested = True

    def _set_policy(pol: debian_policy.DebianBuildPacketPolicy) -> None:
        nonlocal build_policy
        build_policy = pol

    def report(phase: str, progress: int, message: str, error: str | None = None) -> None:
        _report_progress(
            status_file,
            job_id=job_id,
            phase=phase,
            progress=progress,
            message=message,
            started_at=started_at,
            error=error,
            packet_stats=build_policy.snapshot() if build_policy is not None else None,
            apt_mirror=mirror_key,
            proxy_port_configured=proxy_port is not None,
            debian_image_resumed=build_telemetry['debian_image_resumed'] if type(build_telemetry['debian_image_resumed']) is bool else None,
            apt_cache_enabled=build_telemetry['apt_cache_enabled'] if type(build_telemetry['apt_cache_enabled']) is bool else None,
            apt_cache_hits=build_telemetry['apt_cache_hits'] if type(build_telemetry['apt_cache_hits']) is int else None,
            apt_cache_rejected=build_telemetry['apt_cache_rejected'] if type(build_telemetry['apt_cache_rejected']) is int else None,
            apt_cache_fallback=build_telemetry['apt_cache_fallback'] if type(build_telemetry['apt_cache_fallback']) is bool else None,
        )

    if threading.current_thread() is threading.main_thread():
        prev_sigterm = signal.getsignal(signal.SIGTERM)
        prev_sigint = signal.getsignal(signal.SIGINT)
        signal.signal(signal.SIGTERM, _on_signal)
        signal.signal(signal.SIGINT, _on_signal)
        installed_signals = True

    build_lock_fd: int | None = None
    try:
        build_lock_fd = _acquire_build_lock(state_dir)
        work_base = artifacts.tmp_root(state_dir)
        _cleanup_stale_builder_dirs(work_base)
        _check_cancelled()

        report('preparing_tools', 5, '正在检查网络环境并准备虚拟化构建组件')
        mirror_direct = _preflight_build_network(proxy_port=proxy_port, mirror=mirror_key)
        _check_cancelled()

        if pcompat.IS_WINDOWS:
            return _build_golden_windows_qemu(
                state_dir,
                source_dir,
                staged_file=staged_tar,
                disk_gib=disk_gib,
                proxy_port=proxy_port,
                mirror=mirror_key,
                mirror_direct=mirror_direct,
                job_id=job_id,
                build_timeout_seconds=build_timeout_seconds,
                cancel_check=is_cancelled,
                set_policy_cb=_set_policy,
                report=report,
                telemetry_out=build_telemetry,
            )
        helper_bin = artifacts.ensure_helper_binary(source_dir, artifacts.debian_root(state_dir) / 'bin')
        _check_cancelled()

        report('preparing_tools', 12, '正在校验并准备 Red Hat 公证版 gvproxy 网络后端')
        gvproxy_bin = artifacts.ensure_debian_gvproxy(
            state_dir,
            allow_download=True,
            proxy_port=proxy_port,
            cancel_check=is_cancelled,
        )
        _check_cancelled()

        report('preparing_tools', 20, '正在下载并校验官方 Linux ARM64 Mihomo 核心')
        artifacts.ensure_mihomo_linux(
            state_dir,
            allow_download=True,
            proxy_port=proxy_port,
            cancel_check=is_cancelled,
        )
        _check_cancelled()

        dl_source_label = '官方源' if mirror_key == 'official' else artifacts.DEBIAN_MIRRORS[artifacts.DEBIAN_MIRRORS[mirror_key].cloud_mirror_key or 'official'].label
        report('downloading_debian', 26, f'正在获取并校验 Debian 13 官方镜像（来源：{dl_source_label}）')
        img_resume_info: dict = {}
        tar_result = ensure_debian_base_tar(
            state_dir,
            staged_tar=staged_tar,
            proxy_port=proxy_port,
            mirror=mirror_key,
            progress_cb=report,
            cancel_check=is_cancelled,
            return_source=True,
            resume_info_out=img_resume_info,
        )
        if not isinstance(tar_result, tuple):
            raise RuntimeError('expected (path, source) tuple from ensure_debian_base_tar')
        tar_path, cloud_source = tar_result
        build_telemetry['debian_image_resumed'] = bool(img_resume_info.get('resumed', False))
        _check_cancelled()

        apt_cache_dir = _prepare_macos_apt_cache_dir(state_dir)
        build_telemetry['apt_cache_enabled'] = True

        # Canonical private 0700 workdir under STATE_DIR/debian/tmp (never symlinked /tmp!).
        work = Path(tempfile.mkdtemp(prefix='gold-deb-builder-', dir=str(work_base))).resolve(strict=True)
        os.chmod(work, 0o700)
        gvm_out = work / 'out'
        sock_dir: Path | None = None
        build_succeeded = False
        try:
            report('extracting_disk', 38, f'正在解压基础磁盘并调整容量至 {disk_gib} GiB')
            disk = work / 'disk.raw'
            efi = work / 'efi-vars.bin'
            gvm_out.mkdir(mode=0o700)
            _extract_sparse_disk_raw(tar_path, disk, disk_gib=disk_gib, cancel_check=is_cancelled)
            os.chmod(disk, 0o600)
            _check_cancelled()

            seed_iso = work / 'seed.iso'
            _make_builder_seed(
                seed_iso,
                work_root=work,
                proxy_port=proxy_port,
                mirror=mirror_key,
                mirror_direct=mirror_direct,
                apt_cache_enabled=True,
            )
            _check_cancelled()

            build_policy = debian_policy.DebianBuildPacketPolicy(proxy_port=proxy_port, guest_mac=GUEST_MAC)

            # Use short /private/tmp socket dir so AF_UNIX sun_path stays well under Darwin's 104-byte cap!
            sock_dir = artifacts.short_socket_dir('gb-')
            gv_sock, client_sock = sock_dir / 'gv.sock', sock_dir / 'f.sock'
            gv_cfg = work / 'gv.yaml'
            gv_cfg.write_text(
                'stack:\n'
                '  subnet: "192.168.127.0/24"\n'
                '  gatewayIP: "192.168.127.1"\n'
                '  deviceIP: "192.168.127.2"\n'
                '  hostIP: "192.168.127.254"\n'
                '  gatewayMacAddress: "5a:94:ef:e4:0c:dd"\n'
                '  dhcpStaticLeases:\n'
                f'    "192.168.127.2": "{GUEST_MAC}"\n',
                encoding='utf-8',
            )
            backend_log = (work / 'gvproxy.log').open('wb')
            backend = subprocess.Popen(
                [str(gvproxy_bin), '--config', str(gv_cfg), '--listen-vfkit', f'unixgram://{gv_sock}',
                 '--mtu', '1500'],
                stdin=subprocess.DEVNULL, stdout=backend_log, stderr=subprocess.STDOUT, close_fds=True,
            )
            child = None
            host_sock = vm_sock = backend_sock = None
            sel = selectors.DefaultSelector()
            try:
                deadline = time.monotonic() + 15.0
                while not gv_sock.exists():
                    _check_cancelled()
                    if backend.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError('gvproxy failed to start')
                    time.sleep(0.05)
                backend_sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
                backend_sock.bind(str(client_sock))
                backend_sock.connect(str(gv_sock))
                host_sock, vm_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
                for s in (backend_sock, host_sock, vm_sock):
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 2 * 1024 * 1024)
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
                backend_sock.send(b'VFKT')
                backend_sock.setblocking(False)
                host_sock.setblocking(False)
                vm_fd = vm_sock.fileno()
                os.set_inheritable(vm_fd, True)
                os.set_inheritable(build_lock_fd, True)
                report('installing_desktop_claude', 45, '正在启动隔离 VM 安装桌面环境、Chromium 与官方 Claude Desktop（耗时取决于网络速度）')
                child = subprocess.Popen(
                    [str(helper_bin), '--disk', str(disk), '--seed-iso', str(seed_iso),
                     '--efi-vars', str(efi), '--mac', GUEST_MAC, '--cpus', '4', '--memory-mib', '4096',
                     '--net-fd', str(vm_fd), '--serial-log', str(work / 'serial.log'),
                     '--share', f'gvm-out:{gvm_out}:rw',
                     '--share', f'gvm-apt-cache:{apt_cache_dir}:rw'],
                    pass_fds=(vm_fd, build_lock_fd), stdin=subprocess.DEVNULL, close_fds=True,
                )
                vm_sock.close()
                vm_sock = None
                sel.register(host_sock, selectors.EVENT_READ, 'from_vm')
                sel.register(backend_sock, selectors.EVENT_READ, 'from_gv')
                timeout_secs = (
                    float(build_timeout_seconds)
                    if build_timeout_seconds is not None
                    else _build_timeout_seconds()
                )
                t_start = time.monotonic()
                t_end = t_start + timeout_secs
                last_step = ''
                last_poll = t_start - 2
                received = 0
                total_received = 0
                rate_window: deque[tuple[float, int]] = deque()
                last_activity_at = t_start
                last_progress_sig = ('', '', -1)
                blocked_since: float | None = None
                failure_path = gvm_out / 'failed'
                step_file = gvm_out / 'step.txt'
                build_log_path = gvm_out / 'build.log'
                while child.poll() is None and time.monotonic() < t_end and not is_cancelled():
                    if backend.poll() is not None:
                        raise artifacts.DebianArtifactError('gvproxy_exited', '构建网络后端 gvproxy 异常退出')
                    now = time.monotonic()
                    if now - last_poll >= 1:
                        _check_macos_apt_cache_live(apt_cache_dir)
                        if failure_path.exists():
                            raise _guest_failure(failure_path)
                        cur = _guest_marker(step_file)
                        apt_raw = _guest_marker(gvm_out / 'apt')
                        log_size = _safe_regular_size(build_log_path)
                        progress_sig = (cur, apt_raw, log_size)
                        if received >= 4096 or progress_sig != last_progress_sig:
                            last_activity_at = now
                            last_progress_sig = progress_sig
                        rate_window.append((now, received))
                        while rate_window and now - rate_window[0][0] > 60.0:
                            rate_window.popleft()
                        if cur in BUILD_STEPS:
                            pct, message = BUILD_STEPS[cur]
                            if apt_raw:
                                fields = apt_raw.split()
                                if len(fields) == 3 and fields[0] == cur.removeprefix('STEP='):
                                    try:
                                        percent = float(fields[2])
                                    except ValueError:
                                        percent = -1
                                    if 0 <= percent <= 100 and fields[1] in ('dlstatus', 'pmstatus'):
                                        action = '软件包下载' if fields[1] == 'dlstatus' else '软件包安装'
                                        message += f' · {action} {percent:.1f}%'
                            rate = received / (now - last_poll) / 1048576
                            message += f' · 虚拟机接收 {rate:.2f} MiB/s'
                            if message != last_step:
                                report('installing_desktop_claude', pct, message)
                                last_step = message
                        snap = build_policy.snapshot()
                        counters = snap.get('counters') or {}
                        if (proxy_port is None or mirror_direct) and counters.get('drop.non_public_ip', 0) >= 5 and total_received < 16384:
                            if blocked_since is None:
                                blocked_since = now
                            elif now - blocked_since >= _NETWORK_BLOCK_ABORT_SECONDS:
                                avg_rate = sum(b for _, b in rate_window) / max(1.0, min(60.0, now - t_start)) / 1048576
                                block_msg = (
                                    '国内镜像直连出站被策略拦截（疑似本机代理 Fake-IP），请改用官方源后重试'
                                    if proxy_port is not None
                                    else '构建虚拟机出站被策略拦截（疑似本机代理 Fake-IP 或非公网 DNS 解析）'
                                )
                                diag.record_download_event(
                                    component='golden_build', stage='error', state_dir=state_dir,
                                    mirror_key=mirror_key, proxy_configured=proxy_port is not None, proxy_port=proxy_port,
                                    error_code='packet_drop_non_public_ip',
                                )
                                raise artifacts.DebianArtifactError(
                                    'fake_ip_dns_detected',
                                    _format_build_diagnostics(
                                        block_msg,
                                        last_step=last_step,
                                        avg_rate_mib=avg_rate,
                                        packet_stats=snap,
                                        job_id=job_id,
                                        proxy_port=proxy_port,
                                    ),
                                )
                        else:
                            blocked_since = None
                        if now - last_activity_at >= _STALL_ABORT_SECONDS:
                            avg_rate = sum(b for _, b in rate_window) / max(1.0, min(60.0, now - t_start)) / 1048576
                            raise artifacts.DebianArtifactError(
                                'golden_build_stalled',
                                _format_build_diagnostics(
                                    'Debian 13 母镜像构建长时间无进展，已提前中止且未发布不完整磁盘',
                                    last_step=last_step,
                                    avg_rate_mib=avg_rate,
                                    packet_stats=snap,
                                    job_id=job_id,
                                    proxy_port=proxy_port,
                                ),
                            )
                        received = 0
                        last_poll = now
                    for key, _ in sel.select(timeout=0.05):
                        for _ in range(_MAX_FRAMES_PER_POLL):
                            try:
                                data, _, flags, _ = key.fileobj.recvmsg(4096)
                            except BlockingIOError:
                                break
                            if not data or (flags & socket.MSG_TRUNC):
                                continue
                            if key.data == 'from_vm':
                                if not build_policy.allow_outbound(data):
                                    continue
                                target = backend_sock
                            else:
                                if not build_policy.allow_inbound(data):
                                    continue
                                target = host_sock
                            try:
                                sent = target.send(data)
                                if key.data == 'from_gv':
                                    received += sent
                                    total_received += sent
                            except OSError as exc:
                                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.ENOBUFS):
                                    pass
                                else:
                                    raise

                _check_cancelled()

                # Require BOTH clean guest poweroff (returncode == 0) AND post-sync BUILD_OK!
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        try:
                            child.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            pass
                    now = time.monotonic()
                    avg_rate = sum(b for _, b in rate_window) / max(1.0, min(60.0, now - t_start)) / 1048576
                    raise artifacts.DebianArtifactError(
                        'golden_build_timeout',
                        _format_build_diagnostics(
                            'Debian 13 母镜像构建超时，未发布不完整磁盘',
                            last_step=last_step,
                            avg_rate_mib=avg_rate,
                            packet_stats=build_policy.snapshot(),
                            job_id=job_id,
                            proxy_port=proxy_port,
                        ),
                    )
                cache_stats = _read_macos_apt_cache_stats(gvm_out)
                if cache_stats is not None:
                    build_telemetry['apt_cache_hits'] = cache_stats[0]
                    build_telemetry['apt_cache_rejected'] = cache_stats[1]
                    build_telemetry['apt_cache_fallback'] = cache_stats[2]
                if failure_path.exists():
                    raise _guest_failure(failure_path)
                if child.returncode != 0 or not (gvm_out / 'BUILD_OK').is_file():
                    raise _format_unmarked_failure(_guest_marker(step_file))

                report('importing_golden', 95, '正在发布新代际 Debian 13 母镜像并原子切换')
                meta = artifacts.import_golden_template(
                    state_dir,
                    disk,
                    efi,
                    features={
                        'claude_desktop': True,
                        'claude_cli': True,
                        'chromium': True,
                        'tint2': True,
                        'lxterminal': True,
                        'cjk_fonts': True,
                        'apt_mirror': mirror_key,
                        'cloud_image_source': cloud_source,
                        'debian_image_resumed': bool(build_telemetry['debian_image_resumed']),
                        'apt_cache_enabled': True,
                        'apt_cache_hits': cache_stats[0] if cache_stats is not None else 0,
                        'apt_cache_rejected': cache_stats[1] if cache_stats is not None else 0,
                        'apt_cache_fallback': cache_stats[2] if cache_stats is not None else False,
                    },
                )
                build_succeeded = True
                diag.record_download_event(
                    component='golden_build',
                    stage='success',
                    state_dir=state_dir,
                    mirror_key=mirror_key,
                    proxy_configured=proxy_port is not None,
                    proxy_port=proxy_port,
                    debian_image_resumed=bool(build_telemetry['debian_image_resumed']),
                    apt_cache_enabled=True,
                    apt_cache_hits=cache_stats[0] if cache_stats is not None else 0,
                    apt_cache_rejected=cache_stats[1] if cache_stats is not None else 0,
                    apt_cache_fallback=cache_stats[2] if cache_stats is not None else False,
                )
                report('completed', 100, f'Debian 13 母镜像已构建完成（实占 {meta["allocated_mib"]} MiB）')
                return meta
            finally:
                sel.close()
                for s in (host_sock, vm_sock, backend_sock):
                    if s is not None:
                        s.close()
                if child and child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait(timeout=5)
                if backend.poll() is None:
                    backend.terminate()
                    try:
                        backend.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        backend.kill()
                        backend.wait(timeout=5)
                backend_log.close()
                if build_policy is not None:
                    print(f'[debian_builder] Packet filter stats: {build_policy.snapshot()}', file=sys.stderr, flush=True)
        finally:
            _postbuild_prune_macos_apt_cache(apt_cache_dir)
            if not build_succeeded:
                try:
                    _preserve_failure_logs(state_dir, work, gvm_out, job_id)
                except OSError:
                    pass
            if sock_dir is not None:
                shutil.rmtree(sock_dir, ignore_errors=True)
            shutil.rmtree(work, ignore_errors=True)
    except Exception as exc:
        err_code = getattr(exc, 'code', type(exc).__name__)
        msg = str(exc) if isinstance(exc, artifacts.DebianArtifactError) else f'母镜像构建失败：{type(exc).__name__}'
        terminal_phase = 'cancelled' if err_code == 'golden_build_cancelled' else 'failed'
        diag.record_download_event(
            component='golden_build',
            stage='cancelled' if terminal_phase == 'cancelled' else 'error',
            state_dir=state_dir,
            mirror_key=mirror_key,
            proxy_configured=proxy_port is not None,
            proxy_port=proxy_port,
            error_code=err_code.lower() if isinstance(err_code, str) else 'build_failed',
            exc=exc,
            debian_image_resumed=build_telemetry['debian_image_resumed'] if type(build_telemetry['debian_image_resumed']) is bool else None,
            apt_cache_enabled=build_telemetry['apt_cache_enabled'] if type(build_telemetry['apt_cache_enabled']) is bool else None,
            apt_cache_hits=build_telemetry['apt_cache_hits'] if type(build_telemetry['apt_cache_hits']) is int else None,
            apt_cache_rejected=build_telemetry['apt_cache_rejected'] if type(build_telemetry['apt_cache_rejected']) is int else None,
            apt_cache_fallback=build_telemetry['apt_cache_fallback'] if type(build_telemetry['apt_cache_fallback']) is bool else None,
        )
        report(terminal_phase, 0, msg, error=err_code)
        raise
    finally:
        if cancel_file is not None and cancel_file.exists():
            try:
                cancel_file.unlink()
            except OSError:
                pass
        if build_lock_fd is not None:
            try:
                os.close(build_lock_fd)
            except OSError:
                pass
        if installed_signals:
            signal.signal(signal.SIGTERM, prev_sigterm)
            signal.signal(signal.SIGINT, prev_sigint)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--state-dir', type=Path, default=registry.STATE_DIR)
    ap.add_argument('--source-dir', type=Path, default=Path(__file__).resolve().parent)
    ap.add_argument('--debian-tar-xz', type=Path, default=None)
    ap.add_argument('--debian-image', type=Path, default=None)
    ap.add_argument('--disk-gib', type=int, default=16)
    ap.add_argument('--proxy-port', type=int, default=None)
    ap.add_argument('--mirror', choices=tuple(artifacts.DEBIAN_MIRRORS), default='official')
    ap.add_argument('--status-file', type=Path, default=None)
    ap.add_argument('--cancel-file', type=Path, default=None)
    ap.add_argument('--job-id', default='cli-build')
    args = ap.parse_args(argv)
    diag.configure_sink(args.state_dir)
    try:
        meta = build_golden_template(
            args.state_dir,
            args.source_dir,
            staged_tar=args.debian_image or args.debian_tar_xz,
            disk_gib=args.disk_gib,
            proxy_port=args.proxy_port,
            mirror=args.mirror,
            status_file=args.status_file,
            cancel_file=args.cancel_file,
            job_id=args.job_id,
        )
    except Exception as exc:
        if not isinstance(exc, artifacts.DebianArtifactError):
            traceback.print_exc(file=sys.stderr)
        print(f'[debian_builder] Failed: {exc}', file=sys.stderr, flush=True)
        return 1
    print(meta)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
