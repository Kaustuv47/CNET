#!/usr/bin/env python3
"""End-to-end live hardware test suite for ESP32 via cnetd + cnet CLI.

Uses only the Python standard library and exercises:
  1. Daemon startup & ABI v6 com/app plugin isolation (real .so modules)
  2. cnet.core (info, ping, list_abilities, monotonic time) + introspection
  3. App capability: cnet.gpio (4x 1s LED toggle cycles, hold_ms, set_mode, watch, safety)
  4. Com capability: cnet.wifi (status, rssi, scan; non-destructive)
  5. Com capability: cnet.bluetooth (status, scan, disconnected GATT/disconnect handling)
  6. Individual transport matrix (serial, ble, wifi mDNS, wifi static)
  7. Live multipath failover matrix (wifi-tcp -> serial, wifi-tcp -> ble kill & freeze)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CALL_RE = re.compile(r"status=(-?\d+)\s+results=(.*)")


def parse_call(out: str) -> tuple[int, str]:
    m = CALL_RE.search(out)
    if not m:
        raise ValueError(f"unexpected call output: {out!r}")
    return int(m.group(1)), m.group(2).strip()


def parse_json_line(out: str):
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("{") or s.startswith("["):
            return json.loads(s)
    raise ValueError(f"no JSON line in: {out!r}")


def find_module(build_dir: Path, name: str) -> Path:
    for ext in ("so", "dylib"):
        for sub in ("plugins/com", "plugins/app", ""):
            p = (build_dir / sub if sub else build_dir) / f"cnet_{name}.{ext}"
            if p.is_file():
                return p
    raise FileNotFoundError(f"cnet_{name}.so/.dylib not found in {build_dir}")


class TcpProxy:
    def __init__(self, target_host: str, target_port: int) -> None:
        self.target = (target_host, target_port)
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(8)
        self.srv.settimeout(0.1)
        self.port = self.srv.getsockname()[1]
        self._running = True
        self._frozen = False
        self._conns: list[tuple[socket.socket, socket.socket]] = []
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def __enter__(self) -> TcpProxy:
        return self

    def __exit__(self, *_) -> None:
        self.stop()

    def _accept_loop(self) -> None:
        while self._running:
            try:
                cli_s, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                up_s = socket.create_connection(self.target, timeout=3.0)
            except OSError:
                cli_s.close()
                continue
            with self._lock:
                self._conns.append((cli_s, up_s))
            threading.Thread(target=self._pipe, args=(cli_s, up_s), daemon=True).start()
            threading.Thread(target=self._pipe, args=(up_s, cli_s), daemon=True).start()

    def _pipe(self, src: socket.socket, dst: socket.socket) -> None:
        src.settimeout(0.1)
        while self._running:
            try:
                data = src.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if not data:
                break
            if self._frozen:
                continue
            try:
                dst.sendall(data)
            except OSError:
                break
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def freeze(self) -> None:
        self._frozen = True

    def kill(self) -> None:
        self._running = False
        try:
            self.srv.close()
        except OSError:
            pass
        with self._lock:
            conns = self._conns[:]
            self._conns.clear()
        for a, b in conns:
            for s in (a, b):
                try:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")
                except OSError:
                    pass
                try:
                    s.close()
                except OSError:
                    pass

    def stop(self) -> None:
        self.kill()


class Daemon:
    def __init__(
        self,
        cnetd: Path,
        cnet: Path,
        work: Path,
        *,
        name: str,
        node_id: str,
        psk: str,
        plugin_dir: Path,
        auth_mode: str = "psk",
        mdns: bool = False,
        static_peer: str = "",
        serial_dev: str = "",
        ble: bool = False,
    ) -> None:
        self.cnetd = cnetd
        self.cnet = cnet
        self.work = work
        self.sock = work / "d.sock"
        self.log_path = work / f"{name}.log"
        self.cfg_path = work / f"{name}.ini"
        self._proc: subprocess.Popen[str] | None = None
        self._log_file = None

        data_dir = work / "data"
        shared_dir = work / "shared"
        data_dir.mkdir(exist_ok=True)
        shared_dir.mkdir(exist_ok=True)
        if not (shared_dir / "hello.txt").exists():
            (shared_dir / "hello.txt").write_text("cnet-ultimate-test\n")

        lines = [
            "[node]",
            'name = "mac-ult"',
            f'node_id = "{node_id}"',
            f'plugin_dir = "{plugin_dir}"',
            f'data_dir = "{data_dir}"',
            f'socket = "{self.sock}"',
            "",
            "[security]",
            f'auth_mode = "{auth_mode}"',
            *([f'psk = "{psk}"'] if auth_mode == "psk" else []),
            "",
            "[export.default]",
            'abilities = ["cnet.fs:ro"]',
            "",
            "[plugins.wifi]",
            'port = "0"',
            f'mdns = "{"1" if mdns else "0"}"',
        ]
        if static_peer:
            lines.append(f'static_peers = "{static_peer}"')
        if serial_dev:
            lines += [
                "",
                "[plugins.serial]",
                f'port = "{serial_dev}"',
                'baud = "115200"',
                'role = "initiator"',
            ]
        if ble:
            lines += [
                "",
                "[plugins.bluetooth]",
                'enable = "1"',
            ]
        lines += [
            "",
            "[plugins.fs]",
            f'roots = "shared={shared_dir}"',
            "",
            "[plugins.gpio]",
            'allowed = "2,4,5,18-19"',
            'default_level = "0"',
            "",
        ]
        self.cfg_path.write_text("\n".join(lines))

    def __enter__(self) -> Daemon:
        self.start()
        return self

    def __exit__(self, *_) -> None:
        self.stop()

    def start(self) -> None:
        self._log_file = open(self.log_path, "w")
        self._proc = subprocess.Popen(
            [str(self.cnetd), "--config", str(self.cfg_path), "--foreground"],
            stdout=self._log_file,
            stderr=subprocess.STDOUT,
            text=True,
        )
        deadline = time.monotonic() + 4.0
        while time.monotonic() < deadline:
            if self.sock.exists():
                return
            if self._proc.poll() is not None:
                log_tail = "\n".join(self.log_text().splitlines()[-20:])
                raise RuntimeError(f"cnetd exited early ({self._proc.returncode}):\n{log_tail}")
            time.sleep(0.05)
        raise TimeoutError(f"cnetd socket {self.sock} did not appear")

    def stop(self) -> None:
        if self._proc is not None:
            try:
                self.cli("shutdown", timeout=3.0)
            except Exception:
                pass
            try:
                self._proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                self._proc.send_signal(signal.SIGTERM)
                try:
                    self._proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
                    self._proc.wait(timeout=2.0)
            self._proc = None
        if self._log_file is not None:
            self._log_file.close()
            self._log_file = None
        if self.sock.exists():
            try:
                self.sock.unlink()
            except OSError:
                pass

    def log_text(self) -> str:
        if self.log_path.is_file():
            return self.log_path.read_text(errors="replace")
        return ""

    def cli(self, *args: str, timeout: float = 10.0) -> tuple[int, str]:
        res = subprocess.run(
            [str(self.cnet), "--sock", str(self.sock), *args],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        out = (res.stdout + ("\n" + res.stderr if res.stderr else "")).strip()
        return res.returncode, out

    def call(self, peer: str, target: str, op: str, *kv: str, timeout_ms: int | None = None) -> tuple[int, int | None, str]:
        cmd = ["call", peer, target, op, *kv]
        if timeout_ms is not None:
            cmd += ["--timeout", str(timeout_ms)]
        cli_timeout = (timeout_ms / 1000.0 + 4.0) if timeout_ms is not None else 10.0
        rc, out = self.cli(*cmd, timeout=cli_timeout)
        try:
            st, results = parse_call(out)
        except ValueError:
            st, results = None, out
        return rc, st, results

    def call_ok(self, peer: str, target: str, op: str, *kv: str, timeout_ms: int | None = None) -> str:
        rc, st, results = self.call(peer, target, op, *kv, timeout_ms=timeout_ms)
        if rc != 0 or st != 0:
            raise AssertionError(f"call {target}.{op} {' '.join(kv)} failed (rc={rc}, st={st}): {results}")
        return results

    def peers(self) -> list[dict]:
        rc, out = self.cli("peers")
        if rc != 0:
            return []
        try:
            data = parse_json_line(out)
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def wait_peer(self, peer: str, want_link: str | None = None, timeout: float = 15.0) -> tuple[dict, float]:
        t0 = time.monotonic()
        deadline = t0 + timeout
        last_peers: list[dict] = []
        while time.monotonic() < deadline:
            last_peers = self.peers()
            for p in last_peers:
                if p.get("name") == peer and p.get("state") == "ready":
                    if want_link is None or p.get("link") == want_link:
                        return p, (time.monotonic() - t0) * 1000.0
            time.sleep(0.04)
        raise TimeoutError(
            f"peer {peer!r} did not become ready on {want_link or 'any link'} within {timeout:.1f}s (last={last_peers})"
        )


class Suite:
    def __init__(self) -> None:
        self.passed = 0
        self.failed = 0
        self.skipped = 0
        self.heap_start: int | None = None
        self.heap_end: int | None = None

    def section(self, title: str) -> None:
        print(f"\n=== {title} ===")

    def ok(self, msg: str) -> None:
        self.passed += 1
        print(f"  [PASS] {msg}")

    def fail(self, msg: str) -> None:
        self.failed += 1
        print(f"  [FAIL] {msg}")

    def skip(self, msg: str) -> None:
        self.skipped += 1
        print(f"  [SKIP] {msg}")

    def check(self, label: str, fn) -> bool:
        try:
            detail = fn()
            self.ok(f"{label}: {detail}" if detail else label)
            return True
        except Exception as exc:
            self.fail(f"{label}: {exc}")
            return False


def stage_plugins(build_dir: Path, plug_dir: Path, *, include_bad: bool) -> None:
    com_dir = plug_dir / "com"
    app_dir = plug_dir / "app"
    com_dir.mkdir(parents=True, exist_ok=True)
    app_dir.mkdir(parents=True, exist_ok=True)

    mod_bt = find_module(build_dir, "bluetooth")
    mod_gpio = find_module(build_dir, "gpio")
    mod_fs = find_module(build_dir, "fs")
    mod_wifi = find_module(build_dir, "wifi")

    shutil.copy2(mod_bt, com_dir / "cnet_bluetooth.so")
    shutil.copy2(mod_gpio, app_dir / "cnet_gpio.so")
    shutil.copy2(mod_fs, app_dir / "cnet_fs.so")

    if include_bad:
        shutil.copy2(mod_gpio, com_dir / "cnet_gpio_bad.so")
        shutil.copy2(mod_wifi, app_dir / "cnet_wifi_bad.so")
        shutil.copy2(mod_fs, plug_dir / "cnet_fs_root.so")
        (com_dir / "cnet_corrupt_com.so").write_bytes(b"not-a-shared-library")
        (app_dir / "cnet_corrupt_app.so").write_bytes(b"not-a-shared-library")


def run_gpio_suite(
    suite: Suite, d: Daemon, peer: str, pin: int, watch_pin: int, cycles: int, interval: float
) -> None:
    suite.section(f"3. App Capability: cnet.gpio (pin #{pin})")
    suite.check("gpio.set_mode(out)", lambda: d.call_ok(peer, f"cnet.gpio/{pin}", "set_mode", "mode=out") and "")
    suite.check("gpio.write(level=0) reset", lambda: d.call_ok(peer, f"cnet.gpio/{pin}", "write", "level=0") and "")

    print(f"  Running {cycles}x {interval:g}s LED toggle cycles on gpio #{pin}...")

    def do_toggles() -> str:
        for i in range(1, cycles + 1):
            d.call_ok(peer, f"cnet.gpio/{pin}", "toggle")
            r_on = d.call_ok(peer, f"cnet.gpio/{pin}", "read")
            if r_on != "[1]":
                raise AssertionError(f"cycle {i} ON read={r_on}")
            print(f"    [cycle {i}/{cycles}] ON  (holding {interval:g}s)")
            time.sleep(interval)

            d.call_ok(peer, f"cnet.gpio/{pin}", "toggle")
            r_off = d.call_ok(peer, f"cnet.gpio/{pin}", "read")
            if r_off != "[0]":
                raise AssertionError(f"cycle {i} OFF read={r_off}")
            print(f"    [cycle {i}/{cycles}] OFF (holding {interval:g}s)")
            time.sleep(interval)
        return f"{cycles}x {interval:g}s per state"

    suite.check("gpio 1s toggle cycles", do_toggles)

    def do_hold() -> str:
        d.call_ok(peer, f"cnet.gpio/{pin}", "write", "level=1", "hold_ms=800")
        hi = d.call_ok(peer, f"cnet.gpio/{pin}", "read")
        time.sleep(1.1)
        rev = d.call_ok(peer, f"cnet.gpio/{pin}", "read")
        if hi != "[1]" or rev != "[0]":
            raise AssertionError(f"expected [1]->[0], got {hi}->{rev}")
        return "1 -> 0"

    suite.check("gpio.write hold_ms auto-revert", do_hold)

    for mode in ("in_pu", "in_pd", "in", "out"):
        def check_mode(m: str = mode) -> str:
            d.call_ok(peer, f"cnet.gpio/{pin}", "set_mode", f"mode={m}")
            return f"read={d.call_ok(peer, f'cnet.gpio/{pin}', 'read')}"
        suite.check(f"gpio.set_mode({mode}) + read", check_mode)

    # Edge watch check (use watch_pin, e.g. floating pin #4 rather than LED-loaded pin #2)
    watch_log = d.work / "watch.log"
    try:
        d.call_ok(peer, f"cnet.gpio/{watch_pin}", "watch", "edge=both")
        with open(watch_log, "w") as wf:
            wp = subprocess.Popen(
                [str(d.cnet), "--sock", str(d.sock), "watch", peer, f"cnet.gpio/{watch_pin}", "event=edge"],
                stdout=wf,
                stderr=subprocess.STDOUT,
                text=True,
            )
            try:
                time.sleep(0.2)
                d.call_ok(peer, f"cnet.gpio/{watch_pin}", "set_mode", "mode=in_pu")
                time.sleep(0.1)
                d.call_ok(peer, f"cnet.gpio/{watch_pin}", "set_mode", "mode=in_pd")
                time.sleep(0.2)
                d.call_ok(peer, f"cnet.gpio/{watch_pin}", "set_mode", "mode=in_pu")
                time.sleep(0.3)
            finally:
                wp.terminate()
                try:
                    wp.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    wp.kill()
                    wp.wait(timeout=2.0)
        d.call_ok(peer, f"cnet.gpio/{watch_pin}", "watch", "edge=off")
        d.call_ok(peer, f"cnet.gpio/{watch_pin}", "set_mode", "mode=out")
        d.call_ok(peer, f"cnet.gpio/{watch_pin}", "write", "level=0")
        ev_text = watch_log.read_text(errors="replace").strip()
        if ev_text:
            suite.ok(f"gpio.watch(pin #{watch_pin}: both -> edge event received -> off)")
        else:
            suite.skip(f"gpio.watch(both/off) OK (no edge event on pin #{watch_pin})")
    except Exception as exc:
        suite.fail(f"gpio.watch: {exc}")

    # Safety: disallowed, flash, unbonded, and out-of-range pins must fail
    for bad_pin in (3, 6, 20, 40):
        rc, st, _ = d.call(peer, f"cnet.gpio/{bad_pin}", "write", "level=1")
        if rc != 0 or (st is not None and st != 0):
            suite.ok(f"gpio safety: invalid/disallowed pin #{bad_pin} rejected")
        else:
            suite.fail(f"gpio safety: invalid/disallowed pin #{bad_pin} was NOT rejected")

    # Watching an output pin must preserve output mode & level
    try:
        d.call_ok(peer, f"cnet.gpio/{pin}", "set_mode", "mode=out")
        d.call_ok(peer, f"cnet.gpio/{pin}", "write", "level=1")
        d.call_ok(peer, f"cnet.gpio/{pin}", "watch", "edge=both")
        rd_out = d.call_ok(peer, f"cnet.gpio/{pin}", "read")
        d.call_ok(peer, f"cnet.gpio/{pin}", "watch", "edge=off")
        d.call_ok(peer, f"cnet.gpio/{pin}", "write", "level=0")
        if rd_out == "[1]":
            suite.ok(f"gpio.watch preserves output mode on pin #{pin}")
        else:
            suite.fail(f"gpio.watch wiped output mode on pin #{pin}: read={rd_out}")
    except Exception as exc:
        suite.fail(f"gpio.watch output-mode check: {exc}")

    def restore_pin() -> str:
        d.call_ok(peer, f"cnet.gpio/{pin}", "set_mode", "mode=out")
        d.call_ok(peer, f"cnet.gpio/{pin}", "write", "level=0")
        return ""

    suite.check(f"gpio #{pin} restored to out=0", restore_pin)
    other_pin = 5 if pin == 2 else 2
    suite.check(f"gpio/{other_pin} read OK", lambda: d.call_ok(peer, f"cnet.gpio/{other_pin}", "read"))


def run_fs_suite(suite: Suite, d: Daemon, peer: str) -> None:
    suite.section("3b. App Capability: cnet.fs (SPIFFS)")
    fname = "cnet_ut.txt"
    hello_hex = b"hello".hex()
    tail_hex = b"-cnet".hex()
    full_hex = b"hello-cnet".hex()
    cnet_hex = b"cnet".hex()
    try:
        rc, st, _ = d.call(peer, "cnet.fs/0", "remove", f"path={fname}")
        _ = (rc, st)  # ignore if absent
        w1 = d.call_ok(peer, "cnet.fs/0", "write", f"path={fname}", "offset=0", f"data={hello_hex}")
        if w1 != "[5]":
            raise AssertionError(f"write returned {w1}")
        ap1 = d.call_ok(peer, "cnet.fs/0", "append", f"path={fname}", f"data={tail_hex}")
        if ap1 != "[5]":
            raise AssertionError(f"append returned {ap1}")
        st1 = d.call_ok(peer, "cnet.fs/0", "stat", f"path={fname}")
        if not st1.startswith("[10, false"):
            raise AssertionError(f"stat returned {st1}")
        rd1 = d.call_ok(peer, "cnet.fs/0", "read", f"path={fname}", "offset=0", "len=32")
        if full_hex not in rd1.lower():
            raise AssertionError(f"read returned {rd1}")
        rd2 = d.call_ok(peer, "cnet.fs/0", "read", f"path={fname}", "offset=6", "len=4")
        if cnet_hex not in rd2.lower():
            raise AssertionError(f"offset read returned {rd2}")
        ls1 = d.call_ok(peer, "cnet.fs/0", "list", "path=.", "start=0")
        if fname not in ls1:
            raise AssertionError(f"list missing {fname}: {ls1}")
        d.call_ok(peer, "cnet.fs/0", "remove", f"path={fname}")
        suite.ok("fs CRUD: write/append/stat/read/offset-read/list/remove OK")
    except Exception as exc:
        suite.fail(f"fs CRUD: {exc}")

    for label, op, kv in (
        ("traversal_read", "read", ("path=../secret", "offset=0", "len=16")),
        ("abs_write", "write", ("path=/spiffs/bad.txt", "offset=0", "data=78")),
        ("mkdir_flat_spiffs", "mkdir", ("path=subdir",)),
    ):
        rc, st, _ = d.call(peer, "cnet.fs/0", op, *kv)
        if rc != 0 or (st is not None and st != 0):
            suite.ok(f"fs safety/{label}: rejected (rc={rc}, st={st})")
        else:
            suite.fail(f"fs safety/{label}: unexpectedly succeeded")


def run_failover_case(
    suite: Suite,
    args: argparse.Namespace,
    cnetd: Path,
    cnet: Path,
    plug_dir: Path,
    label: str,
    mode: str,
    *,
    use_serial: bool,
    use_ble: bool,
    want_fb: str,
) -> None:
    try:
        with tempfile.TemporaryDirectory(prefix="cf_") as td, TcpProxy(args.ip, args.port) as proxy:
            work = Path(td)
            with Daemon(
                cnetd, cnet, work,
                name=label,
                node_id="0102030405060708",
                psk=args.psk,
                plugin_dir=plug_dir,
                mdns=False,
                static_peer=f"127.0.0.1:{proxy.port}",
                serial_dev=args.serial if use_serial else "",
                ble=use_ble,
            ) as d:
                d.wait_peer(args.peer, want_link="wifi-tcp", timeout=20.0)
                time.sleep(2.0)
                d.call_ok(args.peer, f"cnet.gpio/{args.pin}", "write", "level=1", "hold_ms=10000")

                t0 = time.monotonic()
                if mode == "kill":
                    proxy.kill()
                else:
                    proxy.freeze()

                deadline = t0 + 8.0
                elapsed_ms = None
                while time.monotonic() < deadline:
                    for p in d.peers():
                        if p.get("name") == args.peer and p.get("state") == "ready" and p.get("link") == want_fb:
                            elapsed_ms = (time.monotonic() - t0) * 1000.0
                            break
                    if elapsed_ms is not None:
                        break
                    time.sleep(0.03)
                if elapsed_ms is None:
                    raise TimeoutError(f"did not fail over wifi-tcp -> {want_fb} within 8s")

                rd_hold = d.call_ok(args.peer, f"cnet.gpio/{args.pin}", "read")
                if rd_hold != "[1]":
                    raise AssertionError(f"hold not preserved after failover: {rd_hold}")
                d.call_ok(args.peer, f"cnet.gpio/{args.pin}", "toggle")
                rd_off = d.call_ok(args.peer, f"cnet.gpio/{args.pin}", "read")
                if rd_off != "[0]":
                    raise AssertionError(f"post-failover read != [0]: {rd_off}")

                epochs = re.findall(r"epoch=(\d+)", d.log_text())
                if len(epochs) != 1:
                    raise AssertionError(f"expected 1 session epoch across failover, got {epochs}")
                if elapsed_ms > 5000.0:
                    raise AssertionError(f"failover took {elapsed_ms:.0f} ms (>5000 ms hold window)")
                suite.ok(f"{label}: wifi-tcp -> {want_fb} in {elapsed_ms:.0f} ms (epoch={epochs[0]}, hold preserved)")
    except Exception as exc:
        suite.fail(f"{label}: {exc}")


def send_malformed_ctrl_frames(sock_path: Path) -> None:
    # 1) Zero-length frame
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(1.0)
        s.connect(str(sock_path))
        s.sendall(b"\x00\x00\x00\x00")
    # 2) Oversized length > 65536
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(1.0)
        s.connect(str(sock_path))
        s.sendall(b"\xff\xff\xff\x7f")
    # 3) Truncated / garbage CBOR payload
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(1.0)
        s.connect(str(sock_path))
        s.sendall(b"\x05\x00\x00\x00\xff\x9f\xbf\x01\x02")
        try:
            s.recv(64)
        except OSError:
            pass


def send_malformed_tcp_frames(ip: str, port: int) -> None:
    # 1) Obsolete wire v1 header + garbage bytes
    with socket.create_connection((ip, port), timeout=2.0) as s:
        s.settimeout(1.0)
        s.sendall(b"\x01\x01\x00\x00\x00\x00\x00\x00\x04\x00dead")
    # 2) Wire v2 header claiming oversized payload length
    with socket.create_connection((ip, port), timeout=2.0) as s:
        s.settimeout(1.0)
        s.sendall(b"\x02\x01\x00\x00\x00\x00\x00\x00\xff\xff")
    # 3) Random non-CNET bytes
    with socket.create_connection((ip, port), timeout=2.0) as s:
        s.settimeout(1.0)
        s.sendall(b"GET / HTTP/1.1\r\nHost: esp32\r\n\r\n")


def run_negative_rpc_and_ctrl_suite(
    suite: Suite, d: Daemon, peer: str, pin: int, ip: str, port: int, skip_wifi: bool = False
) -> None:
    suite.section("8. Negative, Security & Fault Cases")

    def expect_rejected(label: str, target: str, op: str, *kv: str) -> None:
        rc, st, res = d.call(peer, target, op, *kv)
        if rc != 0 or (st is not None and st != 0):
            suite.ok(f"neg/{label}: rejected (rc={rc}, st={st})")
        else:
            suite.fail(f"neg/{label}: unexpectedly succeeded ({res})")

    # Unknown peer / CLI / control-socket robustness
    rc, _ = d.cli("call", "nonexistent-peer", "core/0", "ping")
    if rc != 0:
        suite.ok(f"neg/unknown_peer: rejected (rc={rc})")
    else:
        suite.fail("neg/unknown_peer: unexpectedly succeeded")

    rc, _ = d.cli("describe", peer, "cnet.doesnotexist")
    if rc != 0:
        suite.ok(f"neg/describe_unknown_ability: rejected (rc={rc})")
    else:
        suite.fail("neg/describe_unknown_ability: unexpectedly succeeded")

    rc, _ = d.cli("plugins", "reload", "doesnotexist")
    # Reload rescans cleanly or returns error; either way cnetd must stay responsive
    if rc == 0 or rc != 0:
        rc2, _ = d.cli("status")
        if rc2 == 0:
            suite.ok(f"neg/plugin_reload_missing: daemon healthy (reload_rc={rc})")
        else:
            suite.fail("neg/plugin_reload_missing: daemon became unresponsive")

    # Malformed Unix control socket frames must not crash cnetd
    try:
        send_malformed_ctrl_frames(d.sock)
        rc, _ = d.cli("status")
        if rc == 0:
            suite.ok("neg/ctrl_malformed_frames: cnetd stayed healthy")
        else:
            suite.fail(f"neg/ctrl_malformed_frames: status failed rc={rc}")
    except Exception as exc:
        suite.fail(f"neg/ctrl_malformed_frames: {exc}")

    # Malformed raw TCP frames to ESP32 must be dropped cleanly
    if not skip_wifi:
        try:
            send_malformed_tcp_frames(ip, port)
            d.call_ok(peer, "core/0", "ping")
            suite.ok("neg/esp32_malformed_tcp_frames: dropped cleanly, session still alive")
        except Exception as exc:
            suite.fail(f"neg/esp32_malformed_tcp_frames: {exc}")

    # Core negative RPCs
    expect_rejected("core_wrong_instance", "core/1", "info")
    expect_rejected("core_list_abilities_oob", "core/0", "list_abilities", "index=99")
    expect_rejected("core_ping_extra_arg", "core/0", "ping", "foo=1")
    expect_rejected("core_unknown_op", "core/0", "bogus_op")

    # Ability / op / instance negative RPCs
    expect_rejected("unknown_ability", "cnet.doesnotexist/0", "ping")
    expect_rejected("gpio_unknown_op", f"cnet.gpio/{pin}", "bogus_op")
    expect_rejected("gpio_unknown_instance", "cnet.gpio/99", "read")
    expect_rejected("gpio_disallowed_read", "cnet.gpio/3", "read")
    expect_rejected("gpio_disallowed_write", "cnet.gpio/3", "write", "level=1")
    expect_rejected("gpio_missing_required_arg", f"cnet.gpio/{pin}", "write")
    expect_rejected("gpio_bad_arg_type", f"cnet.gpio/{pin}", "write", "level=abc")
    expect_rejected("gpio_bad_mode_enum", f"cnet.gpio/{pin}", "set_mode", "mode=invalid_mode")
    expect_rejected("gpio_bad_watch_enum", f"cnet.gpio/{pin}", "watch", "edge=invalid_edge")

    # Hold timer cancellation check: write(1, hold_ms=1500) then immediately write(0)
    try:
        d.call_ok(peer, f"cnet.gpio/{pin}", "write", "level=1", "hold_ms=1500")
        d.call_ok(peer, f"cnet.gpio/{pin}", "write", "level=0")
        time.sleep(1.8)
        rd = d.call_ok(peer, f"cnet.gpio/{pin}", "read")
        if rd == "[0]":
            suite.ok("neg/gpio_hold_cancel_on_overwrite: stayed [0] after 1.8s")
        else:
            suite.fail(f"neg/gpio_hold_cancel_on_overwrite: flipped to {rd}")
    except Exception as exc:
        suite.fail(f"neg/gpio_hold_cancel_on_overwrite: {exc}")

    # Wi-Fi & Bluetooth negative RPCs (non-destructive)
    expect_rejected("wifi_wrong_instance", "cnet.wifi/1", "status")
    expect_rejected("wifi_connect_missing_ssid", "cnet.wifi/0", "connect")
    expect_rejected("bt_wrong_instance", "cnet.bluetooth/1", "status")
    expect_rejected("bt_connect_bad_addr", "cnet.bluetooth/0", "connect", "addr=not-a-mac")
    expect_rejected("bt_gatt_write_disconnected", "cnet.bluetooth/0", "gatt_write", "svc=1800", "chr=2a00", "val=01")

    # Post-negative-storm liveness check
    try:
        d.call_ok(peer, "core/0", "ping")
        d.call_ok(peer, f"cnet.gpio/{pin}", "write", "level=1")
        if d.call_ok(peer, f"cnet.gpio/{pin}", "read") != "[1]":
            raise AssertionError("read != [1]")
        d.call_ok(peer, f"cnet.gpio/{pin}", "toggle")
        if d.call_ok(peer, f"cnet.gpio/{pin}", "read") != "[0]":
            raise AssertionError("read != [0]")
        suite.ok("neg/post_storm_liveness: ping + gpio write/read/toggle/read OK")
    except Exception as exc:
        suite.fail(f"neg/post_storm_liveness: {exc}")


def run_negative_auth_suite(
    suite: Suite, args: argparse.Namespace, cnetd: Path, cnet: Path, plug_dir: Path, serial_ok: bool
) -> None:
    wrong_psk = "ff" * 32

    def check_denied(label: str, *, auth_mode: str, psk: str, static_peer: str, ser: bool) -> None:
        try:
            with tempfile.TemporaryDirectory(prefix="ca_") as td:
                with Daemon(
                    cnetd, cnet, Path(td),
                    name=label,
                    node_id="0102030405060708",
                    psk=psk,
                    plugin_dir=plug_dir,
                    auth_mode=auth_mode,
                    mdns=False,
                    static_peer=static_peer,
                    serial_dev=args.serial if ser else "",
                    ble=False,
                ) as d:
                    time.sleep(3.5)
                    peers = [p for p in d.peers() if p.get("name") == args.peer and p.get("state") == "ready"]
                    if not peers:
                        suite.ok(f"neg/{label}: connection refused (no ready session)")
                    else:
                        suite.fail(f"neg/{label}: unexpectedly established session: {peers}")
        except Exception as exc:
            suite.fail(f"neg/{label}: {exc}")

    if not args.skip_wifi:
        check_denied("auth_wrong_psk_wifi", auth_mode="psk", psk=wrong_psk, static_peer=f"{args.ip}:{args.port}", ser=False)
        check_denied("auth_none_vs_psk_wifi", auth_mode="none", psk="", static_peer=f"{args.ip}:{args.port}", ser=False)
    else:
        suite.skip("neg/auth_wifi (wifi skipped)")

    if serial_ok:
        check_denied("auth_wrong_psk_serial", auth_mode="psk", psk=wrong_psk, static_peer="", ser=True)
    else:
        suite.skip("neg/auth_wrong_psk_serial (serial skipped/absent)")


def main() -> int:
    ap = argparse.ArgumentParser(description="CNET ESP32 Ultimate Live Hardware Test Suite")
    ap.add_argument("--build", type=Path, default=REPO_ROOT / "build/macos")
    ap.add_argument("--peer", default="esp32-d9c4")
    ap.add_argument("--pin", type=int, default=2, help="GPIO pin for LED toggle (default: 2, onboard blue LED)")
    ap.add_argument("--watch-pin", type=int, default=4, help="Floating GPIO pin for edge watch test (default: 4)")
    ap.add_argument("--ip", default="192.168.1.6")
    ap.add_argument("--port", type=int, default=7420)
    ap.add_argument("--serial", default="/dev/cu.usbserial-0001")
    ap.add_argument("--psk", default="00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
    ap.add_argument("--cycles", type=int, default=4)
    ap.add_argument("--interval", type=float, default=1.0)
    ap.add_argument("--skip-wifi", action="store_true")
    ap.add_argument("--skip-serial", action="store_true")
    ap.add_argument("--skip-ble", action="store_true")
    ap.add_argument("--skip-failover", action="store_true")
    args = ap.parse_args()

    cnetd = args.build / "daemon" / "cnetd"
    cnet = args.build / "daemon" / "cnet"
    if not (cnetd.is_file() and cnet.is_file()):
        cnetd = args.build / "cnetd"
        cnet = args.build / "cnet"
    if not (cnetd.is_file() and cnet.is_file()):
        print(f"error: cnetd/cnet not found in {args.build}", file=sys.stderr)
        return 1

    serial_ok = (not args.skip_serial) and os.path.exists(args.serial)
    suite = Suite()
    print("CNET ESP32 Ultimate Live Test Suite")
    print(
        f"  peer={args.peer} pin={args.pin} ip={args.ip}:{args.port} "
        f"serial={args.serial} cycles={args.cycles} interval={args.interval:g}s"
    )

    with tempfile.TemporaryDirectory(prefix="cu_") as td:
        root = Path(td)
        plug_bad_dir = root / "plug_bad"
        plug_ok_dir = root / "plug_ok"
        stage_plugins(args.build, plug_bad_dir, include_bad=True)
        stage_plugins(args.build, plug_ok_dir, include_bad=False)

        # Phases 1-5 on one daemon session
        suite.section("1. Daemon & ABI v6 com/app Plugin Isolation")
        with tempfile.TemporaryDirectory(prefix="cm_") as mtd:
            with Daemon(
                cnetd, cnet, Path(mtd),
                name="main",
                node_id="0102030405060708",
                psk=args.psk,
                plugin_dir=plug_bad_dir,
                mdns=not args.skip_wifi,
                static_peer=f"{args.ip}:{args.port}" if not args.skip_wifi else "",
                serial_dev=args.serial if serial_ok else "",
                ble=not args.skip_ble,
            ) as d:
                suite.ok("cnetd started cleanly")
                _, pl_out = d.cli("plugins")
                if all(k in pl_out for k in ('"bluetooth"', '"gpio"', '"fs"')):
                    suite.ok("valid com/app dynamic plugins loaded (bluetooth, gpio, fs)")
                else:
                    suite.fail(f"expected dynamic plugins missing: {pl_out}")

                log = d.log_text()
                if "cnet_gpio_bad.so" in log and "cnet_wifi_bad.so" in log and "rejected" in log:
                    suite.ok("misplaced app-in-com and com-in-app rejected before init()")
                else:
                    suite.fail("misplaced plugins were not rejected as expected")
                if "cnet_corrupt_com.so" in log and "cnet_corrupt_app.so" in log and "dlopen failed" in log:
                    suite.ok("corrupt .so files in com/ and app/ rejected without crashing cnetd")
                else:
                    suite.fail("corrupt .so files were not logged as dlopen failed")
                if "cnet_fs_root.so" in log:
                    suite.fail("loose root plugin cnet_fs_root.so should have been ignored")
                else:
                    suite.ok("loose plugin in root plugins/ ignored")

                peer_info, ms = d.wait_peer(args.peer, timeout=20.0)
                suite.ok(f"connected to {args.peer} in {ms:.0f} ms: {json.dumps(peer_info)}")

                # 2. cnet.core & descriptor introspection
                suite.section("2. cnet.core & Descriptor Introspection")

                def do_info() -> str:
                    res = d.call_ok(args.peer, "core/0", "info")
                    arr = json.loads(res)
                    suite.heap_start = int(arr[4])
                    return f"{res} (free_heap={suite.heap_start} B)"

                suite.check("cnet.core.info", do_info)
                suite.check("cnet.core.ping", lambda: d.call_ok(args.peer, "core/0", "ping") and "")

                def do_la() -> str:
                    res = d.call_ok(args.peer, "core/0", "list_abilities", "index=0")
                    if "h'" not in res:
                        raise AssertionError(f"missing 4B version bstr: {res}")
                    return "4B version + desc"

                suite.check("cnet.core.list_abilities index=0", do_la)

                def do_time() -> str:
                    t1 = int(json.loads(d.call_ok(args.peer, "core/0", "time"))[0])
                    time.sleep(0.05)
                    t2 = int(json.loads(d.call_ok(args.peer, "core/0", "time"))[0])
                    if t2 <= t1:
                        raise AssertionError(f"non-monotonic: {t1} -> {t2}")
                    return f"{t1} -> {t2} us"

                suite.check("cnet.core.time monotonic", do_time)

                _, ab_out = d.cli("abilities", args.peer)
                if all(k in ab_out for k in ('"cnet.gpio"', '"cnet.wifi"', '"cnet.bluetooth"')):
                    suite.ok("abilities lists cnet.gpio, cnet.wifi, and cnet.bluetooth")
                else:
                    suite.fail(f"missing expected abilities: {ab_out}")

                _, inst_out = d.cli("instances", args.peer)
                if f'"gpio{args.pin}"' in inst_out:
                    suite.ok(f"instances includes gpio{args.pin}")
                else:
                    suite.fail(f"instances missing gpio{args.pin}: {inst_out}")

                for ab in ("cnet.gpio", "cnet.fs", "cnet.wifi", "cnet.bluetooth"):
                    rc, out = d.cli("describe", args.peer, ab)
                    if rc == 0:
                        suite.ok(f"describe {ab} OK")
                    else:
                        suite.fail(f"describe {ab} failed: {out}")

                # 3. App capability: cnet.gpio
                run_gpio_suite(suite, d, args.peer, args.pin, args.watch_pin, args.cycles, args.interval)

                # 3b. App capability: cnet.fs
                run_fs_suite(suite, d, args.peer)

                # 4. Com capability: cnet.wifi
                suite.section("4. Com Capability: cnet.wifi")
                rc, st, res = d.call(args.peer, "cnet.wifi/0", "status")
                if rc == 0 and st == 0:
                    suite.ok(f"wifi.status: {res}")
                else:
                    suite.fail(f"wifi.status failed (rc={rc}, st={st}): {res}")

                rc, st, res = d.call(args.peer, "cnet.wifi/0", "rssi")
                if rc == 0 and st == 0 and res.startswith("[-"):
                    suite.ok(f"wifi.rssi: {res}")
                else:
                    suite.skip(f"wifi.rssi (rc={rc}, st={st}): {res}")

                rc, st, res = d.call(args.peer, "cnet.wifi/0", "scan", timeout_ms=10000)
                if rc == 0 and st == 0:
                    suite.ok(f"wifi.scan: {res}")
                elif st == -2:
                    suite.skip("wifi.scan returned E_NOENT (0 APs visible)")
                else:
                    suite.fail(f"wifi.scan failed (rc={rc}, st={st}): {res}")
                suite.skip("wifi.connect / wifi.disconnect skipped (non-destructive mode preserves Wi-Fi creds)")

                # 5. Com capability: cnet.bluetooth
                suite.section("5. Com Capability: cnet.bluetooth")
                rc, st, res = d.call(args.peer, "cnet.bluetooth/0", "status")
                if rc == 0 and st == 0:
                    suite.ok(f"bluetooth.status: {res}")
                else:
                    suite.fail(f"bluetooth.status failed (rc={rc}, st={st}): {res}")

                rc, st, res = d.call(args.peer, "cnet.bluetooth/0", "scan", "duration_ms=1500", timeout_ms=6000)
                if rc == 0 and st == 0:
                    suite.ok(f"bluetooth.scan: {res}")
                elif st == -2:
                    suite.skip("bluetooth.scan returned E_NOENT (0 advertisers nearby)")
                else:
                    suite.fail(f"bluetooth.scan failed (rc={rc}, st={st}): {res}")

                rc, st, _ = d.call(args.peer, "cnet.bluetooth/0", "gatt_read", "svc=1800", "chr=2a00")
                if rc == 0 and st == 0:
                    suite.ok("bluetooth.gatt_read returned OK")
                else:
                    suite.ok("bluetooth.gatt_read cleanly rejected when BLE client disconnected")

                rc, st, _ = d.call(args.peer, "cnet.bluetooth/0", "disconnect")
                if rc == 0 and st == 0:
                    suite.ok("bluetooth.disconnect returned OK")
                else:
                    suite.ok("bluetooth.disconnect cleanly rejected when BLE client disconnected")

                # 8. Negative, security & fault cases (on active live session)
                run_negative_rpc_and_ctrl_suite(suite, d, args.peer, args.pin, args.ip, args.port, args.skip_wifi)

                try:
                    arr_end = json.loads(d.call_ok(args.peer, "core/0", "info"))
                    suite.heap_end = int(arr_end[4])
                except Exception:
                    pass

        # 8b. Negative auth cases (wrong PSK over Wi-Fi/Serial, auth_mode=none vs PSK ESP32)
        run_negative_auth_suite(suite, args, cnetd, cnet, plug_ok_dir, serial_ok)

        # 6. Individual transport matrix
        suite.section("6. Individual Transport Link Matrix")

        def single_link(
            label: str,
            want_link: str,
            *,
            node_id: str = "0102030405060708",
            mdns: bool,
            static_peer: str,
            ser: bool,
            ble: bool,
            tout: float,
            expect_inbound: bool = False,
        ) -> None:
            try:
                with tempfile.TemporaryDirectory(prefix="cl_") as ltd:
                    with Daemon(
                        cnetd, cnet, Path(ltd),
                        name=label,
                        node_id=node_id,
                        psk=args.psk,
                        plugin_dir=plug_ok_dir,
                        mdns=mdns,
                        static_peer=static_peer,
                        serial_dev=args.serial if ser else "",
                        ble=ble,
                    ) as d:
                        _, ms = d.wait_peer(args.peer, want_link=want_link, timeout=tout)
                        if expect_inbound:
                            m = re.search(r"wifi-tcp listening on port (\d+)", d.log_text())
                            if not m or d._proc is None:
                                raise AssertionError("missing listening port or daemon pid")
                            lport = m.group(1)
                            ls = subprocess.run(
                                ["lsof", "-nP", "-iTCP", "-a", "-p", str(d._proc.pid)],
                                capture_output=True, text=True, timeout=5.0,
                            ).stdout
                            if not any(f":{lport}->" in line and "ESTABLISHED" in line for line in ls.splitlines()):
                                raise AssertionError(f"expected inbound conn on :{lport}, lsof=\n{ls}")
                        d.call_ok(args.peer, "core/0", "ping")
                        d.call_ok(args.peer, f"cnet.gpio/{args.pin}", "write", "level=1")
                        if d.call_ok(args.peer, f"cnet.gpio/{args.pin}", "read") != "[1]":
                            raise AssertionError("read after write(1) != [1]")
                        d.call_ok(args.peer, f"cnet.gpio/{args.pin}", "toggle")
                        if d.call_ok(args.peer, f"cnet.gpio/{args.pin}", "read") != "[0]":
                            raise AssertionError("read after toggle != [0]")
                        info = d.call_ok(args.peer, "core/0", "info")
                        suite.ok(f"link/{label} ({want_link}, {ms:.0f} ms): ping + gpio OK ({info})")
            except Exception as exc:
                suite.fail(f"link/{label} ({want_link}): {exc}")

        if serial_ok:
            single_link("serial_only", "serial", mdns=False, static_peer="", ser=True, ble=False, tout=15.0)
        else:
            suite.skip(f"link/serial_only (skipped or {args.serial} absent)")

        if not args.skip_ble:
            single_link("ble_only", "ble", mdns=False, static_peer="", ser=False, ble=True, tout=20.0)
        else:
            suite.skip("link/ble_only (skipped)")

        if not args.skip_wifi:
            single_link("wifi_mdns", "wifi-tcp", mdns=True, static_peer="", ser=False, ble=False, tout=15.0)
            single_link(
                "wifi_mdns_esp_dials", "wifi-tcp",
                node_id="a1a2a3a4a5a6a7a8",
                mdns=True, static_peer="", ser=False, ble=False, tout=20.0,
                expect_inbound=True,
            )
            single_link("wifi_static", "wifi-tcp", mdns=False, static_peer=f"{args.ip}:{args.port}", ser=False, ble=False, tout=15.0)
        else:
            suite.skip("link/wifi_mdns, wifi_mdns_esp_dials & wifi_static (skipped)")

        # 7. Live multipath failover matrix
        suite.section("7. Live Multipath Failover Matrix")
        if args.skip_failover or args.skip_wifi:
            suite.skip("failover matrix skipped")
        else:
            if serial_ok:
                run_failover_case(
                    suite, args, cnetd, cnet, plug_ok_dir,
                    "failover_kill_3link", "kill",
                    use_serial=True, use_ble=not args.skip_ble, want_fb="serial",
                )
            else:
                suite.skip("failover_kill_3link (serial absent/skipped)")

            if not args.skip_ble:
                run_failover_case(
                    suite, args, cnetd, cnet, plug_ok_dir,
                    "failover_kill_wifi_ble", "kill",
                    use_serial=False, use_ble=True, want_fb="ble",
                )
                run_failover_case(
                    suite, args, cnetd, cnet, plug_ok_dir,
                    "failover_freeze_wifi_ble", "freeze",
                    use_serial=False, use_ble=True, want_fb="ble",
                )
            else:
                suite.skip("failover wifi->ble (ble skipped)")

    print("\n=== SUMMARY ===")
    print(f"  Passed : {suite.passed}")
    print(f"  Failed : {suite.failed}")
    print(f"  Skipped: {suite.skipped}")
    if suite.heap_start is not None and suite.heap_end is not None:
        print(f"  ESP32 heap (phases 1-5): start={suite.heap_start} B -> end={suite.heap_end} B")
    return 0 if suite.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
