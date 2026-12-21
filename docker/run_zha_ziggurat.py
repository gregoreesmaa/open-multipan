#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Minimal ZHA / zigpy-ziggurat harness for Open-MultiPAN dual-host Docker E2E."""

from __future__ import annotations

import asyncio
import logging
import os
import signal
import sys

from zigpy_ziggurat.zigbee.application import ControllerApplication

logging.basicConfig(
    level=os.environ.get("ZHA_LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
LOGGER = logging.getLogger("zha-harness")


def build_config(serial_path: str, channel: int, database_path: str) -> dict:
    raw_config = {
        "database_path": database_path,
        "device": {
            "path": serial_path,
        },
        "network": {
            "channel": channel,
            "channels": [channel],
            "pan_id": "0x1a62",
            "extended_pan_id": "dd:dd:dd:dd:dd:dd:dd:dd",
            "key": "01:03:05:07:09:0b:0d:0f:00:02:04:06:08:0a:0c:0d",
        },
    }
    return ControllerApplication.SCHEMA(raw_config)


async def run() -> int:
    serial_path = os.environ.get("ZHA_SERIAL_PATH", "socket://otbr-leader:19999")
    channel = int(os.environ.get("ZHA_CHANNEL", "15"))
    database_path = os.environ.get("ZHA_DATABASE_PATH", "/tmp/zha.db")

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()

    def _request_stop(sig_name: str) -> None:
        if not stop_event.is_set():
            print(f"[zha] received {sig_name}, stopping controller...", flush=True)
            stop_event.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, _request_stop, sig.name)
        except NotImplementedError:
            signal.signal(sig, lambda _s, _f, name=sig.name: _request_stop(name))

    app: ControllerApplication | None = None
    try:
        config = build_config(serial_path, channel, database_path)
        app = await ControllerApplication.new(
            config=config,
            auto_form=True,
            start_radio=True,
        )
        await app.permit(10)
        node_info = getattr(getattr(app, "state", None), "node_info", None)
        ieee = str(node_info.ieee) if node_info is not None else "unknown"
        print(f"ZHA_READY ieee={ieee} channel={channel}", flush=True)
        await stop_event.wait()
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"ZHA_ERROR {exc!r}", file=sys.stderr, flush=True)
        LOGGER.exception("ZHA controller startup failed")
        return 1
    finally:
        if app is not None:
            try:
                await app.shutdown()
            except Exception as exc:  # noqa: BLE001
                print(f"[zha] error during app.shutdown(): {exc!r}", file=sys.stderr, flush=True)


def main() -> None:
    sys.exit(asyncio.run(run()))


if __name__ == "__main__":
    main()
