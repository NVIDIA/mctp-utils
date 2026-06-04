#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES.
# All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import argparse
import logging
import sys
from pathlib import Path

if __name__ == "__main__" and __package__ is None:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mctp_utils.lib.format_utils import ByteFormatter
from mctp_utils.lib.mctp_server import MctpAppServer, MctpTCPServer
from mctp_utils.lib.transport_layer import MctpMQTransportLayer, MctpUsbTransportLayer


def main():
    # parse argument
    parser = argparse.ArgumentParser(description="NVIDIA MCTP Server Daemon")
    parser.add_argument(
        "--binding",
        "-b",
        required=False,
        choices=["usb", "smbus", "spb", "mq"],
        default="usb",
        help="binding",
    )
    parser.add_argument(
        "--mctpapp",
        required=False,
        default=Path("~/mcxn236/bin/mctpapp"),
        help="mctpapp path",
    )
    parser.add_argument(
        "--usb_vid",
        required=False,
        default=0x0955,
        type=lambda x: int(x, 0),
        help="usb device VID",
    )
    parser.add_argument(
        "--usb_pid",
        "-p",
        required=False,
        default=0,
        type=lambda x: int(x, 0),
        help="usb device PID",
    )
    parser.add_argument(
        "--bus_num",
        required=False,
        default=0,
        type=lambda x: int(x, 0),
        help="usb bus number",
    )
    parser.add_argument(
        "--dev_num",
        required=False,
        default=0,
        type=lambda x: int(x, 0),
        help="usb device number",
    )
    parser.add_argument(
        "--verbose", "-v", action="count", default=0, help="verbose output"
    )
    parser.add_argument(
        "--truncate_len",
        "-t",
        required=False,
        default=-1,
        type=int,
        help="[FOR LOG ONLY] Max length needed for log. Will truncate if the log exceeeds this length. Default as -1 to not truncate.",
    )
    parser.add_argument(
        "--tcp_port",
        required=False,
        default=5000,
        type=int,
        help="TCP port number (default: 5000)",
    )
    parser.add_argument(
        "--nsm_events",
        action="store_true",
        default=False,
        help="Enable forwarding of NSM events to TCP clients (disabled by default)",
    )
    parser.add_argument(
        "--max_payload",
        required=False,
        default=64,
        type=int,
        help="Max payload size for MCTP packets (not including the header)",
    )
    args = parser.parse_args()
    # set logger
    log_format = "%(asctime)-15s %(levelname)-10s %(name)-20s %(message)s"
    log_level = logging.DEBUG if args.verbose else logging.WARNING
    logging.basicConfig(level=log_level, format=log_format)

    ByteFormatter.configure(args.truncate_len)

    if args.binding == "usb":
        server = MctpTCPServer(
            MctpUsbTransportLayer(
                vid=args.usb_vid,
                pid=args.usb_pid,
                bus_number=args.bus_num,
                device_number=args.dev_num,
            ),
            port=args.tcp_port,
            forward_nsm_events=args.nsm_events,
            max_payload_size=args.max_payload,
        )
    elif args.binding == "mq":
        server = MctpTCPServer(
            MctpMQTransportLayer(),
            port=args.tcp_port,
            forward_nsm_events=args.nsm_events,
            max_payload_size=args.max_payload,
        )
    elif args.binding == "smbus":
        server = MctpAppServer(args.mctpapp, args.src_eid, args.binding)
    elif args.binding == "spb":
        server = MctpAppServer(args.mctpapp, args.src_eid, args.binding)
    else:
        raise ValueError(f"unknown binding {args.binding}")

    server.start()


if __name__ == "__main__":
    main()
