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
import hashlib
import importlib
import json
import re
import sys
import traceback
from pathlib import Path

if __name__ == "__main__" and __package__ is None:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mctp_utils import mctp_spdm_utils as spdm_util
from mctp_utils import mctp_vdm_utils as vdm_util
from mctp_utils.lib.mctp import MctpSpdmCmd, SocketClient, TCPClient
from mctp_utils.lib.mctp_server import MctpTCPServer
from mctp_utils.lib.transport_layer import MctpUsbTransportLayer


class FuseValidator:
    #
    # Fuse indexes that participate in the measurement
    _MEASURED_IDXS = (0, 1, 2, 3, 6, 7, *range(11, 31))

    # Produce the mask list in the exact same order as _MEASURED_IDXS
    _BASE_MASK = {
        1: 0xFF0FFFFF,
        2: 0xFFFF0000,
        3: 0xFFFFFDFF,
        7: 0x00FFEFFF,
    }

    def __init__(self, config, context_file="spdm_context_status.json"):
        self.config = config
        self.spdm_context = (
            spdm_util.SpdmContext(context_file) if context_file else None
        )
        self.fuse_mask = [
            self._BASE_MASK.get(i, 0xFFFFFFFF) for i in self._MEASURED_IDXS
        ]

    def _get_hash_from_config(self, mask=None):
        with open(self.config, "r", encoding="utf-8") as cfg:
            fuses = json.load(cfg)

        expected_fuses = fuses.get("fuses")
        if expected_fuses is None:
            raise ValueError("Invalid fuse config file")

        rawdata = [int(x["values"], 16) for x in expected_fuses]
        if mask is not None:
            if len(mask) != len(rawdata):
                raise ValueError(
                    f"Mask length ({len(mask)}) does not match fuse length ({len(rawdata)})"
                )
            rawdata = [fuse_val & mask_val for fuse_val, mask_val in zip(rawdata, mask)]
        rawbytes = [(x >> (y * 8)) & 0xFF for x in rawdata for y in range(4)]
        print(" ".join(["%02x" % x for x in rawbytes]))
        h = hashlib.new("sha384")
        h.update(bytearray(rawbytes))
        return h.hexdigest()

    def _get_hash_from_dut(self, client: SocketClient):
        # args = argparse.Namespace(format=False, no_signature=True, index=13, slot=0)
        args = argparse.Namespace(
            format=False, no_signature=True, index=13, slot=0, spdm_version=None
        )
        print("[SPDM]")
        spdm_util.GetVersionHandler().handle(client, self.spdm_context, args)
        spdm_util.GetCapabilitiesHandler().handle(client, self.spdm_context, args)
        spdm_util.GetNegotiateAlgorithmsHandler().handle(
            client, self.spdm_context, args
        )
        result = spdm_util.GetMeasurementsHandler().handle(
            client, self.spdm_context, args
        )
        result = result.replace("0x", "")
        print(result)
        HASH_OFFSET = 16
        HASH_SIZE = 48
        data = "".join(result.split()[HASH_OFFSET : HASH_OFFSET + HASH_SIZE])
        return data.lower()

    def verify_fuse(self, client: SocketClient):
        try:
            dut_hash = self._get_hash_from_dut(client)

            fw_version_str = vdm_util.GetVersionHandler().handle(
                client, argparse.Namespace(format=True)
            )
        except MctpSpdmCmd.SpdmResponderErrorCode as e:
            print(e)
            sys.exit(e.exit_code)
        except Exception:
            traceback.print_exc()
            sys.exit(1)
        finally:
            if client is not None:
                client.close()

        print(f"DUT hash: {dut_hash}")

        # Extract the Patch Version value from result_str
        patch_version_match = re.search(r"Patch Version\s*=\s*(\d+)", fw_version_str)
        if patch_version_match:
            patch_version = int(patch_version_match.group(1))
        else:
            print("Error: Could not find 'Patch Version =' in result string")
            sys.exit(1)

        # Since patch version 215, the mask is applied when calculating fuse measurement
        expected_hash = self._get_hash_from_config(
            self.fuse_mask if patch_version >= 215 else None
        )
        print(f"Expected hash: {expected_hash}")

        if expected_hash == dut_hash:
            print("Result: Pass")
            sys.exit(0)
        else:
            print("Result: Fail")
            sys.exit(1)

    def measure_fuse(self):
        meas_val = self._get_hash_from_config(self.fuse_mask)
        print(f"Measurement value of index 13: {meas_val}")


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--src_eid",
        "-s",
        required=False,
        default=50,
        type=lambda x: int(x, 0),
        help="source EID",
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
        "--tcp_port",
        required=False,
        default=5000,
        type=int,
        help="TCP port number (default: 5000)",
    )
    parser.add_argument(
        "--context",
        "-c",
        required=False,
        default="spdm_context_status.json",
        help="path to spdm context status file",
    )

    subcmd = parser.add_subparsers(dest="operation", required=True)
    # Common arguments
    common_parser = argparse.ArgumentParser(add_help=False)
    common_parser.add_argument(
        "-v", "--verbose", type=bool, required=False, default=False, help="Verbose mode"
    )
    # Arguments for verifying fuses
    verify_fuse_parser = subcmd.add_parser(
        "verify_fuse",
        help="Verify fuses with the expected hash",
        parents=[common_parser],
    )
    verify_fuse_parser.add_argument(
        "--fuse_cfg",
        "-f",
        type=str,
        required=True,
        help="JSON config file of fuses for verification",
    )
    # Arguments for fuses measurement
    measure_fuse_parser = subcmd.add_parser(
        "measure_fuse",
        help="Do measurement calculation on fuses indexes 0,1,2,3,6,7,11-30",
        parents=[common_parser],
    )
    measure_fuse_parser.add_argument(
        "--fuse_cfg",
        "-f",
        type=str,
        required=True,
        help="JSON config file of fuses for measurement",
    )
    return parser.parse_args()


def main():
    args = parse_args()
    if args.operation == "verify_fuse":
        MctpTCPServer(
            MctpUsbTransportLayer(
                bus_number=args.bus_num,
                device_number=args.dev_num,
            ),
            port=args.tcp_port,
        ).start(background=True)

        FuseValidator(args.fuse_cfg, args.context).verify_fuse(
            TCPClient(args.src_eid, 0, port=args.tcp_port)
        )
    elif args.operation == "measure_fuse":
        FuseValidator(args.fuse_cfg, None).measure_fuse()


if __name__ == "__main__":
    main()
