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

from __future__ import annotations

import argparse
import logging
import sys
import traceback
from pathlib import Path
from typing import Dict

if __name__ == "__main__" and __package__ is None:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

try:
    from importlib.metadata import version as _v

    APP_VERSION = _v("mctp-utils")
except Exception:
    APP_VERSION = "0.0.0+unknown"
from mctp_utils.lib.exception import MctpException
from mctp_utils.lib.format_utils import ByteFormatter
from mctp_utils.lib.mctp import MctpCmd, MctpCtrlCmd, SmbClient, SocketClient, TCPClient
from mctp_utils.lib.mctp_server import MctpAppServer, MctpTCPServer
from mctp_utils.lib.transport_layer import MctpMQTransportLayer, MctpUsbTransportLayer

MESSAGE_TYPE = 0x00


class Formatter:
    @staticmethod
    def get_position(position: list[int]) -> tuple[int, int]:
        if not position:
            raise ValueError("No position in the field")
        pos_len = len(position)
        if pos_len > 2:
            raise ValueError("Invalid position length")
        if position[0] < 0:
            raise ValueError("Invalid start position")
        if pos_len == 2 and position[1] != -1 and position[0] > position[1]:
            raise ValueError("start position > end position")
        return position[0], position[1] if pos_len == 2 else position[0]

    @staticmethod
    def get_define_result(define: dict, value: int, width: int, type: str) -> str:
        if isinstance(value, str):
            return value
        if type == "hex":
            define_result = f"0x{value:0{width}X}"
        elif type == "dec":
            define_result = f"{value:d}"
        else:
            raise ValueError(f"Invalid value type: {type}")
        if define:
            define_result = define.get(value, define_result)
        return define_result

    @staticmethod
    def format_bit(bit_field: list[dict], byte: int) -> str:
        formatted_str = ""
        bit_width = 0
        bit_name_width = 0
        bit_val_list = []
        for field in bit_field:
            # Get bit value
            bit_position = field.get("position", None)
            start, end = Formatter.get_position(bit_position)
            bit_val = (byte >> start) & ((1 << (end - start + 1)) - 1)
            bit_val_list.append(bit_val)

            # Get max bit value width and max bit name width
            bit_width = max(bit_width, end - start + 1)
            bit_name = field.get("name", "Unknown")
            bit_name_width = max(bit_name_width, len(bit_name))

        for index, field in enumerate(bit_field):
            # Get bit position, value and name
            start, end = Formatter.get_position(field["position"])
            bit_val = bit_val_list[index]
            bit_name = field.get("name", "Unknown")

            # Get bit result
            bit_def = field.get("bit_def", None)
            bit_val_type = field.get("value_type", "hex")
            bit_result = Formatter.get_define_result(bit_def, bit_val, 2, bit_val_type)
            formatted_str += f"    [{end:2d}:{start:2d}] = 0b{bit_val:0{bit_width}b}: {bit_name:{bit_name_width}} = {bit_result}\n"
        return formatted_str

    @staticmethod
    def format_result(result: list[int], result_field: dict) -> str:
        formatted_str = "\n--------------------------------------------------\n"

        for field in result_field:
            # Get byte position and byte value
            byte_position = field.get("position", None)
            start, end = Formatter.get_position(byte_position)
            if end >= len(result):
                break
            if start == end:
                # single byte
                byte_val = result[start]
                position = f"{start:d}"
            elif start < end:
                # multiple bytes
                endian = field.get("endian", "big")
                if endian == "big":
                    byte_val = int(
                        "".join(f"{result[i]:02X}" for i in range(start, end + 1)), 16
                    )
                elif endian == "little":
                    byte_val = int(
                        "".join(f"{result[i]:02X}" for i in range(end, start - 1, -1)),
                        16,
                    )
                else:
                    raise ValueError(f"Invalid endian: {endian}")
                position = f"{start:d}-{end:d}"
            elif end == -1:
                # rest of bytes
                byte_val = " ".join(f"0x{x:02X}" for x in result[start:])
                position = f"{start:d}-"

            # Get byte name and byte result
            byte_name = field.get("name", "Unknown")
            byte_def = field.get("byte_def", None)
            byte_width = (end - start + 1) * 2
            byte_val_type = field.get("value_type", "hex")
            byte_result = Formatter.get_define_result(
                byte_def, byte_val, byte_width, byte_val_type
            )
            formatted_str += f"Byte {position}: {byte_name} = {byte_result}\n"

            # format bit field
            bit_field = field.get("bit_field", None)
            if bit_field:
                formatted_str += Formatter.format_bit(bit_field, byte_val)
        return formatted_str.rstrip()


class Handler:
    def add_parser(self, parent_parser) -> None:
        ...

    def handle(self, client: SocketClient, args: argparse.Namespace) -> str:
        ...


class RawCommandHandler(Handler):
    class RawCmd(MctpCmd):
        def _req(self, **args) -> tuple[int, list[int]]:
            return args["data"]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser("raw_command", help="Send MCTP raw command")
        parser.add_argument("data", nargs="+", help="Raw data which separated by space")

    def handle(self, client: SocketClient, args) -> str:
        print(f'Raw Command: {" ".join([f"{int(x, 0):02X}" for x in args.data])}')
        result = self.RawCmd(client).execute(data=[int(x, 0) for x in args.data])
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class SetEidHandler(Handler):
    class SetEid(MctpCtrlCmd):
        def _req(self, **args) -> tuple[int, list[int]]:
            return 0x01, [int(args["force"]), args["eid"]]

    EID_ALLOCATION_STATUS_DEF = {
        0b00: "NOT_USE_EID_POOL",
        0b01: "REQUIRE_EID_POOL_ALLOCATION",
        0b10: "ALREADY_RECEIVED_EID_POOL_ALLOCATION",
    }
    EID_ASSIGNMENT_STATUS_DEF = {0b00: "ACCEPTED", 0b01: "REJECTED"}
    EID_STATUS_FIELD = [
        {
            "position": [0, 1],
            "name": "EID Allocation Status",
            "bit_def": EID_ALLOCATION_STATUS_DEF,
        },
        {
            "position": [4, 5],
            "name": "EID Assignment Status",
            "bit_def": EID_ASSIGNMENT_STATUS_DEF,
        },
    ]
    EID_POOL_SIZE_DEF = {0x00: "NO_DYNAMIC_EID_POOL"}
    RESULT_FIELD = [
        {
            "position": [0],
            "name": "EID Status",
            "byte_def": None,
            "bit_field": EID_STATUS_FIELD,
        },
        {"position": [1], "name": "EID Setting", "byte_def": None, "bit_field": None},
        {
            "position": [2],
            "name": "EID Pool Size",
            "byte_def": EID_POOL_SIZE_DEF,
            "bit_field": None,
        },
    ]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser("set_eid", help="Set Endpoint ID")
        parser.add_argument("--eid", required=True, help="Endpoint ID")
        parser.add_argument(
            "--force",
            type=lambda x: x.lower() == "true",
            default=True,
            help="Force to set Endpoint ID",
        )
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )

    def handle(self, client: SocketClient, args) -> str:
        print("Set Endpoint ID")
        result = self.SetEid(client).execute(eid=int(args.eid, 0), force=args.force)
        result_str = MctpCmd.to_hex_str(result)
        if args.format:
            result_str += Formatter.format_result(result, self.RESULT_FIELD)
        return result_str


class GetEidHandler(Handler):
    class GetEid(MctpCtrlCmd):
        def _req(self, **args) -> tuple[int, list[int]]:
            return 0x02, []

    ENDPOINT_ID_DEF = {0x00: "EID_NOT_YET_ASSIGNED"}
    ENDPOINT_ID_TYPE_DEF = {
        0b00: "DYNAMIC_EID",
        0b01: "STATIC_EID_SUPPORTED",
        0b10: "STATIC_EID_SUPPORTED_AND_MATCH",
        0b11: "STATIC_EID_SUPPORTED_BUT_MISMATCH",
    }
    ENDPOINT_TYPE_DEF = {
        0b00: "SIMPLE_ENDPOINT",
        0b01: "BUS_OWNER_BRIDGE",
    }
    ENDPOINT_TYPE_FIELD = [
        {
            "position": [0, 1],
            "name": "Endpoint ID Type",
            "bit_def": ENDPOINT_ID_TYPE_DEF,
        },
        {"position": [4, 5], "name": "Endpoint Type", "bit_def": ENDPOINT_TYPE_DEF},
    ]
    RESULT_FIELD = [
        {
            "position": [0],
            "name": "Endpoint ID",
            "byte_def": ENDPOINT_ID_DEF,
            "bit_field": None,
        },
        {
            "position": [1],
            "name": "Endpoint Type",
            "byte_def": None,
            "bit_field": ENDPOINT_TYPE_FIELD,
        },
        {
            "position": [2],
            "name": "Medium-Specific Information",
            "byte_def": None,
            "bit_field": None,
        },
    ]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser("get_eid", help="Get Endpoint ID")
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )

    def handle(self, client: SocketClient, args) -> str:
        print("Get Endpoint ID")
        result = self.GetEid(client).execute()
        result_str = MctpCmd.to_hex_str(result)
        if args.format:
            result_str += Formatter.format_result(result, self.RESULT_FIELD)
        return result_str


class GetUuidHandler(Handler):
    class GetUuid(MctpCtrlCmd):
        def _req(self, **args) -> tuple[int, list[int]]:
            return 0x03, []

    RESULT_FIELD = [
        {"position": [0, 15], "name": "UUID", "byte_def": None, "bit_field": None}
    ]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser("get_uuid", help="Get Endpoint UUID")
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )

    def handle(self, client: SocketClient, args) -> str:
        print("Get Endpoint UUID")
        result = self.GetUuid(client).execute()
        result_str = MctpCmd.to_hex_str(result)
        if args.format:
            result_str += Formatter.format_result(result, self.RESULT_FIELD)
        return result_str


class GetMctpVerHandler(Handler):
    class GetMctpVer(MctpCtrlCmd):
        def _req(self, **args) -> tuple[int, list[int]]:
            return 0x04, [args["type"]]

    VERSION_ENTRY_1_FIELD = [
        {"position": [0, 7], "name": "Alpha", "bit_def": None},
        {"position": [8, 15], "name": "Update Version", "bit_def": None},
        {"position": [16, 23], "name": "Minor Version", "bit_def": None},
        {"position": [24, 31], "name": "Major Version", "bit_def": None},
    ]
    RESULT_FIELD = [
        {
            "position": [0],
            "name": "Version Number Entry Count",
            "byte_def": None,
            "bit_field": None,
        },
        {
            "position": [1, 4],
            "name": "Version Number Entry 1",
            "byte_def": None,
            "bit_field": VERSION_ENTRY_1_FIELD,
        },
    ]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "get_mctp_ver", help="Get MCTP Version Support"
        )
        parser.add_argument("--type", required=True, help="Message Type Number")
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )

    def handle(self, client: SocketClient, args) -> str:
        print("Get MCTP Version Support")
        result = self.GetMctpVer(client).execute(type=int(args.type, 0))
        result_str = MctpCmd.to_hex_str(result)
        if args.format:
            result_str += Formatter.format_result(result, self.RESULT_FIELD)
        return result_str


class GetMsgTypeHandler(Handler):
    class GetMsgType(MctpCtrlCmd):
        def _req(self, **args) -> tuple[int, list[int]]:
            return 0x05, []

    RESULT_FIELD = [
        {
            "position": [0],
            "name": "Message Type Count",
            "byte_def": None,
            "bit_field": None,
        },
        {
            "position": [1, -1],
            "name": "List of Message Type",
            "byte_def": None,
            "bit_field": None,
        },
    ]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "get_msg_type", help="Get Message Type Support"
        )
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )

    def handle(self, client: SocketClient, args) -> str:
        print("Get Message Type Support")
        result = self.GetMsgType(client).execute()
        result_str = MctpCmd.to_hex_str(result)
        if args.format:
            result_str += Formatter.format_result(result, self.RESULT_FIELD)
        return result_str


class GetVendorMsgHandler(Handler):
    class GetVendorMsg(MctpCtrlCmd):
        def _req(self, **args) -> tuple[int, list[int]]:
            return 0x06, [args["vid_set"]]

    VENDER_ID_SET_SELECTOR_DEF = {0xFF: "NO_MORE_CAPABILITY"}
    VENDER_ID_FORMAT_DEF = {0x00: "PCI_VENDOR_ID", 0x01: "IANA_ENTERPRISE_NUMBER"}
    RESULT_FIELD = [
        {
            "position": [0],
            "name": "Vendor ID Set Selector",
            "byte_def": VENDER_ID_SET_SELECTOR_DEF,
            "bit_field": None,
        },
        {
            "position": [1],
            "name": "Vendor ID Format",
            "byte_def": VENDER_ID_FORMAT_DEF,
            "bit_field": None,
        },
        {
            "position": [2, -1],
            "name": "Vendor ID Data",
            "byte_def": None,
            "bit_field": None,
        },
    ]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "get_vendor_msg", help="Get Vendor Defined Message Support"
        )
        parser.add_argument("--vid_set", required=True, help="Vendor ID Set Selector")
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )

    def handle(self, client: SocketClient, args) -> str:
        print("Get Vendor Defined Message Support")
        result = self.GetVendorMsg(client).execute(vid_set=int(args.vid_set, 0))
        result_str = MctpCmd.to_hex_str(result)
        if args.format:
            result_str += Formatter.format_result(result, self.RESULT_FIELD)
        return result_str


class AllocateEidHandler(Handler):
    class AllocateEid(MctpCtrlCmd):
        def _req(self, **args) -> tuple[int, list[int]]:
            return 0x08, [0x00, args["number"], args["start_eid"]]

    ALLOCATION_STATUS_DEF = {0b00: "ACCEPTED", 0b01: "REJECTED"}
    ALLOCATION_STATUS_FIELD = [
        {
            "position": [0, 1],
            "name": "Allocation Status",
            "bit_def": ALLOCATION_STATUS_DEF,
        }
    ]
    RESULT_FIELD = [
        {
            "position": [0],
            "name": "Allocation Status",
            "byte_def": None,
            "bit_field": ALLOCATION_STATUS_FIELD,
        },
        {"position": [1], "name": "EID Pool Size", "byte_def": None, "bit_field": None},
        {
            "position": [2],
            "name": "First Endpoint ID",
            "byte_def": None,
            "bit_field": None,
        },
    ]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser("allocate_eid", help="Allocate Endpoint ID")
        parser.add_argument("--number", required=True, help="Number of Endpoint IDs")
        parser.add_argument("--start_eid", required=True, help="Starting Endpoint ID")
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )

    def handle(self, client: SocketClient, args) -> str:
        print("Allocate Endpoint ID")
        result = self.AllocateEid(client).execute(
            number=int(args.number, 0), start_eid=int(args.start_eid, 0)
        )
        result_str = MctpCmd.to_hex_str(result)
        if args.format:
            result_str += Formatter.format_result(result, self.RESULT_FIELD)
        return result_str


class RoutingInfoUpdateHandler(Handler):
    class RoutingInfoUpdate(MctpCtrlCmd):
        def _req(self, **args) -> tuple[int, list[int]]:
            return 0x09, [
                args["entry_count"],
                args["entry_type"],
                args["eid_range"],
                args["start_eid"],
                args["phy_addr"],
            ]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "routing_info_update", help="Update Routing Information"
        )
        parser.add_argument("--entry_count", required=True, help="Entry Count")
        parser.add_argument("--entry_type", required=True, help="Entry Type")
        parser.add_argument("--eid_range", required=True, help="EID Range")
        parser.add_argument("--start_eid", required=True, help="Starting EID")
        parser.add_argument(
            "--phy_addr", required=False, help="Physical Address", default="0"
        )
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )

    def handle(self, client: SocketClient, args) -> str:
        print("Update Routing Information")
        result = self.RoutingInfoUpdate(client).execute(
            entry_count=int(args.entry_count, 0),
            entry_type=int(args.entry_type, 0),
            eid_range=int(args.eid_range, 0),
            start_eid=int(args.start_eid, 0),
            phy_addr=int(args.phy_addr, 0),
        )
        result_str = MctpCmd.to_hex_str(result)
        if args.format:
            result_str += Formatter.format_result(result, self.RESULT_FIELD)
        return result_str


class GetRoutingTblHandler(Handler):
    class GetRoutingTbl(MctpCtrlCmd):
        def _req(self, **args) -> tuple[int, list[int]]:
            return 0x0A, [args["entry"]]

    NEXT_ENTRY_HANDLE_DEF = {0xFF: "NO_MORE_ENTRY"}
    DYNAMIC_STATIC_ENTRY_DEF = {0b0: "DYNAMICALLY", 0b1: "STATICALLY"}
    ENTRY_TYPE_DEF = {
        0b00: "SINGLE_ENDPOINT",
        0b01: "EID_RANGE_INCLUDE_BRIDGE",
        0b10: "SINGLE_ENDPOINT_AND_BRIDGE",
        0b11: "EID_RANGE_EXCLUDE_BRIDGE",
    }
    ENTRY_TYPE_PORT_NUMBER_FIELD = [
        {"position": [0, 4], "name": "Port number", "bit_def": None},
        {
            "position": [5],
            "name": "Dynamic/Static Entry",
            "bit_def": DYNAMIC_STATIC_ENTRY_DEF,
        },
        {"position": [6, 7], "name": "Entry Type", "bit_def": ENTRY_TYPE_DEF},
    ]
    RESULT_FIELD = [
        {
            "position": [0],
            "name": "Next Entry Handle",
            "byte_def": NEXT_ENTRY_HANDLE_DEF,
            "bit_field": None,
        },
        {
            "position": [1],
            "name": "Number of Routing Table Entries",
            "byte_def": None,
            "bit_field": None,
        },
        {
            "position": [2],
            "name": "Size of EID Range",
            "byte_def": None,
            "bit_field": None,
        },
        {"position": [3], "name": "Starting EID", "byte_def": None, "bit_field": None},
        {
            "position": [4],
            "name": "Entry Type/Port Number",
            "byte_def": None,
            "bit_field": ENTRY_TYPE_PORT_NUMBER_FIELD,
        },
        {
            "position": [5],
            "name": "Physical Transport Binding Identifier",
            "byte_def": None,
            "bit_field": None,
        },
        {
            "position": [6],
            "name": "Physical Media type Identifier",
            "byte_def": None,
            "bit_field": None,
        },
        {
            "position": [7],
            "name": "Physical Address Size",
            "byte_def": None,
            "bit_field": None,
        },
        {
            "position": [8, -1],
            "name": "Physical Address",
            "byte_def": None,
            "bit_field": None,
        },
    ]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "get_routing_tbl", help="Get Routing Table Entries"
        )
        parser.add_argument("--entry", required=True, help="Entry Handle")
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )

    def handle(self, client: SocketClient, args) -> str:
        print("Get Routing Table Entries")
        result = self.GetRoutingTbl(client).execute(entry=int(args.entry, 0))
        result_str = MctpCmd.to_hex_str(result)
        if args.format:
            result_str += Formatter.format_result(result, self.RESULT_FIELD)
        return result_str


HANDLER_DICT: Dict[str, Handler] = {
    "raw_command": RawCommandHandler(),
    "set_eid": SetEidHandler(),
    "get_eid": GetEidHandler(),
    "get_uuid": GetUuidHandler(),
    "get_mctp_ver": GetMctpVerHandler(),
    "get_msg_type": GetMsgTypeHandler(),
    "get_vendor_msg": GetVendorMsgHandler(),
    "allocate_eid": AllocateEidHandler(),
    "get_routing_tbl": GetRoutingTblHandler(),
    "routing_info_update": RoutingInfoUpdateHandler(),
}


def main():
    # parse argument
    parser = argparse.ArgumentParser(
        description=f"NVIDIA MCTP CMD Utility v{APP_VERSION}"
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {APP_VERSION}"
    )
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
        "--dst_eid",
        "-d",
        required=False,
        default=0,
        type=lambda x: int(x, 0),
        help="destination EID",
    )
    parser.add_argument(
        "--src_eid",
        "-s",
        required=False,
        default=50,
        type=lambda x: int(x, 0),
        help="source EID",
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
        "--max_payload",
        required=False,
        default=64,
        type=int,
        help="Max payload size for MCTP packets (not including the header)",
    )
    parser.add_argument("--client", action="store_true", help="only run as client")

    subparsers = parser.add_subparsers(dest="cmd")
    for handler in HANDLER_DICT.values():
        handler.add_parser(subparsers)
    args = parser.parse_args()
    if args.cmd is None:
        parser.print_help()
        sys.exit(1)
    # set logger
    log_format = "%(asctime)-15s %(levelname)-10s %(name)-20s %(message)s"
    log_level = logging.WARNING
    if args.verbose == 1:
        log_level = logging.INFO
    elif args.verbose > 1:
        log_level = logging.DEBUG
    logging.basicConfig(level=log_level, format=log_format)

    ByteFormatter.configure(args.truncate_len)

    if args.binding == "usb":
        if not args.client:
            MctpTCPServer(
                MctpUsbTransportLayer(
                    vid=args.usb_vid,
                    pid=args.usb_pid,
                    bus_number=args.bus_num,
                    device_number=args.dev_num,
                ),
                port=args.tcp_port,
                max_payload_size=args.max_payload,
            ).start(background=True)
        client = TCPClient(args.src_eid, args.dst_eid, port=args.tcp_port)
    elif args.binding == "mq":
        if not args.client:
            MctpTCPServer(
                MctpMQTransportLayer(),
                port=args.tcp_port,
                max_payload_size=args.max_payload,
            ).start(background=True)
        client = TCPClient(args.src_eid, args.dst_eid, port=args.tcp_port)
    elif args.binding == "smbus":
        if not args.client:
            MctpAppServer(args.mctpapp, args.src_eid, args.binding).start(
                background=True
            )
        client = SmbClient(args.src_eid, args.dst_eid, MESSAGE_TYPE)
    elif args.binding == "spb":
        if not args.client:
            MctpAppServer(args.mctpapp, args.src_eid, args.binding).start(
                background=True
            )
        client = SmbClient(args.src_eid, args.dst_eid, MESSAGE_TYPE)
    else:
        raise ValueError(f"unknown binding {args.binding}")

    exit_code = 0
    try:
        output = HANDLER_DICT[args.cmd].handle(client, args)
        print(output)
    except MctpException as e:
        print(f"[main] Error: {e}")
        exit_code = e.exit_code
    except BaseException as e:
        print(f"[main] Error: {e}")
        traceback.print_exc()
        exit_code = 1
    finally:
        client.close()

    sys.exit(exit_code)


if __name__ == "__main__":
    main()
