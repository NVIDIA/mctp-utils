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

if __name__ == "__main__" and __package__ is None:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

try:
    from importlib.metadata import version as _v

    APP_VERSION = _v("mctp-utils")
except Exception:
    APP_VERSION = "0.0.0+unknown"
from mctp_utils.lib.exception import MctpException
from mctp_utils.lib.format_utils import ByteFormatter
from mctp_utils.lib.mctp import (
    MctpCmd,
    MctpNsmCmd,
    MctpNsmCmdV2,
    SmbClient,
    SocketClient,
    TCPClient,
)
from mctp_utils.lib.mctp_server import MctpAppServer, MctpTCPServer
from mctp_utils.lib.transport_layer import MctpMQTransportLayer, MctpUsbTransportLayer

MESSAGE_TYPE = 0x7E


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
        if type == "hex_sep":
            hex_value = f"{value:0{width}X}"
            define_result = " ".join(
                f"0x{hex_value[i:i+2]}" for i in range(0, len(hex_value), 2)
            )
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
            byte_val_type = field.get("value_type", "hex_sep")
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

    def handle(self, client: SocketClient, args) -> str:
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


class PingHandler(Handler):
    class Ping(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x00, 0x00, []

    def add_parser(self, parent_parser) -> None:
        parent_parser.add_parser(
            "ping", help="Verify the management interface is alive and responsive"
        )

    def handle(self, client: SocketClient, args) -> str:
        print("Ping")
        result = self.Ping(client).execute()
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class GetMsgTypeHandler(Handler):
    class GetMsgType(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x00, 0x01, []

    RESULT_FIELD = [
        {
            "position": [0, -1],
            "name": "Supported NVIDIA Message Types",
            "byte_def": None,
            "bit_field": None,
        }
    ]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "get_msg_type", help="Get Supported NVIDIA Message Types"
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


class GetRotStateInfoHandler(Handler):
    class QueryFwCompId(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x06, 0x07, []

    class GetRotStateInfo(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            data = args.get("data", [])
            return 0x06, 0x01, data

    @staticmethod
    def generate_result_field(response_data: list[int]) -> list[dict]:
        result_field = []

        tag_dict = {
            1: "Redundancy Policy Persistent",
            2: "Active Firmware Slot",
            3: "Active Key Set",
            4: "Write Protect State",
            5: "Firmware Slot Count",
            6: "Firmware Slot Id",
            7: "Firmware Version String",
            8: "Version Compare Stamp",
            9: "Build Type",
            10: "Signing Type",
            11: "Firmware State",
            12: "Security Version Number",
            13: "Minimum Security Version Number",
            14: "Signing Key Index",
            15: "Inband Update Policy Persistent",
            16: "Boot Status Code",
            17: "Inband Update Policy Current",
            18: "Redundancy Policy Current",
            19: "ApSkuId",
            20: "Global Failover Policy",
        }

        name_dict = {
            1: "0 for manual , 1 for automatic, 0xFF for Not Applicable",
            2: "Indicate which firware slot is currently active",
            3: "RoT-defined identifier for key set provisioned in HW or fuse",
            4: "0 for disable , 1 for enable",
            5: "Firmware slot count",
            6: "Firmware slot Id",
            7: "Firmware version string",
            8: "Version compare stamp",
            9: "0 for development , 1 for release",
            10: "0 for debug , 1 for production, 2 for external , 3 for DOT",
            11: "0 for unknown , 1 for activated , 2 for pending activation , 3 for staged , 4 for write in progress , 5 for inactive , 6 for failed authentication, 7 for pending image copy, 8 for image copy in progress, 9 for failed image copy",
            12: "svn of firmware image",
            13: "min svn stored in EFUSE",
            14: "Index of key used to sign firmware image",
            15: "0 for disable , 1 for enable, 0xFF for Not Applicable",
            16: "Boot Status Code",
            17: "0 for disable , 1 for enable, 0xFF for Not Applicable",
            18: "0 for manual , 1 for automatic, 0xFF for Not Applicable",
            19: "ApSkuId",
            20: "0 for no , 1 for automatic, 0xFF for Not Applicable",
        }

        telemetry_count = int.from_bytes(response_data[:2], byteorder="little")
        offset = 2
        for i in range(telemetry_count):
            tag = response_data[offset]

            # Tag (1 byte)
            result_field.append(
                {
                    "position": [offset],
                    "name": f"------------ Tag : {tag_dict[tag]}-----------",
                    "byte_def": None,
                    "bit_field": None,
                }
            )
            offset += 1
            length = 2 ** ((response_data[offset] >> 1) & 0x07)
            # v : 1 bit, length : 3 bit, reserved : 4 bit (1 byte)
            result_field.append(
                {
                    "position": [offset],
                    "name": f"tag is {'valid' if (response_data[offset]) & 0x01 else 'invalid'} and length is {2 ** ((response_data[offset] >> 1) & 0x07)}",
                    "byte_def": None,
                    "bit_field": None,
                }
            )
            offset += 1

            # Data (2 ^ length bytes)
            result_field.append(
                {
                    "position": [offset, offset + length - 1],
                    "name": name_dict[tag],
                    "byte_def": None,
                    "bit_field": None,
                }
            )

            offset += length

        return result_field

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "get_rot_state_info", help=HANDLER_OUTPUT_DICT["get_rot_state_info"]
        )
        parser.add_argument(
            "data",
            nargs="*",
            help="Command payload in Hex. If not using -seq, please input comp id.",
        )
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )
        parser.add_argument(
            "--sequence",
            "-seq",
            action="store_true",
            default=False,
            help="Run get_rot_state_info in sequence (Including query_fw_component_id)",
        )
        parser.add_argument(
            "--component_index",
            "-cidx",
            type=int,
            default=0,
            help="Index of the component to query (0-based). Must be less than the component count of query_fw_component_id response.",
        )

    def handle(self, client: SocketClient, args) -> str:
        # Run query_fw_component_id
        if args.sequence:
            # Run query_fw_component_id to get comp_id
            print("Running: " + HANDLER_OUTPUT_DICT["query_fw_component_id"])
            query_fw_component_id_resp = self.QueryFwCompId(client).execute()
            comp_count = query_fw_component_id_resp[0]

            if args.component_index >= comp_count:
                raise ValueError(
                    f"Invalid component_index( input component_index: {args.component_index} comp_count: {comp_count})"
                )

            # resp : [cnt, 0th comp_id(5 bytes), 1th comp_id(5 bytes), ... , (cnt)th comp_id(5 bytes)]
            comp_id_start = 1 + args.component_index * 5
            comp_id_end = comp_id_start + 5
            comp_id = query_fw_component_id_resp[comp_id_start:comp_id_end]
            print(
                f"Getting Component Firmware Id: {ByteFormatter.bytes_to_str(comp_id)}"
            )
        else:
            # args.data should contain 5 bytes, including
            # comp_id (5 bytes)
            comp_id = [int(x, 0) for x in args.data]

        print("Running: " + HANDLER_OUTPUT_DICT[args.cmd])
        print(f"Using Command Payload: {ByteFormatter.bytes_to_str(comp_id)}")

        result = self.GetRotStateInfo(client).execute(data=comp_id)

        result_str = MctpCmd.to_hex_str(result)
        if args.format:
            result_str += Formatter.format_result(
                result, self.generate_result_field(result)
            )
        return result_str


class IrreversibleConfigHandler(Handler):
    class IrreversibleConfig(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            data = args.get("data", [])
            return 0x06, 0x02, data

    @staticmethod
    def generate_result_field(
        response_data: list[int], command_byte: int
    ) -> list[dict]:
        result_field = []

        if command_byte == 0x00:
            if response_data[0] == 0x01:
                result_field.append(
                    {
                        "position": [0],
                        "name": "Irreversible config : enable",
                        "byte_def": None,
                        "bit_field": None,
                    }
                )
            elif response_data[0] == 0x00:
                result_field.append(
                    {
                        "position": [0],
                        "name": "Irreversible config : disable",
                        "byte_def": None,
                        "bit_field": None,
                    }
                )
            else:
                result_field.append(
                    {
                        "position": [0],
                        "name": "Irreversible config : Unrecognized Config",
                        "byte_def": None,
                        "bit_field": None,
                    }
                )
        elif command_byte == 0x01:
            return result_field
        elif command_byte == 0x02:
            result_field.append(
                {
                    "position": [0, 7],
                    "name": "Nonce (8 bytes)",
                    "byte_def": None,
                    "bit_field": None,
                }
            )
        else:
            result_field.append(
                {
                    "position": [0],
                    "name": "Unknown Command Byte",
                    "byte_def": None,
                    "bit_field": None,
                }
            )

        return result_field

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "ctrl_irreversible_cfg", help=HANDLER_OUTPUT_DICT["ctrl_irreversible_cfg"]
        )
        parser.add_argument(
            "data", nargs="+", help="Command payload in Hex. Please input request type."
        )
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )

    def handle(self, client: SocketClient, args) -> str:
        print(HANDLER_OUTPUT_DICT[args.cmd])
        print(
            f"Command Payload: {ByteFormatter.bytes_to_str(bytearray(int(x, 0) for x in args.data))}"
        )

        result = self.IrreversibleConfig(client).execute(
            data=[int(x, 0) for x in args.data]
        )
        result_str = MctpCmd.to_hex_str(result)
        if args.format:
            result_str += Formatter.format_result(
                result, self.generate_result_field(result, int(args.data[0], 0))
            )
        return result_str


class QueryFwAuthKeyHandler(Handler):
    class QueryFwCompId(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x06, 0x07, []

    class QueryFwAuthKey(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            data = args.get("data", [])
            return 0x06, 0x03, data

    @staticmethod
    def generate_result_field(response_data: list[int]) -> list[dict]:
        result_field = []

        name_dict = {
            0: "Active Component Key Index",
            1: "Pending Component Key Index",
            2: "Permission Bitmap Length",
            3: "Active Component Key Permission Bitmap",
            4: "Pending Component Key Permission Bitmap",
            5: "Active EFUSE Key Permission Bitmap",
            6: "Pending EFUSE Key Permission Bitmap",
        }

        position_dict = {0: [0, 1], 1: [2, 3], 2: [4]}

        bitmap_length = response_data[4]
        offset = 5

        for idx, name in name_dict.items():
            if idx > 2:
                result_field.append(
                    {
                        "position": [offset, offset + bitmap_length - 1],
                        "name": name,
                        "byte_def": None,
                        "bit_field": None,
                    }
                )
                offset += bitmap_length
            else:
                result_field.append(
                    {
                        "position": position_dict[idx],
                        "name": name,
                        "byte_def": None,
                        "bit_field": None,
                    }
                )

        return result_field

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "query_fw_auth_key", help=HANDLER_OUTPUT_DICT["query_fw_auth_key"]
        )
        parser.add_argument(
            "data",
            nargs="*",
            help="Command payload in Hex. If not using -seq, please input comp id.",
        )
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )
        parser.add_argument(
            "--sequence",
            "-seq",
            action="store_true",
            default=False,
            help="Run query_fw_auth_key in sequence (Including query_fw_component_id)",
        )
        parser.add_argument(
            "--component_index",
            "-cidx",
            type=int,
            default=0,
            help="Index of the component to query (0-based). Must be less than the component count of query_fw_component_id response.",
        )

    def handle(self, client: SocketClient, args) -> str:
        # Run query_fw_component_id
        if args.sequence:
            # Run query_fw_component_id to get comp_id
            print("Running: " + HANDLER_OUTPUT_DICT["query_fw_component_id"])
            query_fw_component_id_resp = self.QueryFwCompId(client).execute()
            comp_count = query_fw_component_id_resp[0]

            if args.component_index >= comp_count:
                raise ValueError(
                    f"Invalid component_index( input component_index: {args.component_index} comp_count: {comp_count})"
                )

            # resp : [cnt, 0th comp_id(5 bytes), 1th comp_id(5 bytes), ... , (cnt)th comp_id(5 bytes)]
            comp_id_start = 1 + args.component_index * 5
            comp_id_end = comp_id_start + 5
            comp_id = query_fw_component_id_resp[comp_id_start:comp_id_end]
            print(
                f"Getting Component Firmware Id: {ByteFormatter.bytes_to_str(comp_id)}"
            )
        else:
            # args.data should contain 5 bytes, including
            # comp_id (5 bytes)
            comp_id = [int(x, 0) for x in args.data]

        print("Running: " + HANDLER_OUTPUT_DICT[args.cmd])
        print(f"Using Command Payload: {ByteFormatter.bytes_to_str(comp_id)}")

        result = self.QueryFwAuthKey(client).execute(data=comp_id)

        result_str = MctpCmd.to_hex_str(result)
        if args.format:
            result_str += Formatter.format_result(
                result, self.generate_result_field(result)
            )

        return result_str


class UpdateAuthKeyHandler(Handler):
    class QueryFwCompId(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x06, 0x07, []

    class IrreversibleConfig(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x06, 0x02, [0x02]

    class UpdateAuthKey(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            data = args.get("data", [])
            return 0x06, 0x04, data

    @staticmethod
    def generate_result_field(response_data: list[int]) -> list[dict]:
        result_field = []
        if response_data[0] == 0x01:
            result_field.append(
                {
                    "position": [0, 3],
                    "name": "Update Method (Update Auth Key Success)",
                    "byte_def": None,
                    "bit_field": None,
                }
            )
        else:
            result_field.append(
                {
                    "position": [0, 3],
                    "name": "Update Method (Update Auth Key Failed)",
                    "byte_def": None,
                    "bit_field": None,
                }
            )

        return result_field

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "update_auth_key_permissions",
            help=HANDLER_OUTPUT_DICT["update_auth_key_permissions"],
        )
        parser.add_argument(
            "data",
            nargs="+",
            help="Command payload in Hex. If not using -seq, please input request type (1 byte), comp_id (5 bytes), nonce (8 bytes), Bitmap Length (1 byte), Bitmap (1 or 4 bytes). If using -seq, please input request type (1 byte), Bitmap Length (1 byte), Bitmap (1 or 4 bytes).",
        )
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )
        parser.add_argument(
            "--sequence",
            "-seq",
            action="store_true",
            default=False,
            help="Run update_auth_key_permissions in sequence (Including query_fw_component_id & enable irreversible)",
        )
        parser.add_argument(
            "--component_index",
            "-cidx",
            type=int,
            default=0,
            help="Index of the component to query (0-based). Must be less than the component count of query_fw_component_id response.",
        )

    def handle(self, client: SocketClient, args) -> str:
        payload_data = []
        # Run query_fw_component_id & enable irreversible
        if args.sequence:
            # Part 1 of request data - request type (1 byte)
            # Get request type from args.data for update_auth_key_permissions (1 byte)
            payload_data = [int(args.data[0], 0)] if args.data else []

            # Part 2 of request data - comp_id (5 bytes)
            # Run query_fw_component_id to get comp_id
            print("Running: " + HANDLER_OUTPUT_DICT["query_fw_component_id"])
            query_fw_component_id_resp = self.QueryFwCompId(client).execute()
            comp_count = query_fw_component_id_resp[0]

            if args.component_index >= comp_count:
                raise ValueError(
                    f"Invalid component_index( input component_index: {args.component_index} comp_count: {comp_count})"
                )

            # resp : [cnt, 0th comp_id(5 bytes), 1th comp_id(5 bytes), ... , (cnt)th comp_id(5 bytes)]
            comp_id_start = 1 + args.component_index * 5
            comp_id_end = comp_id_start + 5
            comp_id = query_fw_component_id_resp[comp_id_start:comp_id_end]
            print(
                f"Getting Component Firmware Id: {ByteFormatter.bytes_to_str(comp_id)}"
            )
            payload_data.extend(comp_id)

            # Part 3 of request data - nonce (8 bytes)
            # Run enable irreversible to enable irreversible and get nonce bytes
            print("Running: Enable Irreversible Configuration")
            nonce = self.IrreversibleConfig(client).execute()[-8:]
            print(f"Getting Nonce: {ByteFormatter.bytes_to_str(nonce)}")
            payload_data.extend(nonce)

            # Part 4 of request data - Bitmap Length (1 byte) & Bitmap (1 or 4 bytes)
            # Check if args.data has enough length to get bitmap_length and bitmap
            if len(args.data) >= 2:
                bitmap_length = int(args.data[1], 0)
                payload_data.extend([bitmap_length])
                if bitmap_length == 1:
                    if len(args.data) >= 3:
                        payload_data.extend([int(args.data[2], 0)])
                elif bitmap_length == 4:
                    if len(args.data) >= 6:
                        payload_data.extend([int(x, 0) for x in args.data[2:6]])
        else:
            # args.data should contain 16 bytes or 19 bytes, including
            # request type (1 byte), comp_id (5 bytes), nonce (8 bytes), Bitmap Length (1 byte), Bitmap (1 or 4 bytes)
            payload_data = [int(x, 0) for x in args.data]

        print("Running: " + HANDLER_OUTPUT_DICT[args.cmd])
        print(f"Using Command Payload: {ByteFormatter.bytes_to_str(payload_data)}")

        result = self.UpdateAuthKey(client).execute(data=payload_data)

        result_str = MctpCmd.to_hex_str(result)
        if args.format:
            result_str += Formatter.format_result(
                result, self.generate_result_field(result)
            )
        return result_str


class QueryFwSvnHandler(Handler):
    class QueryFwCompId(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x06, 0x07, []

    class QueryFwSvn(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            data = args.get("data", [])
            return 0x06, 0x05, data

    @staticmethod
    def generate_result_field(response_data: list[int]) -> list[dict]:
        result_field = []

        name_dict = {
            0: "Active Component Security Firmware Number",
            1: "Pending Component Security Firmware Number",
            2: "Minimum Security Firmware Number",
            3: "Pending Minimum Security Version Number",
        }

        position_dict = {0: [0, 1], 1: [2, 3], 2: [4, 5], 3: [6, 7]}

        for idx, name in name_dict.items():
            result_field.append(
                {
                    "position": position_dict[idx],
                    "name": name,
                    "byte_def": None,
                    "bit_field": None,
                }
            )

        return result_field

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "query_fw_svn", help=HANDLER_OUTPUT_DICT["query_fw_svn"]
        )
        parser.add_argument(
            "data",
            nargs="*",
            help="Command payload in Hex. If not using -seq, please input comp id.",
        )
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )
        parser.add_argument(
            "--sequence",
            "-seq",
            action="store_true",
            default=False,
            help="Run query_fw_svn in sequence (Including query_fw_component_id)",
        )
        parser.add_argument(
            "--component_index",
            "-cidx",
            type=int,
            default=0,
            help="Index of the component to query (0-based). Must be less than the component count of query_fw_component_id response.",
        )

    def handle(self, client: SocketClient, args) -> str:
        # Run query_fw_component_id
        if args.sequence:
            # Run query_fw_component_id to get comp_id
            print("Running: " + HANDLER_OUTPUT_DICT["query_fw_component_id"])
            query_fw_component_id_resp = self.QueryFwCompId(client).execute()
            comp_count = query_fw_component_id_resp[0]

            if args.component_index >= comp_count:
                raise ValueError(
                    f"Invalid component_index( input component_index: {args.component_index} comp_count: {comp_count})"
                )

            # resp : [cnt, 0th comp_id(5 bytes), 1th comp_id(5 bytes), ... , (cnt)th comp_id(5 bytes)]
            comp_id_start = 1 + args.component_index * 5
            comp_id_end = comp_id_start + 5
            comp_id = query_fw_component_id_resp[comp_id_start:comp_id_end]
            print(
                f"Getting Component Firmware Id: {ByteFormatter.bytes_to_str(comp_id)}"
            )
        else:
            # args.data should contain 5 bytes, including
            # comp_id (5 bytes)
            comp_id = [int(x, 0) for x in args.data]

        print("Running: " + HANDLER_OUTPUT_DICT[args.cmd])
        print(f"Using Command Payload: {ByteFormatter.bytes_to_str(comp_id)}")

        result = self.QueryFwSvn(client).execute(data=comp_id)
        result_str = MctpCmd.to_hex_str(result)
        if args.format:
            result_str += Formatter.format_result(
                result, self.generate_result_field(result)
            )
        return result_str


class UpdateMinSvnHandler(Handler):
    class QueryFwCompId(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x06, 0x07, []

    class IrreversibleConfig(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x06, 0x02, [0x02]

    class UpdateMinSvn(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            data = args.get("data", [])
            return 0x06, 0x06, data

    @staticmethod
    def generate_result_field(response_data: list[int]) -> list[dict]:
        result_field = []
        if response_data[0] == 0x01:
            result_field.append(
                {
                    "position": [0, 3],
                    "name": "Update Method (Update Minimum Svn Success)",
                    "byte_def": None,
                    "bit_field": None,
                }
            )
        else:
            result_field.append(
                {
                    "position": [0, 3],
                    "name": "Update Method (Update Minimum Svn Failed)",
                    "byte_def": None,
                    "bit_field": None,
                }
            )

        return result_field

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "update_min_svn", help=HANDLER_OUTPUT_DICT["update_min_svn"]
        )
        parser.add_argument(
            "data",
            nargs="+",
            help="Command payload in Hex. If not using -seq, please input request type (1 byte), comp_id (5 bytes), nonce (8 bytes), request min_svn (2 bytes). If using -seq, please input request type (1 byte), request min_svn (2 bytes).",
        )
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )
        parser.add_argument(
            "--sequence",
            "-seq",
            action="store_true",
            default=False,
            help="Run update_min_svn in sequence (Including query_fw_component_id & enable irreversible)",
        )
        parser.add_argument(
            "--component_index",
            "-cidx",
            type=int,
            default=0,
            help="Index of the component to query (0-based). Must be less than the component count of query_fw_component_id response.",
        )

    def handle(self, client: SocketClient, args) -> str:
        payload_data = []
        # Run query_fw_component_id & enable irreversible
        if args.sequence:
            # Part 1 of request data - request type (1 byte)
            # Add request type from args.data for update_min_svn (1 byte)
            payload_data = [int(args.data[0], 0)] if args.data else []

            # Part 2 of request data - comp_id (5 bytes)
            # Run query_fw_component_id to get comp_id
            print("Running: " + HANDLER_OUTPUT_DICT["query_fw_component_id"])
            query_fw_component_id_resp = self.QueryFwCompId(client).execute()
            comp_count = query_fw_component_id_resp[0]

            if args.component_index >= comp_count:
                raise ValueError(
                    f"Invalid component_index( input component_index: {args.component_index} comp_count: {comp_count})"
                )

            # resp : [cnt, 0th comp_id(5 bytes), 1th comp_id(5 bytes), ... , (cnt)th comp_id(5 bytes)]
            comp_id_start = 1 + args.component_index * 5
            comp_id_end = comp_id_start + 5
            comp_id = query_fw_component_id_resp[comp_id_start:comp_id_end]
            print(
                f"Getting Component Firmware Id: {ByteFormatter.bytes_to_str(comp_id)}"
            )
            payload_data.extend(comp_id)

            # Part 3 of request data - nonce (8 bytes)
            # Run enable irreversible to enable irreversible and get nonce bytes
            print("Running: Enable Irreversible Configuration")
            nonce = self.IrreversibleConfig(client).execute()[-8:]
            print(f"Getting Nonce: {ByteFormatter.bytes_to_str(nonce)}")
            payload_data.extend(nonce)

            # Part 4 of request data - request svn (2 bytes)
            # Add request min_svn from args.data
            if len(args.data) >= 3:
                payload_data.extend([int(x, 0) for x in args.data[1:3]])
        else:
            # args.data should contain 16 bytes, including
            # request type (1 byte), comp_id (5 bytes), nonce (8 bytes), request min_svn (2 bytes)
            payload_data = [int(x, 0) for x in args.data]

        print("Running: " + HANDLER_OUTPUT_DICT[args.cmd])
        print(f"Using Command Payload: {ByteFormatter.bytes_to_str(payload_data)}")

        result = self.UpdateMinSvn(client).execute(data=payload_data)
        result_str = MctpCmd.to_hex_str(result)
        if args.format:
            result_str += Formatter.format_result(
                result, self.generate_result_field(result)
            )
        return result_str


class QueryFwCompIdHandler(Handler):
    class QueryFwCompId(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            data = args.get("data", [])
            return 0x06, 0x07, data

    @staticmethod
    def generate_result_field(response_data: list[int]) -> list[dict]:
        result_field = []

        # First field: Number of valid components
        result_field.append(
            {
                "position": [0],
                "name": "Number of valid component identities (5 bytes for each)",
                "byte_def": None,
                "bit_field": None,
            }
        )

        num_components = response_data[0]

        for i in range(num_components):
            start_pos = 1 + (i * 5)
            end_pos = start_pos + 4
            result_field.append(
                {
                    "position": [start_pos, end_pos],
                    "name": f"{i+1}st component: Component Classification (2 bytes), Component Identifier (2 bytes), Component Classification Index (1 byte)",
                    "byte_def": None,
                    "bit_field": None,
                }
            )

        return result_field

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "query_fw_component_id", help=HANDLER_OUTPUT_DICT["query_fw_component_id"]
        )
        parser.add_argument(
            "data", nargs="*", help="Command payload in Hex. Not needed."
        )
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )

    def handle(self, client: SocketClient, args) -> str:
        print(HANDLER_OUTPUT_DICT[args.cmd])
        print(
            f"Command Payload: {ByteFormatter.bytes_to_str(bytearray(int(x, 0) for x in args.data))}"
        )

        result = self.QueryFwCompId(client).execute()
        result_str = MctpCmd.to_hex_str(result)
        if args.format:
            result_str += Formatter.format_result(
                result, self.generate_result_field(result)
            )
        return result_str


class QueryImageCopyProgressHandler(Handler):
    class QueryImageCopyProgress(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            # 0x00 for Query Background Copy Progress
            # Ignore data
            return 0x06, 0x09, [0x00]

    @staticmethod
    def generate_result_field(response_data: list[int]) -> list[dict]:
        result_field = []
        result_field.append(
            {
                "position": [0],
                "name": "status",
                "byte_def": {
                    0: "Image copy not triggered",
                    1: "In progress",
                    2: "Complete",
                    3: "Undefined failure",
                    4: "No valid image",
                    5: "Destination write protected",
                    6: "Fail flash access",
                    7: "Failed verify",
                },
                "bit_field": None,
            }
        )
        result_field.append(
            {
                "position": [1],
                "name": "Background Copy Progress (0-100%)",
                "byte_def": None,
                "bit_field": None,
            }
        )
        return result_field

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "query_image_copy_progress",
            help=HANDLER_OUTPUT_DICT["query_image_copy_progress"],
        )
        parser.add_argument(
            "data", nargs="*", help="Command payload in Hex. Not needed."
        )
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )

    def handle(self, client: SocketClient, args) -> str:
        print(HANDLER_OUTPUT_DICT[args.cmd])
        print(f"Command Payload: {ByteFormatter.bytes_to_str(bytearray(0x00))}")

        result = self.QueryImageCopyProgress(client).execute()
        result_str = MctpCmd.to_hex_str(result)
        if args.format:
            result_str += Formatter.format_result(
                result, self.generate_result_field(result)
            )
        return result_str


class InitImageCopyHandler(Handler):
    class QueryFwCompId(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x06, 0x07, []

    class InitImageCopy(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            data = args.get("data", [])
            # 0x01 for Init Image Copy
            return 0x06, 0x09, [0x01] + data

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "init_image_copy", help=HANDLER_OUTPUT_DICT["init_image_copy"]
        )
        parser.add_argument(
            "data",
            nargs="*",
            help="Command payload in Hex. If not using -seq, please input count & comp id.",
        )
        parser.add_argument(
            "--sequence",
            "-seq",
            action="store_true",
            default=False,
            help="Run init_image_copy in sequence (Including query_fw_component_id)",
        )

    def handle(self, client: SocketClient, args) -> str:
        # Run query_fw_component_id
        if args.sequence:
            # Run query_fw_component_id to get comp_id
            print("Running: " + HANDLER_OUTPUT_DICT["query_fw_component_id"])
            comp_info = self.QueryFwCompId(client).execute()
            # resp : [cnt, 0th comp_id(5 bytes), 1th comp_id(5 bytes), ... , (cnt)th comp_id(5 bytes)]
            print(
                f"Getting Component Firmware Info: {ByteFormatter.bytes_to_str(comp_info)}"
            )
        else:
            # comp_info (contain count and comp_id)
            comp_info = [int(x, 0) for x in args.data]

        print("Running: " + HANDLER_OUTPUT_DICT[args.cmd])
        print(f"Using Command Payload: {ByteFormatter.bytes_to_str(comp_info)}")

        result = self.InitImageCopy(client).execute(data=comp_info)
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type5SetErrorInjectionModeHandler(Handler):
    class Type5SetErrorInjectionMode(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x05, 0x03, args["data"]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "type5_set_error_injection_mode",
            help="Type5: Set Error Injection Mode <0=Disable | 1=Enable>",
        )
        parser.add_argument("data", nargs="+", help="00|01 00=Disable or 01=Enable")

    def handle(self, client: SocketClient, args) -> str:
        print(
            f'Type5SetErrorInjectionMode: {" ".join([f"{int(x, 16):02X}" for x in args.data])}'
        )
        result = self.Type5SetErrorInjectionMode(client).execute(
            data=[int(x, 0) for x in args.data]
        )
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type5GetErrorInjectionModeHandler(Handler):
    class Type5GetErrorInjectionMode(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x05, 0x04, []

    def add_parser(self, parent_parser) -> None:
        parent_parser.add_parser(
            "type5_get_error_injection_mode", help="Type5: Get Error Injection Mode"
        )

    def handle(self, client: SocketClient, args) -> str:
        print("Type5GetErrorInjectionMode")
        result = self.Type5GetErrorInjectionMode(client).execute()
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type5GetSupportedErrorTypesHandler(Handler):
    class GetSupportedErrorTypes(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x05, 0x05, []

    def add_parser(self, parent_parser) -> None:
        parent_parser.add_parser(
            "type5_get_supported_error_types", help="Type5: Get Supported Error Types"
        )

    def handle(self, client: SocketClient, args) -> str:
        print("GetSupportedErrorTypes")
        result = self.GetSupportedErrorTypes(client).execute()
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type5GetCurrentErrorTypesHandler(Handler):
    class GetCurrentErrorTypes(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x05, 0x07, []

    def add_parser(self, parent_parser) -> None:
        parent_parser.add_parser(
            "type5_get_current_error_types", help="Type5: Get Current Error Types"
        )

    def handle(self, client: SocketClient, args) -> str:
        print("GetCurrentErrorTypes")
        result = self.GetCurrentErrorTypes(client).execute()
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type5SetCurrentErrorTypesHandler(Handler):
    class SetCurrentErrorTypes(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            if len(args["data"]) < 8:
                print("at least 8 bytes of data are required")
                raise MctpException("at least 8 bytes of data are required")
            return 0x05, 0x06, args["data"]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "type5_set_current_error_types",
            help="Type5: Set Current Error Types <bitmap> (at least 8 bytes)",
        )
        parser.add_argument(
            "data", nargs="+", help="at least 8 bytes separated by space"
        )

    def handle(self, client: SocketClient, args) -> str:
        print(
            f'Type5SetCurrentErrorTypes: {" ".join([f"{int(x, 16):02X}" for x in args.data])}'
        )
        result = self.SetCurrentErrorTypes(client).execute(
            data=[int(x, 0) for x in args.data]
        )
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type5GetErrorInjectionPayloadHandler(Handler):
    HELP_MSG = " Get Error Injection Payload  <error-id> <error-type>. Both 'error-id' and 'error-type' will be expanded to 16 bits LSB"

    class GetErrorInjectionPayload(MctpNsmCmdV2):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            # Backward compatible when only 'Device Error' 0x04 with (payload 0x01 or 0x02) was supported.
            if len(args["data"]) != 1 and len(args["data"]) != 2:
                raise MctpException(Type5GetErrorInjectionPayloadHandler.HELP_MSG)
            payload = []
            payload.extend(args["data"][0].to_bytes(2, byteorder="little"))
            if len(args["data"]) == 2:
                payload.extend(args["data"][1].to_bytes(2, byteorder="little"))
            else:
                # only Error-Id was passed, consider Error-Type as zero (16bits)
                payload.extend(int(0).to_bytes(2, byteorder="little"))
            return 0x05, 0x0A, payload

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "type5_get_error_injection_payload",
            help=f"Type5: {self.HELP_MSG}",
        )
        parser.add_argument("data", nargs="+", help=f"{self.HELP_MSG}")

    def handle(self, client: SocketClient, args) -> str:
        print(
            f'GetErrorInjectionPayload: {" ".join([f"{int(x, 16):02X}" for x in args.data])}'
        )
        result = self.GetErrorInjectionPayload(client).execute(
            data=[int(x, 0) for x in args.data]
        )
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type5SetErrorInjectionPayloadHandler(Handler):
    HELP_MSG = """Set/Submit Error Injection Payload Syntax:
                             1. Two parameters: <error-id> <payload> -> both parameters will be expanded to 32bits LSB
                             2. Three parameters: <error-id> <error-type> <payload> -> 'error-id' and 'error-type' will be expanded to 16bits LSB, 'payload' expanded to 32bits LSB
                             3. Four, five and six parameters: two first parameters will be expanded to 16bits LSB, others just copied
                             4. More than six parameters, no expansion is performed, all parameters will be just copied"""

    class SetErrorInjectionPayload(MctpNsmCmdV2):
        # data[0]=error-id, error-type=00, data[1]=payload -> extended to 32 bits
        MINIMAL_PARAMETERS = 2
        # data[0]=error-id, data[1]=error-type, data[2]=payload -> extended to 32 bits
        NUMBER_OF_PARAMETERS = 3
        # 6 or more parameters do not perform any expansion
        MAXIMUM_EXPANSION_LENGTH = 6

        def _req(self, **args) -> tuple[int, int, list[int]]:
            # Backward compatible when only 'Device Error' 0x04 with (payload 0x01 or 0x02) was supported.
            if len(args["data"]) < self.MINIMAL_PARAMETERS:
                raise MctpException(Type5SetErrorInjectionPayloadHandler.HELP_MSG)

            injection_extended_32_bitmap_list = [0x00, 0x00, 0x00, 0x00]  # offset

            # only 2 parameters: Error-Id=32bits (Error-Type is set to 0) + payload=32bits
            if len(args["data"]) == self.MINIMAL_PARAMETERS:
                injection_extended_32_bitmap_list.extend(
                    args["data"][0].to_bytes(4, byteorder="little")
                )
                injection_extended_32_bitmap_list.extend(
                    args["data"][1].to_bytes(4, byteorder="little")
                )
                return 0x05, 0x0B, injection_extended_32_bitmap_list

            # will be zero for parameters > self.MAXIMUM_EXPANSION_LENGTH
            start_copy_offset = 0

            # expand first and second parameters when number of parameters = 3,4,5,6
            if len(args["data"]) <= self.MAXIMUM_EXPANSION_LENGTH:
                # error-id/gpio-spoofing-counter little endian 16 bits
                injection_extended_32_bitmap_list.extend(
                    args["data"][0].to_bytes(2, byteorder="little")
                )
                # error-type  little endian 16 bits
                injection_extended_32_bitmap_list.extend(
                    args["data"][1].to_bytes(2, byteorder="little")
                )
                # when number of parameters = 3 expand the payload and return
                if len(args["data"]) == self.NUMBER_OF_PARAMETERS:
                    injection_extended_32_bitmap_list.extend(
                        args["data"][2].to_bytes(4, byteorder="little")
                    )
                    return 0x05, 0x0B, injection_extended_32_bitmap_list

                # set new offset to copy parameters when number of parameters = 4,5,6
                start_copy_offset = 2

            # just append payload starting at parameters[start_copy_offset]
            for payload_index in range(start_copy_offset, len(args["data"])):
                injection_extended_32_bitmap_list.append(args["data"][payload_index])

            return 0x05, 0x0B, injection_extended_32_bitmap_list

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "type5_set_error_injection_payload", help=f"Type5: {self.HELP_MSG}"
        )
        parser.add_argument(
            "data",
            nargs="+",
            help=f"{self.HELP_MSG})",
        )

    def handle(self, client: SocketClient, args) -> str:
        print(
            f'SetErrorInjectionPayload: {" ".join([f"{int(x, 16):02X}" for x in args.data])}'
        )
        result = self.SetErrorInjectionPayload(client).execute(
            data=[int(x, 0) for x in args.data]
        )
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type5ActivateErrorInjectionPayloadHandler(Handler):
    HELP_MSG = "Activate Error Injection Payload  <error-id> <error-type>. Both 'error-id' and 'error-type' will be expanded to 16 bits LSB"

    class ActivateErrorInjectionPayload(MctpNsmCmdV2):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            # Backward compatible when only 'Device Error' 0x04 with (payload 0x01 or 0x02) was supported.
            if args and len(args["data"]) > 2:
                raise MctpException(Type5ActivateErrorInjectionPayloadHandler.HELP_MSG)
            payload = []
            if args and len(args["data"]) > 0:
                payload.extend(args["data"][0].to_bytes(2, byteorder="little"))
                if len(args["data"]) == 1:
                    payload.extend(int(0).to_bytes(2, byteorder="little"))
                else:
                    payload.extend(args["data"][1].to_bytes(2, byteorder="little"))
            return 0x05, 0x0C, payload

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "type5_activate_error_injection_payload",
            help=f"Type5: {self.HELP_MSG}",
        )
        # parameter is optional,
        # Backward compatible when only 'Device Error' 0x04 with (payload 0x01 or 0x02) was supported.
        parser.add_argument(
            "data",
            nargs="*",
            help=f"{self.HELP_MSG}",
        )

    def handle(self, client: SocketClient, args) -> str:
        if args.data:
            print(
                f'ActivateErrorInjectionPayload: {" ".join([f"{int(x, 16):02X}" for x in args.data])}'
            )
            result = self.ActivateErrorInjectionPayload(client).execute(
                data=[int(x, 0) for x in args.data]
            )
        else:
            print("ActivateErrorInjectionPayload: ")
            result = self.ActivateErrorInjectionPayload(client).execute()
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type5SetDeviceModeSettingHandler(Handler):
    def generate_uint32_t_req(dmscode: int):
        def _uint32_t_req(data: int) -> list[int]:
            payload = []
            payload.extend(dmscode.to_bytes(2, byteorder="little"))
            payload.extend((0).to_bytes(2, byteorder="little"))
            payload.extend(data.to_bytes(4, byteorder="little"))
            return payload

        return _uint32_t_req

    def generate_uint8_t_req(dmscode: int):
        def _uint8_t_req(data: int) -> list[int]:
            payload = []
            payload.extend(dmscode.to_bytes(2, byteorder="little"))
            payload.extend((0).to_bytes(2, byteorder="little"))
            payload.extend(data.to_bytes(1, byteorder="little"))
            return payload

        return _uint8_t_req

    device_mode_setting_dict = {
        "l1_power_mode": generate_uint32_t_req(0x00),
        "nvlink_port_clock": generate_uint32_t_req(0x01),
        "nvlink_asym_flow_timers": generate_uint32_t_req(0x02),
        "max_ac_power_ramp_rate": generate_uint32_t_req(0x07),
        "soc_power_smooth_enable": generate_uint8_t_req(0x08),
        "soc_power_smooth_preset": generate_uint8_t_req(0x09),
        "soc_power_brake_enabled": generate_uint8_t_req(0x0A),
        "soc_therm_brake_enabled": generate_uint8_t_req(0x12),
    }
    DMS_NAMES = f"{', '.join(device_mode_setting_dict.keys())}"
    USAGE_MSG = "SetDeviceModeSetting <device-mode-setting> <value>"

    class SetDeviceModeSetting(MctpNsmCmdV2):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            if (
                args["data"][0].strip()
                not in Type5SetDeviceModeSettingHandler.device_mode_setting_dict
            ):
                raise MctpException(
                    f"device-mode-setting should be one of {Type5SetDeviceModeSettingHandler.DMS_NAMES}"
                )
            payload = Type5SetDeviceModeSettingHandler.device_mode_setting_dict[
                args["data"][0].strip()
            ](args["data"][1])
            return 0x05, 0x82, payload

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "type5_set_device_mode_setting",
            help=f"Type5: {self.USAGE_MSG}",
        )
        # parameter is optional,
        # Backward compatible when only 'Device Error' 0x04 with (payload 0x01 or 0x02) was supported.
        parser.add_argument(
            "device_mode_setting",
            help=f"One of {Type5SetDeviceModeSettingHandler.DMS_NAMES}",
        )
        parser.add_argument("setting_value", help=f"Type depends on setting")

    def handle(self, client: SocketClient, args) -> str:
        print(f"SetDeviceModeSetting: {args.device_mode_setting}")
        result = self.SetDeviceModeSetting(client).execute(
            data=[args.device_mode_setting, int(args.setting_value, 0)]
        )
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type5GetDeviceModeSettingHandler(Handler):
    device_mode_setting_dict = {
        "l1_power_mode": 0,
        "nvlink_port_clock": 1,
        "nvlink_asym_flow_timers": 2,
        "max_ac_power_ramp_rate": 7,
        "soc_power_smooth_enable": 8,
        "soc_power_smooth_preset": 9,
        "soc_power_brake_enabled": 10,
        "soc_therm_brake_enabled": 18,
    }
    DMS_NAMES = f"{', '.join(device_mode_setting_dict.keys())}"
    USAGE_MSG = "GetDeviceModeSetting <device-mode-setting>"

    class GetDeviceModeSetting(MctpNsmCmdV2):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            if (
                args["data"].strip()
                not in Type5GetDeviceModeSettingHandler.device_mode_setting_dict
            ):
                raise MctpException(
                    f"device-mode-setting should be one of {Type5GetDeviceModeSettingHandler.DMS_NAMES}"
                )
            dmscode = Type5GetDeviceModeSettingHandler.device_mode_setting_dict[
                args["data"].strip()
            ]
            payload = []
            payload.extend(dmscode.to_bytes(2, byteorder="little"))
            payload.extend((0).to_bytes(2, byteorder="little"))
            return 0x05, 0x83, payload

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "type5_get_device_mode_setting",
            help=f"Type5: {self.USAGE_MSG}",
        )
        # parameter is optional,
        # Backward compatible when only 'Device Error' 0x04 with (payload 0x01 or 0x02) was supported.
        parser.add_argument(
            "device_mode_setting",
            help=f"One of {Type5GetDeviceModeSettingHandler.DMS_NAMES}",
        )

    def handle(self, client: SocketClient, args) -> str:
        print(f"GetDeviceModeSetting: {args.device_mode_setting}")
        result = self.GetDeviceModeSetting(client).execute(
            data=args.device_mode_setting
        )
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type0GetMsgSupCmdCodesHandler(Handler):
    class GetMsgSupCmdCodesHandler(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            if len(args["data"]) != 1:
                print("A single message type is required")
                raise MctpException("A single message type is required")
            return 0x00, 0x02, args["data"]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "get_cmd_codes",
            help="Type0: Get Supported Command Codes for a such message type",
        )
        parser.add_argument("data", nargs="+", help="messageType")

    def handle(self, client: SocketClient, args) -> str:
        print(
            f'GetMsgSupCmdCodesHandler: {" ".join([f"{int(x, 16):02X}" for x in args.data])}'
        )
        result = self.GetMsgSupCmdCodesHandler(client).execute(
            data=[int(x, 0) for x in args.data]
        )
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type0GetMsgSupEventsHandler(Handler):
    class GetMsgSupEventsHandler(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            if len(args["data"]) != 1:
                print("A single event source is required")
                exit(1)
            return 0x00, 0x03, args["data"]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "get_supp_event_sources",
            help="Type0: Get Supported Event sources for a such message type",
        )
        parser.add_argument("data", nargs="+", help="event source")

    def handle(self, client: SocketClient, args) -> str:
        print(
            f'GetMsgSupEventsHandler: {" ".join([f"{int(x, 16):02X}" for x in args.data])}'
        )
        result = self.GetMsgSupEventsHandler(client).execute(
            data=[int(x, 0) for x in args.data]
        )
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type0GetMsgCurrEventsHandler(Handler):
    class GetMsgCurrEventsHandler(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            if len(args["data"]) != 1:
                print("A single event source is required")
                exit(1)
            return 0x00, 0x04, args["data"]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "get_curr_event_sources",
            help="Type0: Get Current Event sources for a such message type",
        )
        parser.add_argument("data", nargs="+", help="event source")

    def handle(self, client: SocketClient, args) -> str:
        print(
            f'GetMsgCurrEventsHandler: {" ".join([f"{int(x, 16):02X}" for x in args.data])}'
        )
        result = self.GetMsgCurrEventsHandler(client).execute(
            data=[int(x, 0) for x in args.data]
        )
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type0SetMsgCurrEventsHandler(Handler):
    class SetMsgCurrEventsHandler(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            if len(args["data"]) < 9:
                print("A event source plus events to enable are required")
                exit(1)
            return 0x00, 0x05, args["data"]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "set_curr_event_sources",
            help="Type0: Set Current Event sources for a such message type",
        )
        parser.add_argument(
            "data", nargs="+", help="event source in plus events to enable"
        )

    def handle(self, client: SocketClient, args) -> str:
        print(
            f'SetMsgCurrEventsHandler: {" ".join([f"{int(x, 16):02X}" for x in args.data])}'
        )
        result = self.SetMsgCurrEventsHandler(client).execute(
            data=[int(x, 0) for x in args.data]
        )
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type0ReadGpioHandler(Handler):
    class ReadGpio(MctpNsmCmdV2):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            if len(args["data"]) != 2:
                print(
                    "Two parameters required: 'offset' and 'length' (both can be hexa or decimal)"
                )
                exit(1)

            # Convert offset and length to 2 bytes each (little-endian)
            offset = int(args["data"][0], 0)
            length = int(args["data"][1], 0)

            # Convert each value to 2 bytes in little-endian format
            offset_bytes = [offset & 0xFF, (offset >> 8) & 0xFF]
            length_bytes = [length & 0xFF, (length >> 8) & 0xFF]

            # Combine the bytes in the correct order
            data = offset_bytes + length_bytes

            return 0x00, 0x0F, data  # 0x0F is the GET_GPIO command code

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "read_gpio", help="Type0: Read GPIO values <offset> <length>"
        )
        parser.add_argument(
            "data",
            nargs="+",
            help="offset and length in decimal (e.g. 0 1 to read 1 byte at offset 0) or hexa using '0x'  (e.g. 0x0 1 to read 1 byte at offset 0)",
        )

    def handle(self, client: SocketClient, args) -> str:
        print(f"ReadGpio: offset={args.data[0]} length={args.data[1]}")
        result = self.ReadGpio(client).execute(data=args.data)
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type0WriteGpioHandler(Handler):
    class WriteGpio(MctpNsmCmdV2):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            if len(args["data"]) < 3:  # At least offset, length and 1 GPIO value
                print("Required parameters: offset length gpio_values[...]")
                exit(1)

            # Convert offset and length to 2 bytes each (little-endian)
            offset = int(args["data"][0], 0)
            length = int(args["data"][1], 0)
            gpio_values = [int(x, 0) for x in args["data"][2:]]

            # Calculate required bytes to cover the requested bit length
            required_bytes = (length + 7) // 8  # Ceiling division by 8

            if len(gpio_values) < required_bytes:
                print(
                    f"GPIO values provided ({len(gpio_values)} bytes) is not enough to cover {length} bits (need at least {required_bytes} bytes)"
                )
                exit(1)

            # Convert each value to 2 bytes in little-endian format
            offset_bytes = [offset & 0xFF, (offset >> 8) & 0xFF]
            length_bytes = [length & 0xFF, (length >> 8) & 0xFF]

            # Combine all bytes: 2-byte offset + 2-byte length + gpio values
            data = offset_bytes + length_bytes + gpio_values

            return 0x00, 0x10, data  # 0x10 is SET_GPIO command code

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "write_gpio",
            help="Type0: Write GPIO values <offset> <length> <gpio_values...>",
        )
        parser.add_argument(
            "data",
            nargs="+",
            help="offset length(decimal) gpio_values(hex) (e.g. 0 2 FF 00 to write 2 bytes at offset 0)",
        )

    def handle(self, client: SocketClient, args) -> str:
        print(
            f'WriteGpio: offset={args.data[0]} length={args.data[1]} values=[{" ".join(args.data[2:])}]'
        )
        result = self.WriteGpio(client).execute(data=args.data)
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type4GetDeviceResetStatisticsHandler(Handler):
    class GetDeviceResetStatisticsHandler(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x04, 0x00, args["data"]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "type4_get_device_reset_statistics",
            help="Type4: Get type4_get_device_reset_statistics",
        )

    def handle(self, client: SocketClient, args) -> str:
        ## default segment
        result_str = ""
        result = self.GetDeviceResetStatisticsHandler(client).execute(data=[])
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type4GetDeviceDiagnosticsHandler(Handler):
    class GetDeviceDiagnostics(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x04, 0x40, args["data"]

    def add_parser(self, parent_parser) -> None:
        parent_parser.add_parser(
            "type4_get_device_diagnostics",
            help="Type4: Get Device type4_get_device_diagnostics - no parameters",
        )

    def handle(self, client: SocketClient, args) -> str:
        ## default segment
        segment_data = "0"
        segment_value = int(next(iter(segment_data)), 16)
        result_str = ""
        while segment_value != 0xFF:
            print(
                f'GetDeviceDiagnostics: {" ".join([f"{int(x, 16):02X}" for x in segment_data])}'
            )
            result = self.GetDeviceDiagnostics(client).execute(
                data=[int(x, 0) for x in segment_data]
            )
            result_str = MctpCmd.to_hex_str(result)
            segment_data = {result_str[12:14]}
            segment_value = int(next(iter(segment_data)), 16)
            # there is a print output where handle() is called, it will print last segment
            if segment_value != 0xFF:
                print(result_str)
        # only the output from last segment is returned
        return result_str


class Type3GetTemperatureReadingHandler(Handler):
    class GetTemperatureReading(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            if len(args["data"]) != 1:
                print("A single sensor id is required")
                raise MctpException("A single sensor id is required")
            return 0x03, 0x00, args["data"]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "type3_get_temperature_reading",
            help="Type3: Get Temperature Reading <sensor-id>",
        )
        parser.add_argument("data", nargs="+", help="sensor-id")

    def handle(self, client: SocketClient, args) -> str:
        print(
            f'GetTemperatureReading: {" ".join([f"{int(x, 16):02X}" for x in args.data])}'
        )
        result = self.GetTemperatureReading(client).execute(
            data=[int(x, 0) for x in args.data]
        )
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type3GetCurrentPowerDrawHandler(Handler):
    class GetCurrentPowerDraw(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            if len(args["data"]) != 1:
                print("A single sensor id is required")
                raise MctpException("A single sensor id is required")
            return 0x03, 0x03, args["data"]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "type3_get_current_power_draw",
            help="Type3: Get Current Power Draw <sensor-id>",
        )
        parser.add_argument("data", nargs="+", help="sensor-id")

    def handle(self, client: SocketClient, args) -> str:
        print(
            f'GetCurrentPowerDraw: {" ".join([f"{int(x, 16):02X}" for x in args.data])}'
        )
        result = self.GetCurrentPowerDraw(client).execute(
            data=[int(x, 0) for x in args.data]
        )
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type3GetInventoryInformationHandler(Handler):
    class GetInventoryInformation(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            if len(args["data"]) != 1:
                print("One parameter required: property identifier in decimal")
                exit(1)

            # Convert property identifier from decimal string to integer
            property_id = int(args["data"][0], 0)

            return (
                0x03,
                0x0C,
                [property_id],
            )  # 0x03 is Type3, 0x0C is GET_INVENTORY_INFORMATION command code

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "get_inventory_info", help="Type3: Get Inventory Information <property-id>"
        )
        parser.add_argument(
            "data",
            nargs="+",
            help="property identifier in decimal (3: SKU ID, 10: UUID) or in hexa (0x3: SKU ID, 0xA: UUID)",
        )

    def handle(self, client: SocketClient, args) -> str:
        print(f"GetInventoryInformation: property_id={args.data[0]}")
        result = self.GetInventoryInformation(client).execute(data=args.data)
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type3SetLeakDetectionThresholdsHandler(Handler):
    HELP_MSG = """Set Leak DetectionThresholds <number-of-sensors number-of-thresholds sensor_data_01 [, sensor_data_02...]> -
                           All values are 16 bits little endian.
                           Sensor Data layout: U8 sensorId, U8 reserved, U16 thresholds[N]"""

    class SetLeakDetectionThresholds(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            if len(args["data"]) < 8:
                raise MctpException(Type3SetLeakDetectionThresholdsHandler.HELP_MSG)
            return 0x03, 0x16, args["data"]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "type3_set_leak_detection_thresholds", help=f"Type3: {self.HELP_MSG}"
        )
        parser.add_argument(
            "data",
            nargs="+",
            help=f"{self.HELP_MSG})",
        )

    def handle(self, client: SocketClient, args) -> str:
        print(
            f'SetLeakDetectionThresholds: {" ".join([f"{int(x, 16):02X}" for x in args.data])}'
        )
        result = self.SetLeakDetectionThresholds(client).execute(
            data=[int(x, 0) for x in args.data]
        )
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type3GetLeakDetectionInfoHandler(Handler):
    HELP_MSG = "Get Leak Detection Info - no parameters"

    class GetLeakDetectionInfo(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x03, 0x17, []

    def add_parser(self, parent_parser) -> None:
        parent_parser.add_parser(
            "type3_get_leak_detection_info", help=f"Type3: {self.HELP_MSG}"
        )

    def handle(self, client: SocketClient, args) -> str:
        print("GetLeakDetectionInfo:")
        result = self.GetLeakDetectionInfo(client).execute()
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type3SetThermalParameterHandler(Handler):
    HELP_MSG = """Set Thermal Parameter <sensor-id> <threshold> - values are 8 bits"""

    class SetThermalParameter(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            if len(args["data"]) != 2:
                raise MctpException(Type3SetThermalParameterHandler.HELP_MSG)
            return 0x03, 0x01, args["data"]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "type3_set_thermal_parameter", help=f"Type3: {self.HELP_MSG}"
        )
        parser.add_argument(
            "data",
            nargs="+",
            help=f"{self.HELP_MSG})",
        )

    def handle(self, client: SocketClient, args) -> str:
        print(
            f'SetThermalParameter: {" ".join([f"{int(x, 16):02X}" for x in args.data])}'
        )
        result = self.SetThermalParameter(client).execute(
            data=[int(x, 0) for x in args.data]
        )
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type3GetThermalParameterHandler(Handler):
    HELP_MSG = "Get Thermal Parameter <sensor-id> - 8 bits value"

    class GetThermalParameter(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            if len(args["data"]) != 1:
                raise MctpException(Type3GetThermalParameterHandler.HELP_MSG)
            return 0x03, 0x02, args["data"]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "type3_get_thermal_parameter", help=f"Type3: {self.HELP_MSG}"
        )
        parser.add_argument(
            "data",
            nargs="+",
            help=f"{self.HELP_MSG})",
        )

    def handle(self, client: SocketClient, args) -> str:
        print(
            f'GetThermalParameterHandler: {" ".join([f"{int(x, 16):02X}" for x in args.data])}'
        )
        result = self.GetThermalParameter(client).execute(
            data=[int(x, 0) for x in args.data]
        )
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type3GetVoltageHandler(Handler):
    HELP_MSG = "Get Voltage <sensor-id> - 8 bits value"

    class GetVoltage(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            if len(args["data"]) != 1:
                raise MctpException(Type3GetVoltageHandler.HELP_MSG)
            return 0x03, 0x0F, args["data"]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "type3_get_voltage", help=f"Type3: {self.HELP_MSG}"
        )
        parser.add_argument(
            "data",
            nargs="+",
            help=f"{self.HELP_MSG})",
        )

    def handle(self, client: SocketClient, args) -> str:
        print(f'GetVoltage: {" ".join([f"{int(x, 16):02X}" for x in args.data])}')
        result = self.GetVoltage(client).execute(data=[int(x, 0) for x in args.data])
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type4GetDeviceHscAlertHandler(Handler):
    HELP_MSG = "Get Device Hsc Alert <hsc-or-hscc-id> - 8 bits value"

    class GetDeviceHscAlert(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            if len(args["data"]) != 1:
                raise MctpException(Type4GetDeviceHscAlertHandler.HELP_MSG)
            return 0x04, 0x64, args["data"]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "type4_get_device_hsc_alert", help=f"Type4: {self.HELP_MSG}"
        )
        parser.add_argument(
            "data",
            nargs="+",
            help=f"{self.HELP_MSG})",
        )

    def handle(self, client: SocketClient, args) -> str:
        print(
            f'GetDeviceHscAlert: {" ".join([f"{int(x, 16):02X}" for x in args.data])}'
        )
        result = self.GetDeviceHscAlert(client).execute(
            data=[int(x, 0) for x in args.data]
        )
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type4ClearHscFaultsHandler(Handler):
    HELP_MSG = "Clear Hsc Faults <hsc-or-hscc-id> - 8 bits value"

    class ClearHscFaults(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            if len(args["data"]) != 1:
                raise MctpException(Type4ClearHscFaultsHandler.HELP_MSG)
            return 0x04, 0x6D, args["data"]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "type4_clear_hsc_faults", help=f"Type4: {self.HELP_MSG}"
        )
        parser.add_argument(
            "data",
            nargs="+",
            help=f"{self.HELP_MSG})",
        )

    def handle(self, client: SocketClient, args) -> str:
        print(f'ClearHscFaults: {" ".join([f"{int(x, 16):02X}" for x in args.data])}')
        result = self.ClearHscFaults(client).execute(
            data=[int(x, 0) for x in args.data]
        )
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type4GetBaseboardPowerCpldRegtblHandler(Handler):
    HELP_MSG = "Get baseboard power sequencing CPLD RegTbl - no parameters"

    class GetBaseboardPowerCpldRegtbl(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x04, 0x6E, []

    def add_parser(self, parent_parser) -> None:
        parent_parser.add_parser(
            "type_4_get_baseboard_pwr_seq_cpld_regtbl",
            help=f"Type4: {self.HELP_MSG}",
        )

    def handle(self, client: SocketClient, args) -> str:
        ## default segment
        segment_data = "0"
        segment_value = int(next(iter(segment_data)), 16)
        result_str = ""
        while segment_value != 0xFF:
            print(
                f'GetBaseboardPowerCpldRegtbl: {" ".join([f"{int(x, 16):02X}" for x in segment_data])}'
            )
            result = self.GetBaseboardPowerCpldRegtbl(client).execute(
                data=[int(x, 0) for x in segment_data]
            )
            result_str = MctpCmd.to_hex_str(result)
            segment_data = {result_str[12:14]}
            segment_value = int(next(iter(segment_data)), 16)
            # there is a print output where handle() is called, it will print last segment
            if segment_value != 0xFF:
                print(result_str)
        # only the output from last segment is returned
        return result_str


class Type4BridgeAndPortRecovery(Handler):
    HELP_MSG = "Bridge and Port Recovery <level> <target> - all values are 8 bits"

    class BridgeAndPortRecovery(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            if len(args["data"]) != 2:
                raise MctpException(Type4BridgeAndPortRecovery.HELP_MSG)
            return 0x04, 0x70, args["data"]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "type4_bridge_and_port_recovery", help=f"Type4: {self.HELP_MSG}"
        )
        parser.add_argument(
            "data",
            nargs="+",
            help=f"{self.HELP_MSG})",
        )

    def handle(self, client: SocketClient, args) -> str:
        print(
            f'BridgeAndPortRecovery: {" ".join([f"{int(x, 16):02X}" for x in args.data])}'
        )
        result = self.BridgeAndPortRecovery(client).execute(
            data=[int(x, 0) for x in args.data]
        )
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type5GetSmaBaseboardSettingsHandler(Handler):
    HELP_MSG = "Get SMA Baseboard settings <device-index> - 8 bits value"

    class GetSmaBaseboardSettings(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            if len(args["data"]) != 1:
                raise MctpException(Type5GetSmaBaseboardSettingsHandler.HELP_MSG)
            return 0x05, 0x64, args["data"]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "type5_get_sma_baseboard_settings", help=f"Type5: {self.HELP_MSG}"
        )
        parser.add_argument(
            "data",
            nargs="+",
            help=f"{self.HELP_MSG})",
        )

    def handle(self, client: SocketClient, args) -> str:
        print(
            f'GetSmaBaseboardSettings: {" ".join([f"{int(x, 16):02X}" for x in args.data])}'
        )
        result = self.GetSmaBaseboardSettings(client).execute(
            data=[int(x, 0) for x in args.data]
        )
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type0SetEventSubscriptionHandler(Handler):
    HELP_MSG = "Set Event Subscription <event-configuration> <receiver-eid>"

    class Type0SetEventSubscription(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            if len(args["data"]) != 1 and len(args["data"]) != 2:
                raise MctpException(Type0SetEventSubscriptionHandler.HELP_MSG)
            return 0x00, 0x06, args["data"]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "set_event_subscription",
            help=f"Type0: {self.HELP_MSG}",
        )
        parser.add_argument("data", nargs="+", help=f"{self.HELP_MSG}")

    def handle(self, client: SocketClient, args) -> str:
        print(
            f'Type0SetEventSubscription: {" ".join([f"{int(x, 16):02X}" for x in args.data])}'
        )
        result = self.Type0SetEventSubscription(client).execute(
            data=[int(x, 0) for x in args.data]
        )
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type0GetEventSubscriptionHandler(Handler):
    class Type0GetEventSubscription(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x00, 0x07, args["data"]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "get_event_subscription",
            help="Type0: Get Event Subscription - no parameters",
        )

    def handle(self, client: SocketClient, args) -> str:
        result = self.Type0GetEventSubscription(client).execute(data=[])
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type4TokenHandlerBase(Handler):
    """Base class for Type4 Debug Token handlers with shared chunk header logic."""

    @staticmethod
    def _build_chunk_header(offset: int, length: int, remaining: int) -> list[int]:
        """Build NSM V2 chunk header (12 bytes).

        Args:
            offset: Current chunk offset in the complete data (4 bytes, little-endian)
            length: Current chunk data length (4 bytes, little-endian)
            remaining: Remaining data after this chunk (4 bytes, little-endian)

        Returns:
            List of 12 bytes representing the chunk header
        """
        chunk_header = []
        # Offset (4 bytes, little-endian)
        chunk_header.extend(
            [
                (offset >> 0) & 0xFF,
                (offset >> 8) & 0xFF,
                (offset >> 16) & 0xFF,
                (offset >> 24) & 0xFF,
            ]
        )
        # Length (4 bytes, little-endian)
        chunk_header.extend(
            [
                (length >> 0) & 0xFF,
                (length >> 8) & 0xFF,
                (length >> 16) & 0xFF,
                (length >> 24) & 0xFF,
            ]
        )
        # Remaining (4 bytes, little-endian)
        chunk_header.extend(
            [
                (remaining >> 0) & 0xFF,
                (remaining >> 8) & 0xFF,
                (remaining >> 16) & 0xFF,
                (remaining >> 24) & 0xFF,
            ]
        )
        return chunk_header


class Type4InstallTokenHandler(Type4TokenHandlerBase):
    class InstallTokenV1(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            data = args.get("data", [])
            return 0x04, 0x01, data

    class InstallTokenV2(MctpNsmCmdV2):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            data = args.get("data", [])
            return 0x04, 0x01, data

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "type4_install_token", help="Type4: Install Debug Token"
        )
        parser.add_argument("token_file", help="Debug token file path")
        parser.add_argument(
            "--nsm-version",
            "-v",
            type=int,
            choices=[1, 2],
            default=2,
            help="NSM protocol version (1 or 2, default: 2)",
        )

    def handle(self, client: SocketClient, args) -> str:
        nsm_version = getattr(args, "nsm_version", 2)
        return self._install_token(client, args.token_file, nsm_version)

    def _install_token(
        self, client: SocketClient, token_file: str, nsm_version: int = 2
    ) -> str:
        """Install debug token using NSM TLV architecture.

        Args:
            client: MCTP client connection
            token_file: Path to debug token file
            nsm_version: NSM protocol version (1 or 2)
        """
        import os
        import time

        # Read debug token file
        try:
            # Validate file path to prevent directory traversal
            token_file = os.path.abspath(token_file)
            if not os.path.isfile(token_file):
                raise FileNotFoundError(
                    f"Error: Debug token file '{token_file}' not found"
                )
            with open(token_file, "rb") as file:
                token_data = file.read()
        except FileNotFoundError:
            raise FileNotFoundError(
                f"Error: Debug token file '{token_file}' not found"
            ) from None

        token_bytes = list(token_data)
        original_token_size = len(token_bytes)

        print(f"NVIDIA NSM : Debug Token Install - Message Type 0x4, Command Code 0x1")
        print(f"NSM Version: V{nsm_version}")
        print(f"Token file: {token_file}")
        print(f"Original token file size: {original_token_size} bytes")

        # Parse and display debug token info
        self._parse_debug_token_info(token_bytes)

        # Check if file has preceding header that should be skipped
        # Look for "TLV1" signature to determine where to start
        tlv_signature = [0x54, 0x4C, 0x56, 0x31]  # "TLV1"

        start_offset = 0
        signature_found = False
        for i in range(len(token_bytes) - 3):
            if token_bytes[i : i + 4] == tlv_signature:
                start_offset = i
                signature_found = True
                break

        if signature_found and start_offset > 0:
            header_hex = " ".join(f"{b:02X}" for b in token_bytes[:start_offset])
            print(f"Found TLV1 signature at offset {start_offset}")
            print(f"Skipping {start_offset} bytes file header: {header_hex}")
        elif signature_found:
            print("TLV1 signature found at beginning of file (no file header to skip)")
        else:
            print("TLV1 signature not found; using entire file as TLV data")

        # Extract token data starting from TLV signature
        token_install_data = token_bytes[start_offset:]
        token_size = len(token_install_data)

        # Show first few bytes to confirm
        first_bytes = " ".join(f"{b:02X}" for b in token_install_data[:16])
        print(
            f"Token data size to install: {token_size} bytes (from offset {start_offset})"
        )
        print(f"First 16 bytes to install: {first_bytes}...")

        # Prepare data based on NSM version
        # Both V1 and V2 use chunk protocol for install operation
        # Add chunk header before token data
        # For single complete transmission: offset=0, length=token_size, remaining=0
        chunk_header = self._build_chunk_header(
            offset=0, length=token_size, remaining=0
        )
        data_to_send = chunk_header + token_install_data

        print(f"NSM V{nsm_version}: Adding chunk header (12 bytes)")
        chunk_header_hex = " ".join(f"{b:02X}" for b in chunk_header)
        print(f"Chunk header: {chunk_header_hex}")
        print(f"  - Offset: 0x{0:08X} (start of token)")
        print(f"  - Length: 0x{token_size:08X} ({token_size} bytes)")
        print(f"  - Remaining: 0x{0:08X} (complete token in one chunk)")
        print(
            f"Total data to send: {len(data_to_send)} bytes (12 bytes header + {token_size} bytes token)"
        )

        # Send complete token - let MCTP layer handle fragmentation
        print(
            f"Sending complete token ({len(data_to_send)} bytes) - MCTP will handle fragmentation"
        )

        try:
            print(f"[DEBUG] Sending complete NSM V{nsm_version} packet...")
            # Use the appropriate command class based on NSM version
            if nsm_version == 2:
                result = self.InstallTokenV2(client).execute(data=data_to_send)
            else:
                result = self.InstallTokenV1(client).execute(data=data_to_send)
            print(f"[DEBUG] Token sent successfully")

            # Parse the response for install token
            self._parse_install_token_response(result)

        except Exception as e:
            print(f"[ERROR] Failed to send token: {e}")
            raise

        print("Debug token installation completed.")
        return "Token installation completed"

    def _parse_debug_token_info(self, token_bytes: list[int]) -> None:
        """Parse and display debug token information using TLV format."""
        # Skip first 16 bytes + 32 bytes Token main structure/Fixed Header = 48 bytes total
        SKIP_BYTES = 48

        if len(token_bytes) < SKIP_BYTES:
            print("Warning: Token too small to parse TLV structure")
            return

        print("Debug Token Info:")
        print(f"Token size: {len(token_bytes)} bytes")
        print(
            f"Skipping first {SKIP_BYTES} bytes (16 bytes + 32 bytes Token main structure/Fixed Header)"
        )

        # Start parsing TLV data after skipping header
        tlv_data = token_bytes[SKIP_BYTES:]

        if len(tlv_data) < 3:
            print("Warning: No TLV data available")
            return

        self._parse_debug_token_tlv_data(tlv_data)

    def _parse_debug_token_tlv_data(self, data: list[int]) -> None:
        """Parse TLV data from debug token."""
        print("Debug Token TLV Data:")
        print(f"TLV data length: {len(data)} bytes")

        # Show first 32 bytes for debugging
        if len(data) >= 32:
            first_bytes = " ".join(f"{b:02x}" for b in data[:32])
            print(f"First 32 bytes: {first_bytes}")

        # TLV type definitions from the specification
        TLV_TYPE_NAMES = {
            0x0001: "DeviceType",
            0x0002: "ChallengeNonce",
            0x0003: "DeviceSerialNumber",
            0x0004: "DeviceSerialNumberArray",
            0x0005: "FirmwareVersion",
            0x0006: "AgentVersion",
            0x0007: "LifecycleState",
            0x0008: "TokenIdentifier",
            0x0009: "TokenType",
            0x000A: "TokenConfig",
            0x000B: "NvidiaSignature",
            0x000C: "OemSignature",
            0x000D: "InstallStatus",
            0x000E: "ProcessingStatus",
            0x000F: "SkuInformation",
            0x0010: "NvidiaRatchet",
            0x0011: "OemRatchet",
            0x0012: "ValidityCounter",
            0x0013: "CertificateChain",
            0x0014: "MeasurementTranscript",
            0x0015: "DeviceId",
            0x0016: "TokenTypeSubtypeList",
            0x0017: "Payload",
            0x0018: "LegacyToken",
        }

        # Token type definitions for 0x0009
        TOKEN_TYPE_ENUM = {
            0x0000: "UNDEFINED",
            0x0001: "FLASH_DEBUG_FW",
            0x0002: "VERBOSE_LOGGING",
            0x0004: "WPDISABLE_TOKEN",
            0x0008: "RESERVED",
        }

        index = 0
        tlv_count = 0

        while index < len(data) - 3:
            # Parse TLV header: Type (2 bytes little-endian) + Length (2 bytes little-endian) + Value
            if index + 4 > len(data):
                break

            tlv_type = (data[index + 1] << 8) | data[index]  # Little-endian 16-bit type
            tlv_length = (data[index + 3] << 8) | data[
                index + 2
            ]  # Little-endian 16-bit length

            print(
                f"  [DEBUG] Index {index}: Type bytes: {data[index]:02x} {data[index+1]:02x} -> Type: 0x{tlv_type:04X}, Length bytes: {data[index+2]:02x} {data[index+3]:02x} -> Length: {tlv_length}"
            )

            index += 4  # Skip type (2 bytes) + length (2 bytes)

            if index + tlv_length > len(data):
                print(
                    f"  Warning: TLV length {tlv_length} exceeds remaining data ({len(data) - index} bytes)"
                )
                break

            tlv_value = data[index : index + tlv_length]
            tlv_name = TLV_TYPE_NAMES.get(tlv_type, f"Unknown (0x{tlv_type:04X})")

            # Parse specific TLV types
            if tlv_type == 0x0001:  # DeviceType
                if tlv_length >= 1:
                    device_type = tlv_value[0]
                    device_names = {
                        1: "ERoT",
                        2: "GPU",
                        3: "NVSwitch",
                        4: "CX7",
                        5: "MCU",
                        6: "NIC",
                        7: "SOC",
                        8: "Arcus",
                        9: "Eth switch",
                    }
                    device_name = device_names.get(
                        device_type, f"Unknown ({device_type})"
                    )
                    print(
                        f"  TLV {tlv_count + 1}: {tlv_name} (0x{tlv_type:04X}): {device_type} ({device_name})"
                    )

            elif tlv_type == 0x0009:  # TokenType
                if tlv_length == 4:
                    token_type = (
                        (tlv_value[3] << 24)
                        | (tlv_value[2] << 16)
                        | (tlv_value[1] << 8)
                        | tlv_value[0]
                    )
                    token_type_name = TOKEN_TYPE_ENUM.get(
                        token_type, f"Unknown (0x{token_type:08X})"
                    )
                    print(
                        f"  TLV {tlv_count + 1}: {tlv_name} (0x{tlv_type:04X}): 0x{token_type:08X} ({token_type_name})"
                    )
                else:
                    token_hex = "".join(f"{b:02x}" for b in tlv_value)
                    print(
                        f"  TLV {tlv_count + 1}: {tlv_name} (0x{tlv_type:04X}): 0x{token_hex}"
                    )

            else:
                # Other TLV types - display as hex
                value_hex = "".join(f"{b:02x}" for b in tlv_value)
                print(
                    f"  TLV {tlv_count + 1}: {tlv_name} (0x{tlv_type:04X}): 0x{value_hex}"
                )

            index += tlv_length
            tlv_count += 1

            # Safety check to avoid infinite loop
            if tlv_count > 30:
                print("  Warning: Too many TLVs, stopping parse")
                break

    def _parse_install_token_response(self, result: list[int]) -> None:
        """Parse install_token command response."""
        if not result or len(result) == 0:
            print("No response received")
            return

        # DEBUG_TOKEN_ERROR_CODES based on the specification
        DEBUG_TOKEN_ERROR_CODES = {
            0x0000: "SUCCESS",
            0x1000: "TOKEN_INTERNAL_ERROR - An unexpected internal failure occurred while processing the token request",
            0x1001: "TOKEN_INVALID_FORMAT - Token structure is invalid or malformed",
            0x1002: "TOKEN_SIGNATURE_VERIFICATION_FAILED - Token signature or authentication failed",
            0x1003: "TOKEN_INVALID_NONCE - Nonce in the token is either expired or invalid",
            0x1004: "TOKEN_INVALID_LIFECYCLE_STATE - The lifecycle state embedded in the token does not match the device's current lifecycle state",
            0x1005: "TOKEN_UNSUPPORTED_TYPE - Token type is not supported on this device",
            0x1006: "TOKEN_STORAGE_ERROR - Failed to write token to device storage",
            0x1007: "TOKEN_RATCHET_CHECK_FAILED - Token version is older than the ratchet value",
            0x1008: "TOKEN_INTERNAL_ERROR - Device internal error during token command processing",
            0x1009: "TOKEN_FEATURE_DISABLED - Debug token feature is disabled on the device",
            0x100A: "TOKEN_FEATURE_DISABLED_BY_POLICY - Debug token feature disabled due to policy restrictions",
            0x100B: "TOKEN_FW_VERSION_MISMATCH - TBD",
            0x100C: "TOKEN_INVALID_SERIAL_NUMBER - Device serial number does not match with token serial number",
            0x100D: "TOKEN_INVALID_PSID",
            0x100E: "TOKEN_ALREADY_INSTALLED - A debug token is already installed",
            0x100F: "TOKEN_NOT_INSTALLED - A debug token is not installed",
            0x1010: "RESERVED",
            0x1011: "RESERVED",
            0x1012: "RESERVED",
            0x1013: "RESERVED",
        }

        # Extract completion code (assuming it's in the standard NSM response format)
        cc_code = result[0] if len(result) > 0 else 0xFF
        reason_code = 0

        if len(result) >= 3:
            reason_code = (result[2] << 8) | result[1] if len(result) > 2 else 0

        print(f"Install Token Response:")
        print(f"  Completion Code: 0x{cc_code:02X}")

        if cc_code == 0x00:  # SUCCESS
            print("  Status: SUCCESS")
            print("  Debug Token Installation: SUCCESS")
        else:
            print(f"  Status: FAILED (Completion Code: 0x{cc_code:02X})")
            if reason_code != 0:
                error_msg = DEBUG_TOKEN_ERROR_CODES.get(
                    reason_code, f"Unknown error code 0x{reason_code:04X}"
                )
                print(f"  Error Detail: 0x{reason_code:04X} - {error_msg}")

        if len(result) > 3:
            additional_data = result[3:]
            print(f"  Additional Data: {[hex(b) for b in additional_data]}")


class Type4EraseTokenHandler(Type4TokenHandlerBase):
    class EraseTokenV1(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            data = args.get("data", [])
            return 0x04, 0x02, data

    class EraseTokenV2(MctpNsmCmdV2):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            data = args.get("data", [])
            return 0x04, 0x02, data

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "type4_erase_token", help="Type4: Erase Debug Token"
        )
        parser.add_argument(
            "token_type",
            nargs="?",
            default="all",
            help="Token type to erase: 'all', 'all_ratchet', or numeric value (default: all)",
        )
        parser.add_argument(
            "--nsm-version",
            "-v",
            type=int,
            choices=[1, 2],
            default=2,
            help="NSM protocol version (1 or 2, default: 2)",
        )

    def handle(self, client: SocketClient, args) -> str:
        nsm_version = getattr(args, "nsm_version", 2)
        return self._erase_token(client, args.token_type, nsm_version)

    def _erase_token(
        self, client: SocketClient, token_type_arg: str, nsm_version: int = 2
    ) -> str:
        """Erase debug token using NSM TLV architecture.

        Args:
            client: MCTP client connection
            token_type_arg: Token type to erase ('all', 'all_ratchet', or numeric value)
            nsm_version: NSM protocol version (1 or 2)
        """
        print(f"NVIDIA NSM : Debug Token Erase - Message Type 0x4, Command Code 0x2")
        print(f"NSM Version: V{nsm_version}")

        # Parse token type argument
        token_type_value = None
        operation_description = ""

        if not token_type_arg or token_type_arg == "all":
            token_type_value = 0xFFFFFFFF
            operation_description = "Erase all installed tokens"
        elif token_type_arg == "all_ratchet":
            token_type_value = 0xFFFFFFFE
            operation_description = (
                "Erase all installed tokens and increment ratchet counter"
            )
        else:
            # Try to parse as hex or decimal value
            try:
                if token_type_arg.startswith("0x"):
                    token_type_value = int(token_type_arg, 16)
                else:
                    token_type_value = int(token_type_arg)
                operation_description = f"Erase token type 0x{token_type_value:08X}"
            except ValueError:
                raise ValueError(
                    f"Error: Invalid token type '{token_type_arg}'. Use 'all', 'all_ratchet', or a numeric value"
                ) from None

        print(f"Operation: {operation_description}")
        print(f"Token Type Value: 0x{token_type_value:08X}")

        # Build request data (4 bytes, little-endian)
        request_data = [
            (token_type_value >> 0) & 0xFF,
            (token_type_value >> 8) & 0xFF,
            (token_type_value >> 16) & 0xFF,
            (token_type_value >> 24) & 0xFF,
        ]

        # Note: Unlike install, erase does NOT use chunk protocol
        # Both V1 and V2 send token_type directly without chunk header
        data_to_send = request_data

        print(f"NSM V{nsm_version}: Sending token type directly (no chunk header)")
        request_data_hex = " ".join(f"{b:02X}" for b in request_data)
        print(f"Token type data: {request_data_hex}")
        print(f"Total data to send: {len(data_to_send)} bytes (4 bytes token type)")

        print("Sending erase token command...")
        # Use the appropriate command class based on NSM version
        if nsm_version == 2:
            result = self.EraseTokenV2(client).execute(data=data_to_send)
        else:
            result = self.EraseTokenV1(client).execute(data=data_to_send)
        self._parse_erase_token_response(result)
        print("Debug token erase command completed.")
        return "Token erase completed"

    def _parse_erase_token_response(self, result: list[int]) -> None:
        """Parse erase_token command response."""
        if not result or len(result) == 0:
            print("No response received")
            return

        # Same DEBUG_TOKEN_ERROR_CODES as install_token
        DEBUG_TOKEN_ERROR_CODES = {
            0x0000: "SUCCESS",
            0x1000: "TOKEN_INTERNAL_ERROR - An unexpected internal failure occurred while processing the token request",
            0x1001: "TOKEN_INVALID_FORMAT - Token structure is invalid or malformed",
            0x1002: "TOKEN_SIGNATURE_VERIFICATION_FAILED - Token signature or authentication failed",
            0x1003: "TOKEN_INVALID_NONCE - Nonce in the token is either expired or invalid",
            0x1004: "TOKEN_INVALID_LIFECYCLE_STATE - The lifecycle state embedded in the token does not match the device's current lifecycle state",
            0x1005: "TOKEN_UNSUPPORTED_TYPE - Token type is not supported on this device",
            0x1006: "TOKEN_STORAGE_ERROR - Failed to write token to device storage",
            0x1007: "TOKEN_RATCHET_CHECK_FAILED - Token version is older than the ratchet value",
            0x1008: "TOKEN_INTERNAL_ERROR - Device internal error during token command processing",
            0x1009: "TOKEN_FEATURE_DISABLED - Debug token feature is disabled on the device",
            0x100A: "TOKEN_FEATURE_DISABLED_BY_POLICY - Debug token feature disabled due to policy restrictions",
            0x100B: "TOKEN_FW_VERSION_MISMATCH - TBD",
            0x100C: "TOKEN_INVALID_SERIAL_NUMBER - Device serial number does not match with token serial number",
            0x100D: "TOKEN_INVALID_PSID",
            0x100E: "TOKEN_ALREADY_INSTALLED - A debug token is already installed",
            0x100F: "TOKEN_NOT_INSTALLED - A debug token is not installed",
            0x1010: "RESERVED",
            0x1011: "RESERVED",
            0x1012: "RESERVED",
            0x1013: "RESERVED",
        }

        # Extract completion code
        cc_code = result[0] if len(result) > 0 else 0xFF
        reason_code = 0

        if len(result) >= 3:
            reason_code = (result[2] << 8) | result[1] if len(result) > 2 else 0

        print(f"Erase Token Response:")
        print(f"  Completion Code: 0x{cc_code:02X}")

        if cc_code == 0x00:  # SUCCESS
            print("  Status: SUCCESS")
            print("  Debug Token Erase: SUCCESS")
        else:
            print(f"  Status: FAILED (Completion Code: 0x{cc_code:02X})")
            if reason_code != 0:
                error_msg = DEBUG_TOKEN_ERROR_CODES.get(
                    reason_code, f"Unknown error code 0x{reason_code:04X}"
                )
                print(f"  Error Detail: 0x{reason_code:04X} - {error_msg}")

        if len(result) > 3:
            additional_data = result[3:]
            print(f"  Additional Data: {[hex(b) for b in additional_data]}")


class Type4QueryTokenHandler(Handler):
    # TLV type constants for query response
    TLV_INSTALL_STATUS = 0x000D
    TLV_TOKEN_LIST = 0x0016
    TLV_PROCESSING_STATUS = 0x000E
    TLV_SKU_INFORMATION = 0x000F
    TLV_DEVICE_SERIAL_NUMBER = 0x0003

    class QueryTokenV1(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x04, 0x03, []

    class QueryTokenV2(MctpNsmCmdV2):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x04, 0x03, []

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "type4_query_token", help="Type4: Query Debug Token Status"
        )
        parser.add_argument(
            "--nsm-version",
            "-v",
            type=int,
            choices=[1, 2],
            default=2,
            help="NSM protocol version (1 or 2, default: 2)",
        )

    def handle(self, client: SocketClient, args) -> str:
        nsm_version = getattr(args, "nsm_version", 2)
        return self._query_token(client, nsm_version)

    def _query_token(self, client: SocketClient, nsm_version: int = 2) -> str:
        """Query debug token installation and processing status using NSM TLV architecture.

        Args:
            client: MCTP client connection
            nsm_version: NSM protocol version (1 or 2)
        """
        print(f"NVIDIA NSM : Debug Token Query - Message Type 0x4, Command Code 0x3")
        print(f"NSM Version: V{nsm_version}")

        print("Querying token status...")
        # Use the appropriate command class based on NSM version
        if nsm_version == 2:
            result = self.QueryTokenV2(client).execute()
        else:
            result = self.QueryTokenV1(client).execute()
        self._parse_query_token_response(result)
        print("Debug token query command completed.")
        return "Token query completed"

    def _parse_query_token_response(self, result: list[int]) -> None:
        """Parse query_token command response with new TLV format."""
        if not result or len(result) == 0:
            print("No response received")
            return

        print(f"Query Token Response:")
        print(f"  Status: SUCCESS (Command completed successfully)")
        print(f"  Debug Token Query: SUCCESS")

        # The result is already the TLV data (MctpNsmCmd.execute() handles completion code)
        if len(result) >= 32:  # Minimum size for TLV header
            print(f"  TLV Response Data ({len(result)} bytes):")
            self._parse_new_token_query_tlv_data(result)
        else:
            print("  Error: Insufficient data for TLV header")
            # Display raw data for debugging
            raw_data = " ".join(f"0x{b:02X}" for b in result)
            print(f"  Raw data: {raw_data}")

    def _parse_new_token_query_tlv_data(self, data: list[int]) -> None:
        """Parse new TLV format data from query token response."""
        if len(data) < 32:  # Minimum size for TLV header
            print("    Error: Insufficient data for TLV header")
            return

        self._parse_tlv_header_info(data)
        self._parse_tlv_entries(data[32:])
        self._check_spec_compliance(data[32:])

    def _parse_tlv_header_info(self, data: list[int]) -> None:
        """Parse and display TLV header information."""
        identifier = int.from_bytes(data[0:4], byteorder="little")
        version = int.from_bytes(data[4:8], byteorder="little")
        size = int.from_bytes(data[8:12], byteorder="little")

        print("    TLV Header:")
        print(f"      Identifier: 0x{identifier:08X}")
        print(f"      Version: 0x{version:08X}")
        print(f"      Size: {size} bytes")

    def _parse_tlv_entry_by_type(
        self, tlv_type: int, tlv_value: list[int], tlv_count: int
    ) -> None:
        """Parse specific TLV entry based on its type."""
        tlv_length = len(tlv_value)

        if tlv_type == self.TLV_INSTALL_STATUS:
            self._parse_install_status_tlv(tlv_value, tlv_count)
        elif tlv_type == self.TLV_TOKEN_LIST:
            self._parse_token_list_tlv(tlv_value, tlv_count)
        elif tlv_type == self.TLV_PROCESSING_STATUS:
            self._parse_processing_status_tlv(tlv_value, tlv_count)
        elif tlv_type == self.TLV_SKU_INFORMATION:
            self._parse_sku_information_tlv(tlv_value, tlv_count)
        elif tlv_type == self.TLV_DEVICE_SERIAL_NUMBER:
            self._parse_device_serial_number_tlv(tlv_value, tlv_count)
        else:
            # Unknown TLV type
            value_hex = "".join(f"{b:02X}" for b in tlv_value)
            print(
                f"    TLV {tlv_count}: Unknown Type (0x{tlv_type:04X}): {value_hex} ({tlv_length} bytes)"
            )

    def _parse_install_status_tlv(self, tlv_value: list[int], tlv_count: int) -> None:
        """Parse Install Status TLV (0x000D)."""
        if len(tlv_value) == 1:
            install_status = tlv_value[0]
            status_str = (
                "Token is installed" if install_status == 1 else "Token not installed"
            )
            print(
                f"    TLV {tlv_count}: Install Status (0x{self.TLV_INSTALL_STATUS:04X}): {install_status} ({status_str})"
            )
        else:
            print(
                f"    TLV {tlv_count}: Install Status (0x{self.TLV_INSTALL_STATUS:04X}): Invalid length {len(tlv_value)}"
            )

    def _parse_token_list_tlv(self, tlv_value: list[int], tlv_count: int) -> None:
        """Parse Token List TLV (0x0016)."""
        tlv_length = len(tlv_value)
        if tlv_length % 8 == 0:  # Should be multiple of 8 bytes (Type|Subtype pairs)
            num_tokens = tlv_length // 8
            print(
                f"    TLV {tlv_count}: Token List (0x{self.TLV_TOKEN_LIST:04X}): {num_tokens} token(s)"
            )

            for i in range(num_tokens):
                offset = i * 8
                token_type = int.from_bytes(
                    tlv_value[offset : offset + 4], byteorder="little"
                )
                token_subtype = int.from_bytes(
                    tlv_value[offset + 4 : offset + 8], byteorder="little"
                )
                print(
                    f"      Token {i + 1}: Type=0x{token_type:08X}, Subtype=0x{token_subtype:08X}"
                )
        else:
            print(
                f"    TLV {tlv_count}: Token List (0x{self.TLV_TOKEN_LIST:04X}): Invalid length {tlv_length} (should be multiple of 8)"
            )

    def _parse_processing_status_tlv(
        self, tlv_value: list[int], tlv_count: int
    ) -> None:
        """Parse Processing Status TLV (0x000E)."""
        if len(tlv_value) == 1:
            processing_status = tlv_value[0]
            status_str = (
                "Token processed" if processing_status == 1 else "Token not processed"
            )
            print(
                f"    TLV {tlv_count}: Processing Status (0x{self.TLV_PROCESSING_STATUS:04X}): {processing_status} ({status_str})"
            )
        else:
            print(
                f"    TLV {tlv_count}: Processing Status (0x{self.TLV_PROCESSING_STATUS:04X}): Invalid length {len(tlv_value)}"
            )

    def _parse_sku_information_tlv(self, tlv_value: list[int], tlv_count: int) -> None:
        """Parse SKU Information TLV (0x000F)."""
        if len(tlv_value) == 1:
            sku_value = tlv_value[0]
            # Based on device enum: EcfwDebugMode = 0x1, EcfwProdMode = 0x2
            if sku_value == 1:
                sku_str = "Debug Mode"
            elif sku_value == 2:
                sku_str = "Production Mode"
            else:
                sku_str = f"Unknown Mode (0x{sku_value:02X})"
            print(
                f"    TLV {tlv_count}: SKU Information (0x{self.TLV_SKU_INFORMATION:04X}): {sku_value} ({sku_str}) [Device Extension]"
            )
        else:
            print(
                f"    TLV {tlv_count}: SKU Information (0x{self.TLV_SKU_INFORMATION:04X}): Invalid length {len(tlv_value)}"
            )

    def _parse_device_serial_number_tlv(
        self, tlv_value: list[int], tlv_count: int
    ) -> None:
        """Parse Device Serial Number TLV (0x0003)."""
        if len(tlv_value) == 8:
            serial_hex = "".join(f"{b:02X}" for b in tlv_value)
            print(
                f"    TLV {tlv_count}: Device Serial Number (0x{self.TLV_DEVICE_SERIAL_NUMBER:04X}): {serial_hex} [Device Extension]"
            )
        else:
            print(
                f"    TLV {tlv_count}: Device Serial Number (0x{self.TLV_DEVICE_SERIAL_NUMBER:04X}): Invalid length {len(tlv_value)}"
            )

    def _parse_tlv_entries(self, tlv_data: list[int]) -> None:
        """Parse all TLV entries from the data."""
        index = 0
        tlv_count = 0

        while index < len(tlv_data) - 3:  # Need at least 4 bytes for type+length
            if index + 4 > len(tlv_data):
                break

            # Parse TLV entry: type (2 bytes) + length (2 bytes) + value (little-endian)
            tlv_type = int.from_bytes(tlv_data[index : index + 2], byteorder="little")
            tlv_length = int.from_bytes(
                tlv_data[index + 2 : index + 4], byteorder="little"
            )
            index += 4

            if index + tlv_length > len(tlv_data):
                print(f"    Error: TLV length {tlv_length} exceeds remaining data")
                break

            tlv_value = tlv_data[index : index + tlv_length]
            tlv_count += 1

            self._parse_tlv_entry_by_type(tlv_type, tlv_value, tlv_count)

            index += tlv_length

        print(f"    Total TLVs parsed: {tlv_count}")

    def _check_spec_compliance(self, tlv_data: list[int]) -> None:
        """Check compliance with NSM specification."""
        print(f"")
        print(f"    NSM Specification Compliance Check:")
        spec_tlvs = {
            self.TLV_INSTALL_STATUS: "Install Status",
            self.TLV_TOKEN_LIST: "Token List",
            self.TLV_PROCESSING_STATUS: "Processing Status",
        }
        found_tlvs = set()

        # Scan to check which spec TLVs are present
        index = 0
        while index < len(tlv_data) - 3:
            if index + 4 > len(tlv_data):
                break
            tlv_type = int.from_bytes(tlv_data[index : index + 2], byteorder="little")
            tlv_length = int.from_bytes(
                tlv_data[index + 2 : index + 4], byteorder="little"
            )
            if tlv_type in spec_tlvs:
                found_tlvs.add(tlv_type)
            index += 4 + tlv_length

        for tlv_type, tlv_name in spec_tlvs.items():
            status = "✓ Present" if tlv_type in found_tlvs else "✗ Missing"
            print(f"      0x{tlv_type:04X} ({tlv_name}): {status}")

        compliance_rate = len(found_tlvs) / len(spec_tlvs) * 100
        print(
            f"    Compliance Rate: {compliance_rate:.0f}% ({len(found_tlvs)}/{len(spec_tlvs)} required TLVs)"
        )


class Type4QueryDeviceIdsHandler(Handler):
    class QueryDeviceIds(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x04, 0x58, []

    def add_parser(self, parent_parser) -> None:
        parent_parser.add_parser(
            "type4_query_device_ids", help="Type4: Query Device Unique Identifier"
        )

    def handle(self, client: SocketClient, args) -> str:
        return self._query_device_ids(client)

    def _query_device_ids(self, client: SocketClient) -> str:
        """Query device unique identifier using NSM architecture."""
        print(f"NVIDIA NSM : Query Device IDs - Message Type 0x4, Command Code 0x58")

        print("Querying device unique identifier...")
        result = self.QueryDeviceIds(client).execute()
        self._parse_query_device_ids_response(result)
        print("Device IDs query command completed.")
        return "Device IDs query completed"

    def _parse_query_device_ids_response(self, result: list[int]) -> None:
        """Parse query_device_ids command response."""
        if not result or len(result) == 0:
            print("No response received")
            return

        print(f"Query Device IDs Response:")
        print("  Status: SUCCESS")
        print("  Device ID Query: SUCCESS")

        # MctpNsmCmd.execute() already handled completion code verification
        # The result contains only the payload data (device IDs)

        if len(result) >= 16:  # 16 bytes device ID
            # Device unique identifier (16 bytes serial number)
            device_id_bytes = result[:16]

            # Parse as 16-byte serial number (little-endian)
            device_id = 0
            for i in range(16):
                device_id |= device_id_bytes[i] << (i * 8)

            print(f"  Device Unique Identifier (Serial Number): 0x{device_id:032X}")
            print(f"  Device ID (decimal): {device_id}")

            # Also display as hex bytes for debugging
            id_bytes = " ".join(f"{b:02X}" for b in device_id_bytes)
            print(f"  Raw bytes (16 bytes): {id_bytes}")

            # Try to interpret as ASCII string if printable
            try:
                ascii_str = "".join(
                    chr(b) if 32 <= b <= 126 else f"\\x{b:02x}" for b in device_id_bytes
                )
                print(f"  ASCII interpretation: {ascii_str}")
            except (UnicodeDecodeError, ValueError) as e:
                print(f"  ASCII interpretation failed: {e}")

        elif len(result) >= 8:  # Fallback for 8-byte format (legacy support)
            # Device unique identifier (NvU64 - 8 bytes, little-endian)
            device_id_bytes = result[:8]
            device_id = 0
            for i in range(8):
                device_id |= device_id_bytes[i] << (i * 8)

            print(f"  Device Unique Identifier (Serial Number): 0x{device_id:016X}")
            print(f"  Device ID (decimal): {device_id}")
            print(
                f"  Warning: Received 8-byte format instead of expected 16-byte format"
            )

            # Also display as hex bytes for debugging
            id_bytes = " ".join(f"{b:02X}" for b in device_id_bytes)
            print(f"  Raw bytes (8 bytes): {id_bytes}")

        else:
            print(
                f"  Warning: Expected 16 bytes for device ID, got {len(result)} bytes"
            )
            if result:
                id_bytes = " ".join(f"{b:02X}" for b in result)
                print(f"  Raw data: {id_bytes}")

                # Try to interpret as ASCII string if printable
                try:
                    ascii_str = "".join(
                        chr(b) if 32 <= b <= 126 else f"\\x{b:02x}" for b in result
                    )
                    print(f"  ASCII interpretation: {ascii_str}")
                except (UnicodeDecodeError, ValueError) as e:
                    print(f"  ASCII interpretation failed: {e}")


class Type0GetDeviceCapabilitiesV2Handler(Handler):
    class GetDeviceCapabilitiesV2(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x00, 0x11, []  # 0x11 is GET_DEVICE_CAPABILITIES_V2 command code

    def add_parser(self, parent_parser) -> None:
        parent_parser.add_parser(
            "type0_get_device_capabilities_v2",
            help="Type0: Get Device Capabilities v2 (timestamp generation, max input buffer size)",
        )

    def handle(self, client: SocketClient, args) -> str:
        return self._get_device_capabilities_v2(client)

    def _get_device_capabilities_v2(self, client: SocketClient) -> str:
        """Get device auxiliary capabilities v2."""
        print(
            "NVIDIA NSM : Get Device Capabilities v2 - Message Type 0x0, Command Code 0x11"
        )

        result = self.GetDeviceCapabilitiesV2(client).execute()
        self._parse_device_capabilities_v2_response(result)
        return "Device capabilities v2 query completed"

    def _parse_device_capabilities_v2_response(self, result: list[int]) -> None:
        """Parse Get Device Capabilities v2 command response with specific capability tags.

        Note: MctpNsmCmd.execute() returns payload-only data (completion code is already
        verified in _verify_res and stripped from the response).
        """
        if not result or len(result) == 0:
            print("No response received")
            return

        print("Get Device Capabilities v2 Response:")
        print("  Status: SUCCESS")

        if len(result) < 2:
            print("Error: Response too short for capabilities data")
            return

        # Extract capability count (bytes 0-1, little-endian)
        # Note: result is payload-only, no completion code prefix
        telemetry_count = result[0] | (result[1] << 8)
        print(f"Capability Count: {telemetry_count}")

        # Device capabilities v2 tag descriptions
        capability_descriptions = {
            0: "Timestamp Generation",
            1: "Maximum Input Buffer Size",
        }

        # Timestamp generation capability values
        timestamp_gen_values = {
            0: "Device does not support generating timestamps",
            1: "Device reports epoch-based timestamps",
            2: "Device reports monotonic timer-based timestamps",
        }

        # Start after 2-byte capability count (payload-only, no CC prefix)
        index = 2

        for i in range(telemetry_count):
            if index >= len(result):
                print(f"Error: Insufficient data for capability {i + 1}")
                break

            tag = result[index]
            index += 1

            if index >= len(result):
                print(f"Error: Missing tag attribute for capability {i + 1}")
                break

            tag_attribute = result[index]
            index += 1

            valid = tag_attribute & 0x01  # Bit 0 -> Valid
            length = (tag_attribute >> 1) & 0x07  # Bit 1, 2, 3 -> Length

            capability_description = capability_descriptions.get(
                tag, f"Unknown Capability Tag {tag}"
            )

            print(
                f"Capability {i + 1}/{telemetry_count}: Tag {tag} ({capability_description})"
            )
            print(f"  Valid: {valid}, Length: {length}")

            data_size = 2**length
            if index + data_size > len(result):
                print(f"  Error: Insufficient data for capability value")
                break

            data = result[index : index + data_size]
            index += data_size

            # Parse specific capability values
            if tag == 0:  # Timestamp Generation
                if data_size == 1:
                    timestamp_capability = data[0]
                    capability_desc = timestamp_gen_values.get(
                        timestamp_capability,
                        f"Reserved/Unknown ({timestamp_capability})",
                    )
                    print(
                        f"  Timestamp Generation: {timestamp_capability} - {capability_desc}"
                    )
                else:
                    print(
                        f"  Unexpected data size for Timestamp Generation: {data_size} bytes"
                    )
                    print(f"  Raw data: {' '.join(f'0x{b:02X}' for b in data)}")

            elif tag == 1:  # Maximum Input Buffer Size
                if data_size == 4:
                    # NvU32 - 32-bit unsigned integer, little-endian
                    buffer_size = (
                        (data[3] << 24) | (data[2] << 16) | (data[1] << 8) | data[0]
                    )
                    print(
                        f"  Maximum Input Buffer Size: {buffer_size} bytes (0x{buffer_size:08X})"
                    )
                else:
                    print(
                        f"  Unexpected data size for Maximum Input Buffer Size: {data_size} bytes"
                    )
                    print(f"  Raw data: {' '.join(f'0x{b:02X}' for b in data)}")

            else:
                # Unknown capability tag
                print(
                    f"  Raw data [{data_size} bytes]: {' '.join(f'0x{b:02X}' for b in data)}"
                )

        print("Device Capabilities v2 parsing complete.")


class Type5SetGpuDegradeModeHandler(Handler):
    HELP_MSG = "Set GPU Degrade Mode <sensor-id> <mode=0|1> where 0=disable 1=enable."

    class SetGpuDegradeMode(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            if len(args["data"]) != 2:
                raise MctpException(Type5SetGpuDegradeModeHandler.HELP_MSG)
            return 0x05, 0x60, args["data"]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "type5_set_gpu_degrade_mode",
            help=f"Type5: {self.HELP_MSG}",
        )
        parser.add_argument("data", nargs="+", help=f"{self.HELP_MSG}")

    def handle(self, client: SocketClient, args) -> str:
        print(
            f'SetGpuDegradeMode: {" ".join([f"{int(x, 16):02X}" for x in args.data])}'
        )
        result = self.SetGpuDegradeMode(client).execute(
            data=[int(x, 0) for x in args.data]
        )
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type4SetWriteProtectionHandler(Handler):
    HELP_MSG = "Enable Disable Write Protection <function-id> <mode=0|1> where 0=disable 1=enable."

    class SetWriteProtection(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            if len(args["data"]) != 2:
                raise MctpException(Type4SetWriteProtectionHandler.HELP_MSG)
            return 0x04, 0x65, args["data"]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "type4_set_write_protection",
            help=f"Type4: {self.HELP_MSG}",
        )
        parser.add_argument("data", nargs="+", help=f"{self.HELP_MSG}")

    def handle(self, client: SocketClient, args) -> str:
        print(
            f'SetWriteProtection: {" ".join([f"{int(x, 16):02X}" for x in args.data])}'
        )
        result = self.SetWriteProtection(client).execute(
            data=[int(x, 0) for x in args.data]
        )
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type5EnableDisablePowerSupplyHandler(Handler):
    HELP_MSG = "Enable Disable Power Supply <device-index> <mode=0|1> where 0=disable 1=enable."

    class EnableDisablePowerSupply(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            if len(args["data"]) != 2:
                raise MctpException(Type5EnableDisablePowerSupplyHandler.HELP_MSG)
            return 0x05, 0x61, args["data"]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "type5_enable_disable_power_supply",
            help=f"Type5: {self.HELP_MSG}",
        )
        parser.add_argument("data", nargs="+", help=f"{self.HELP_MSG}")

    def handle(self, client: SocketClient, args) -> str:
        print(
            f'EnableDisablePowerSupply: {" ".join([f"{int(x, 16):02X}" for x in args.data])}'
        )
        result = self.EnableDisablePowerSupply(client).execute(
            data=[int(x, 0) for x in args.data]
        )
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class Type2AssertPcieResetHandler(Handler):
    HELP_MSG = "Assert PCIe Fundamental reset <device-index> <function=0|1> where 0=none 1=reset."

    class AssertPcieReset(MctpNsmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            if len(args["data"]) != 2:
                raise MctpException(Type2AssertPcieResetHandler.HELP_MSG)
            return 0x02, 0x60, args["data"]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "type2_assert_pcie_reset",
            help=f"Type2: {self.HELP_MSG}",
        )
        parser.add_argument("data", nargs="+", help=f"{self.HELP_MSG}")

    def handle(self, client: SocketClient, args) -> str:
        print(f'AssertPcieReset: {" ".join([f"{int(x, 16):02X}" for x in args.data])}')
        result = self.AssertPcieReset(client).execute(
            data=[int(x, 0) for x in args.data]
        )
        result_str = MctpCmd.to_hex_str(result)
        return result_str


HANDLER_DICT = {
    "raw_command": RawCommandHandler(),
    # type 0 command
    "ping": PingHandler(),
    "get_msg_type": GetMsgTypeHandler(),
    "get_cmd_codes": Type0GetMsgSupCmdCodesHandler(),
    "read_gpio": Type0ReadGpioHandler(),
    "write_gpio": Type0WriteGpioHandler(),
    "get_supp_event_sources": Type0GetMsgSupEventsHandler(),
    "get_curr_event_sources": Type0GetMsgCurrEventsHandler(),
    "set_curr_event_sources": Type0SetMsgCurrEventsHandler(),
    "set_event_subscription": Type0SetEventSubscriptionHandler(),
    "get_event_subscription": Type0GetEventSubscriptionHandler(),
    "type0_get_device_capabilities_v2": Type0GetDeviceCapabilitiesV2Handler(),
    # type 6 command
    "get_rot_state_info": GetRotStateInfoHandler(),
    "ctrl_irreversible_cfg": IrreversibleConfigHandler(),
    "query_fw_auth_key": QueryFwAuthKeyHandler(),
    "update_auth_key_permissions": UpdateAuthKeyHandler(),
    "query_fw_svn": QueryFwSvnHandler(),
    "update_min_svn": UpdateMinSvnHandler(),
    "query_fw_component_id": QueryFwCompIdHandler(),
    "query_image_copy_progress": QueryImageCopyProgressHandler(),
    "init_image_copy": InitImageCopyHandler(),
    # type 4 - Debug Token commands
    "type4_install_token": Type4InstallTokenHandler(),
    "type4_erase_token": Type4EraseTokenHandler(),
    "type4_query_token": Type4QueryTokenHandler(),
    "type4_query_device_ids": Type4QueryDeviceIdsHandler(),
    "type4_get_device_reset_statistics": Type4GetDeviceResetStatisticsHandler(),
    "type4_get_device_diagnostics": Type4GetDeviceDiagnosticsHandler(),
    "type4_get_device_hsc_alert": Type4GetDeviceHscAlertHandler(),
    "type4_clear_hsc_faults": Type4ClearHscFaultsHandler(),
    "type_4_get_baseboard_pwr_seq_cpld_regtbl": Type4GetBaseboardPowerCpldRegtblHandler(),
    "type4_bridge_and_port_recovery": Type4BridgeAndPortRecovery(),
    "type4_set_write_protection": Type4SetWriteProtectionHandler(),
    # Type 5
    "type5_get_error_injection_mode": Type5GetErrorInjectionModeHandler(),
    "type5_set_error_injection_mode": Type5SetErrorInjectionModeHandler(),
    "type5_get_supported_error_types": Type5GetSupportedErrorTypesHandler(),
    "type5_get_current_error_types": Type5GetCurrentErrorTypesHandler(),
    "type5_set_current_error_types": Type5SetCurrentErrorTypesHandler(),
    "type5_get_error_injection_payload": Type5GetErrorInjectionPayloadHandler(),
    "type5_set_error_injection_payload": Type5SetErrorInjectionPayloadHandler(),
    "type5_activate_error_injection_payload": Type5ActivateErrorInjectionPayloadHandler(),
    "type5_set_device_mode_setting": Type5SetDeviceModeSettingHandler(),
    "type5_get_device_mode_setting": Type5GetDeviceModeSettingHandler(),
    "type5_set_gpu_degrade_mode": Type5SetGpuDegradeModeHandler(),
    "type5_enable_disable_power_supply": Type5EnableDisablePowerSupplyHandler(),
    "type5_get_sma_baseboard_settings": Type5GetSmaBaseboardSettingsHandler(),
    # Type 3
    "type3_get_temperature_reading": Type3GetTemperatureReadingHandler(),
    "type3_get_current_power_draw": Type3GetCurrentPowerDrawHandler(),
    "get_inventory_info": Type3GetInventoryInformationHandler(),
    "type3_set_leak_detection_thresholds": Type3SetLeakDetectionThresholdsHandler(),
    "type3_get_leak_detection_info": Type3GetLeakDetectionInfoHandler(),
    "type3_set_thermal_parameter": Type3SetThermalParameterHandler(),
    "type3_get_thermal_parameter": Type3GetThermalParameterHandler(),
    "type3_get_voltage": Type3GetVoltageHandler(),
    # Type 2
    "type2_assert_pcie_reset": Type2AssertPcieResetHandler(),
}

HANDLER_OUTPUT_DICT = {
    # type 0 command
    "type0_get_device_capabilities_v2": "Get Device Capabilities v2",
    # type 4 command - Debug Token commands
    "type4_install_token": "Install Debug Token",
    "type4_erase_token": "Erase Debug Token",
    "type4_query_token": "Query Debug Token Status",
    "type4_query_device_ids": "Query Device Unique Identifier",
    # type 6 command
    "get_rot_state_info": "Get RoT State Information",
    "ctrl_irreversible_cfg": "Query|Disable|Enable Irreversible Configuration",
    "query_fw_auth_key": "Query Firmware Code Authentication Key",
    "update_auth_key_permissions": "Update Code Authentication Key Permissions",
    "query_fw_svn": "Query Firmware Security Firmware Number",
    "update_min_svn": "Update Minimum Security Firmware Number",
    "query_fw_component_id": "Query Firmware Component Identities",
    "query_image_copy_progress": "Query Image Copy Progress",
    "init_image_copy": "Init Image Copy",
}


def main():
    # parse argument
    parser = argparse.ArgumentParser(
        description=f"NVIDIA MCTP NSM Utility v{APP_VERSION}"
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
