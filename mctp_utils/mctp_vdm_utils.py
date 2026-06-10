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
import os
import sys
import traceback
from enum import IntEnum
from pathlib import Path
from typing import List

if __name__ == "__main__" and __package__ is None:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

try:
    from importlib.metadata import version as _v

    APP_VERSION = _v("mctp-utils")
except Exception:
    APP_VERSION = "0.0.0+unknown"
from mctp_utils.lib.exception import MctpException
from mctp_utils.lib.format_utils import ByteFormatter
from mctp_utils.lib.mctp import MctpCmd, MctpVdmCmd, SmbClient, SocketClient, TCPClient
from mctp_utils.lib.mctp_server import MctpAppServer, MctpTCPServer
from mctp_utils.lib.transport_layer import MctpMQTransportLayer, MctpUsbTransportLayer

MESSAGE_TYPE = 0x7F


class VdmCmd:
    BackgroundCopy = 0x09
    InstallDbgToken = 0x0B
    EraseDbgToken = 0x0C
    QueryDbgTokenStatus = 0x0F
    DownloadCoverage = 0x86
    FanControl = 0x87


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


class DownloadLogHandler(Handler):
    class DownloadLog(MctpVdmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x06, 0x01, [args["session"]]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser("download_log", help="Download Log to File")
        parser.add_argument(
            "--file",
            "-f",
            required=False,
            default="mcxn236_log.bin",
            help="log filename",
        )

    def handle(self, client: SocketClient, args) -> str:
        print("Download Log")
        with open(args.file, "wb") as file:
            session = 0xFF
            length = 0xFF
            index = 0
            while length != 0:
                message = self.DownloadLog(client).execute(session=session)
                session = message[0]
                length = message[1]
                data = message[2:]
                file.write(bytearray(data))
                index += 1
                print(f"get {index:05} chunk", end="\r")
            print()
        return "Done"


class GetVersionHandler(Handler):
    class GetVersion(MctpVdmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x08, 0x01, [args["selftest"]]

    RESULT_FIELD = [
        {"position": [0], "name": "Test Version", "byte_def": None, "bit_field": None},
        {
            "position": [1, 2],
            "name": "Major Version",
            "byte_def": None,
            "bit_field": None,
            "value_type": "dec",
        },
        {
            "position": [3],
            "name": "Minor Version",
            "byte_def": None,
            "bit_field": None,
            "value_type": "dec",
        },
        {
            "position": [4, 5],
            "name": "Patch Version",
            "byte_def": None,
            "bit_field": None,
            "value_type": "dec",
        },
        {
            "position": [6, 7],
            "name": "Build Version",
            "byte_def": None,
            "bit_field": None,
            "value_type": "dec",
        },
    ]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser("get_version", help="get mcu version")
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )

    def handle(self, client: SocketClient, args) -> str:
        print("Get Version")
        selftest = 0x01
        result = self.GetVersion(client).execute(selftest=selftest)
        result_str = MctpCmd.to_hex_str(result)
        if args.format:
            result_str += "\n--------------------------------------------------\n"
            result_str += "MCU Version: {:04d}.{:02d}.{:04d}.{:04d}".format(
                int.from_bytes(result[1:3], byteorder="big"),
                int.from_bytes(result[3:4], byteorder="big"),
                int.from_bytes(result[4:6], byteorder="big"),
                int.from_bytes(result[6:8], byteorder="big"),
            )
            result_str += Formatter.format_result(result, self.RESULT_FIELD)
        return result_str


class ScanI2cHandler(Handler):
    class ScanI2c(MctpVdmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x85, 0x01, [args["reserved"], args["port"]]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "scan_i2c", help="scan i2c bus to view all devices"
        )
        parser.add_argument("--port", required=True, help="flex comm port")
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )

    def format_slave_addresses(self, result):
        addresses = []
        data = result[2:]
        for i in range(16):
            byte = data[i]

            for j in range(8):
                if (byte >> j) & 1:
                    addresses.append(hex(8 * i + j))
        return addresses

    def handle(self, client: SocketClient, args) -> str:
        print("Scan I2C Bus")
        reserved = 0x00
        result = self.ScanI2c(client).execute(reserved=reserved, port=int(args.port))
        result_str = MctpCmd.to_hex_str(result)
        if args.format:
            slave_addresses = self.format_slave_addresses(result)
            result_str += "\n--------------------------------------------------\n"
            result_str += "Detected Slave Addresses: " + str(slave_addresses)

        return result_str


class BridgeLatencyHandler(Handler):
    class BridgeLatency(MctpVdmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x08, 0x01, args["selftest"]

    RESULT_FIELD = [
        {"position": [0], "name": "Test Version", "byte_def": None, "bit_field": None},
        {
            "position": [1, 4],
            "name": "UsbRxIsrToI3cTx",
            "endian": "little",
            "byte_def": None,
            "bit_field": None,
            "value_type": "dec",
        },
        {
            "position": [5, 8],
            "name": "I3cRxIsrToUsbTx",
            "endian": "little",
            "byte_def": None,
            "bit_field": None,
            "value_type": "dec",
        },
    ]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "read_bridge_latency", help="Read Bridge Latency"
        )
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )

    def handle(self, client: SocketClient, args) -> str:
        print("Read Bridge Latency")
        selftest = [0x08, 0x00, 0x00, 0x00]
        result = self.BridgeLatency(client).execute(selftest=selftest)
        result_str = MctpCmd.to_hex_str(result)
        if args.format:
            result_str += Formatter.format_result(result, self.RESULT_FIELD)
        return result_str


class SelfTestHandler(Handler):
    class SelfTest(MctpVdmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x08, 0x01, args["selftest"]

    self_test_choices = [
        "fw_version",
        "testing_fw_result",
        "stack_usage",
        "testing_perf",
        "trng_config",
        "get_crc",
    ]
    self_test_payload_bit_mask = {
        name: 1 << index for index, name in enumerate(self_test_choices)
    }

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser("selftest", help="mcu self test")
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )
        # Add the 'multi' argument which can accept one or more choices
        parser.add_argument(
            "--test",
            "-t",
            choices=self.self_test_choices,
            nargs="+",  # Accept one or more choices
            help="Choose one or more functionality from the testing list, Testing List: ['fw_version', 'testing_fw_result', 'stack_usage', 'testing_perf', 'trng_config', 'get_crc']",
        )

    def handle(self, client: SocketClient, args) -> str:
        print("Self Test")
        send_payload_value = 0
        for i in args.test:
            send_payload_value += self.self_test_payload_bit_mask[i]
        selftest = [
            (send_payload_value << 24) >> 24,
            (send_payload_value << 16) >> 24,
            (send_payload_value << 8) >> 24,
            (send_payload_value) >> 24,
        ]
        result = self.SelfTest(client).execute(selftest=selftest)
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class ReadGpioHandler(Handler):
    class ReadGpio(MctpVdmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x83, 0x01, [args["port"], args["pin"]]

    RESULT_FIELD = [
        {"position": [0], "name": "Version", "byte_def": None, "bit_field": None},
        {
            "position": [1],
            "name": "GPIO Status",
            "byte_def": None,
            "bit_field": None,
            "value_type": "dec",
        },
    ]

    def add_parser(self, parent_parser):
        parser = parent_parser.add_parser("read_gpio", help="read gpio status")
        parser.add_argument("--gpio-port", required=True, help="gpio port")
        parser.add_argument("--gpio-pin", required=True, help="gpio pin")
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )

    def handle(self, client: SocketClient, args) -> str:
        print("Read GPIO")
        result = self.ReadGpio(client).execute(
            port=int(args.gpio_port), pin=int(args.gpio_pin)
        )
        result_str = MctpCmd.to_hex_str(result)
        if args.format:
            result_str += Formatter.format_result(result, self.RESULT_FIELD)
        return result_str


class WriteGpioHandler(Handler):
    class WriteGpio(MctpVdmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x83, 0x02, [2, args["port"], args["pin"], args["status"]]

    RESULT_FIELD = [
        {"position": [0], "name": "Status", "byte_def": None, "bit_field": None},
    ]

    def add_parser(self, parent_parser):
        parser = parent_parser.add_parser("write_gpio", help="write gpio to high/low")
        parser.add_argument("--gpio-port", required=True, help="gpio port")
        parser.add_argument("--gpio-pin", required=True, help="gpio pin")
        parser.add_argument("--status", required=True, help="0/1")
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )

    def handle(self, client: SocketClient, args) -> str:
        print("Write GPIO")
        result = self.WriteGpio(client).execute(
            port=int(args.gpio_port), pin=int(args.gpio_pin), status=int(args.status)
        )
        result_str = MctpCmd.to_hex_str(result)
        if args.format:
            result_str += Formatter.format_result(result, self.RESULT_FIELD)
        return result_str


class ReadGpioV2Handler(Handler):
    class ReadGpio(MctpVdmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x83, 0x02, [1, args["port"], args["pin"]]

    RESULT_FIELD = [
        {"position": [0], "name": "Cmd Status", "byte_def": None, "bit_field": None},
        {
            "position": [1],
            "name": "GPIO Status",
            "byte_def": None,
            "bit_field": None,
            "value_type": "dec",
        },
    ]

    def add_parser(self, parent_parser):
        parser = parent_parser.add_parser("read_gpio_v2", help="read gpio status")
        parser.add_argument("--gpio-port", required=True, help="gpio port")
        parser.add_argument("--gpio-pin", required=True, help="gpio pin")
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )

    def handle(self, client: SocketClient, args) -> str:
        print("Read GPIO")
        result = self.ReadGpio(client).execute(
            port=int(args.gpio_port), pin=int(args.gpio_pin)
        )
        result_str = MctpCmd.to_hex_str(result)
        if args.format:
            result_str += Formatter.format_result(result, self.RESULT_FIELD)
        return result_str


class ReadDevIkCsrHandler(Handler):
    class ReadDevIkCsr(MctpVdmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x30, 0x01, []

    def add_parser(self, parent_parser):
        parser = parent_parser.add_parser("read_devik_csr", help="read dev ok csr")
        parser.add_argument(
            "--file",
            "-f",
            type=str,
            default="",
            required=False,
            help="output file path",
        )

    def handle(self, client: SocketClient, args) -> str:
        print("Read Dev IK CSR")
        result = self.ReadDevIkCsr(client).execute()
        if args.file != "":
            with open(args.file, "wb") as f:
                f.write(bytes(result))
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class ProgramCertHandler(Handler):
    class ProgramCertStatus(IntEnum):
        ProgramSuccess = 0
        InvalidCertificate = 1
        AlreadyExists = 2
        InvalidRequestType = 3
        PrecedingCertificatesNoFound = 4
        SignatureValidationFail = 5
        UnknownFail = 6
        PdsL3CertReadFail = 7
        PdsL3CertSetFail = 8
        OtpDdaOrdinalReadFail = 9
        OtpDdaOrdinalParseFail = 10
        OtpDdaOrdinalProgrammedFail = 11
        InvalidDdaOrdinalNumber = 12
        FlashWriteFail = 13
        FlashEraseFail = 14
        OtpL4SignatureReadFail = 15
        OtpL4SignatureProgrammedFail = 16
        OtpL4SignatureProgrammedCheckFail = 17
        L4verifyL5CertFail = 18
        InvalidTemplate = 19

    @staticmethod
    def decode_program_cert_status(status: int) -> str:
        status_str = ProgramCertHandler.ProgramCertStatus(status).name
        return status_str

    class ProgramCert(MctpVdmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return 0x31, 0x01, args["data"]

    def add_parser(self, parent_parser):
        parser = parent_parser.add_parser("program_cert", help="program cert")
        parser.add_argument("--type", required=True, help="l3 or l4")
        parser.add_argument("--cert", "-c", required=True, help="cert file")

    def handle(self, client: SocketClient, args) -> str:
        print("Program Cert")
        try:
            with open(args.cert, "rb") as f:
                data = f.read()
        except FileNotFoundError:
            return f"Error: Certificate file '{args.cert}' not found"
        except PermissionError:
            return f"Error: Permission denied when accessing '{args.cert}'"
        except OSError as e:
            return f"Error: Failed to read certificate file '{args.cert}': {e}"

        data_list = list(data)
        data_list.insert(0, int(args.type))

        result = self.ProgramCert(client).execute(data=data_list)

        result_str = MctpCmd.to_hex_str(result)
        return result_str


class DebugTokenInstallHandler(Handler):
    class DebugTokenInstall(MctpVdmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            debug_token_payload = args.get("debug_token_payload", [])
            return VdmCmd.InstallDbgToken, 0x01, debug_token_payload

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "debugtoken_install", help="Install Debug Tokens"
        )
        parser.add_argument("--file", "-f", required=True, help="Debug token file path")
        parser.add_argument(
            "--token-num",
            "-n",
            type=int,
            required=True,
            help="Debug token number to retrieve",
        )

    def handle(self, client: SocketClient, args) -> str:
        debug_token_payload = self.get_debugtoken_payload(args.file, args.token_num)
        response = self.DebugTokenInstall(client).execute(
            debug_token_payload=debug_token_payload
        )

        if response:
            self.debugtoken_install_response_parser(response)
        else:
            print("No debugtoken received")
        return "Done"

    def get_debugtoken_payload(
        self, debugtoken_file: str, debugtoken_num: int
    ) -> list[int]:
        HEADER_SIZE = 16
        TOKEN_SIZE = 264

        if debugtoken_num < 1:
            raise ValueError(f"Error: Debug Token Number {debugtoken_num} is not > 1")

        if not os.path.exists(debugtoken_file):
            raise FileNotFoundError(f"Error: Unable to open {debugtoken_file}")

        file_size = os.stat(debugtoken_file).st_size
        start = HEADER_SIZE + (debugtoken_num - 1) * TOKEN_SIZE
        end = HEADER_SIZE + debugtoken_num * TOKEN_SIZE

        if end > file_size:
            raise ValueError(
                f"Error: Debug Token file too small to include Debug Token number {debugtoken_num}"
            )

        with open(debugtoken_file, "rb") as file:
            file.seek(start)
            payload = file.read(TOKEN_SIZE)
        return list(payload)

    def debugtoken_install(
        self, parameter: list[int]
    ) -> list[int]:  # Changed return type
        print("NVIDIA VDM : Debug Token Install v1 - Command Code 0x0B")

        TOKEN_ATTRIB_START = 10
        TOKEN_ATTRIB_END = 12

        TOKEN_TYPE_START = 12
        TOKEN_TYPE_END = 16

        MCU_SERIAL_START = 36
        MCU_SERIAL_END = 52

        DEBUG_TOKEN_STRUCT = {
            "TOKEN_ATTRIB": [
                range(TOKEN_ATTRIB_START, TOKEN_ATTRIB_END),
                {},
                "Token Attributes",
            ],
            "TOKEN_TYPE": [
                range(TOKEN_TYPE_START, TOKEN_TYPE_END),
                {},
                "Type of token",
            ],
            "MCU_SERIAL": [
                range(MCU_SERIAL_START, MCU_SERIAL_END),
                {},
                "MCU device serial number",
            ],
        }

        print("Debug Token Info:")
        for field, (byte_range, definitions, description) in DEBUG_TOKEN_STRUCT.items():
            try:
                if field == "TOKEN_ATTRIB":
                    value = int(
                        "".join(f"{parameter[i]:02x}" for i in byte_range[::-1]), 16
                    )
                else:
                    value = int("".join(f"{parameter[i]:02x}" for i in byte_range), 16)

                if not definitions:
                    print(f"{field} = 0x{value:X} - {description}")
                else:
                    definition = definitions.get(value, "RESERVED")
                    print(f"{field} = {value} : {definition} - {description}")

            except IndexError:
                print(f"Error: Byte range for {field} is out of bounds.")
                continue

        try:
            return parameter
        except Exception as e:
            print(f"Error: Failed to send request - {e}")
            return []  # Return an empty list instead of None

    def debugtoken_install_response_parser(self, res: list[int]) -> None:
        INSTALL_STATUS = {
            0: "Success",
            1: "SizeMismatch",
            2: "AuthFailed",
            3: "NonceCheckFailed",
            4: "SerialNumInvalid",
            5: "EcfwVersionCheckFailed",
            6: "InstallFailedBgCheck",
            7: "InternalError",
            8: "NonceUpdateFailed",
            9: "MaxInstallations",
            10: "InstallCountReadFailed",
            11: "InstallCountUpdateFailed",
            12: "OtpReadFailed",
            13: "OtpWriteFailed",
            14: "AgentVersionCheckFailed",
            -1: "UNKNOWN",
        }

        print(f"Parsing Debug Token Install Response: {res}")

        if len(res) < 1:
            print(
                "Error: Response is too short. Expected at least 1 byte, got {len(res)}."
            )
            return

        status = res[0]
        status_message = INSTALL_STATUS.get(status, "UNKNOWN")
        print(f"Install Status = {status} : {status_message}")


class DebugTokenEraseHandler(Handler):
    class DebugTokenErase(MctpVdmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return VdmCmd.EraseDbgToken, 0x01, []

    def add_parser(self, parent_parser) -> None:
        parent_parser.add_parser("debugtoken_erase", help="Erase Debug Tokens")

    # debugtoken_erase
    def handle(self, client: SocketClient, args) -> str:
        print("NVIDIA VDM : Debug Token Erase v1 - Command Code 0x0C")
        response = self.DebugTokenErase(client).execute()
        print(f"response raw data: {response}")
        self.debugtoken_erase_response_parser(response)
        return "Done"

    def debugtoken_erase_response_parser(self, res: List[int]) -> None:
        ERASE_STATUS = {
            0: ["SUCCESS", "Success"],
            1: ["ERROR", "Internal Error"],
            -1: ["UNKNOWN", "Unknown status"],
        }
        DEBUG_TOKEN_ERASE_STATUS = {
            "ERASE_STATUS": [
                [0],  # byte 0
                ERASE_STATUS,
                "Whether the debug token erase operation succeeded or not",
            ]
        }

        print("Parsing Debug Token Erase Response:")

        for response_field, value in DEBUG_TOKEN_ERASE_STATUS.items():
            byte_positions = value[0]
            response_field_definition = value[1]
            response_field_description = value[2]

            # extract the field value
            try:
                if isinstance(byte_positions, range) or len(byte_positions) > 1:
                    field_value = int(
                        "".join(f"{res[i]:02x}" for i in byte_positions[::-1]), 16
                    )
                else:
                    field_value = res[byte_positions[0]]
            except IndexError:
                print(f"Error: Byte position out of range for {response_field}")
                continue

            # get the field definition and description
            if response_field_definition:
                field_value_name, field_value_desc = response_field_definition.get(
                    field_value,
                    response_field_definition.get(-1, ["UNKNOWN", "Unknown"]),
                )
            else:
                field_value_name = ""
                field_value_desc = response_field_description.format(field_value)

            # build the output message
            message = f"{response_field} = {field_value}"
            if field_value_name:
                message += f" : {field_value_name}"
            if field_value_desc:
                message += f" - {field_value_desc}"
            print(message)


class DebugTokenQueryHandler(Handler):
    class DebugTokenQuery(MctpVdmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return VdmCmd.QueryDbgTokenStatus, 0x01, []

    def add_parser(self, parent_parser) -> None:
        parent_parser.add_parser("debugtoken_query", help="Query Debug Tokens")

    # debugtoken_query
    def handle(self, client: SocketClient, args) -> str:
        print("NVIDIA VDM : Debug Token Query Status v1 - Command Code 0x0F")
        response = self.DebugTokenQuery(client).execute()
        print(f"response raw data: {response}")
        self.debugtoken_query_response_parser(response)
        return "Done"

    def debugtoken_query_response_parser(self, res: List[int]) -> None:
        DEBUG_TOKEN_INSTALLED = {
            0: ["NOT_INSTALLED", "Token not installed"],
            1: ["INSTALLED", "Token installed"],
            -1: ["UNKNOWN", "Unknown status"],
        }
        MCU_FW_TYPE = {
            1: ["DEBUG", "Debug fused system (debug signed)"],
            2: ["PROD", "Prod fused system (prod signed)"],
            -1: ["UNKNOWN", "Unknown type"],
        }
        DEBUG_TOKEN_STATUS = {
            "DEBUG_TOKEN_INSTALLED": [
                [0],  # byte 0
                DEBUG_TOKEN_INSTALLED,
                "Whether a debug token is installed or not",
            ],
            "MCU_SERIAL": [
                range(1, 9),  # bytes 1 to 8
                {},
                "MCU device serial number: 0x{:016X}",
            ],
            "MCU_FW_TYPE": [
                [9],  # byte 9
                MCU_FW_TYPE,
                "Type of MCU_FW_TYPE (debug signed vs prod signed) running.",
            ],
        }

        print("Parsing Debug Token Query Response:")

        for response_field, value in DEBUG_TOKEN_STATUS.items():
            byte_positions = value[0]
            response_field_definition = value[1]
            response_field_description = value[2]

            if isinstance(byte_positions, range) or len(byte_positions) > 1:
                try:
                    field_value = int(
                        "".join(f"{res[i]:02x}" for i in byte_positions), 16
                    )
                except IndexError:
                    print(f"Error: Byte position out of range for {response_field}")
                    continue
            else:
                try:
                    field_value = res[byte_positions[0]]
                except IndexError:
                    print(f"Error: Byte position out of range for {response_field}")
                    continue

            if response_field_definition:
                field_value_name, field_value_desc = response_field_definition.get(
                    field_value,
                    response_field_definition.get(-1, ["UNKNOWN", "Unknown"]),
                )
            else:
                field_value_name = ""
                field_value_desc = response_field_description.format(field_value)

            message = f"{response_field} = {field_value}"
            if field_value_name:
                message += f" : {field_value_name}"
            if field_value_desc:
                message += f" - {field_value_desc}"
            print(message)


class BgcopyDisableHandler(Handler):
    class BgcopyDisable(MctpVdmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return VdmCmd.BackgroundCopy, 0x01, [0]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser("bgcopy_disable", help="bgcopy disable")
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )

    def handle(self, client: SocketClient, args) -> str:
        print("bgcopy disable")
        response = self.BgcopyDisable(client).execute()
        print(f"response raw data: {response}")
        return "Done"


class BgcopyEnableHandler(Handler):
    class BgcopyEnable(MctpVdmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return VdmCmd.BackgroundCopy, 0x01, [1]

    def add_parser(self, parent_parser) -> None:
        parent_parser.add_parser("bgcopy_enable", help="bgcopy enable")

    def handle(self, client: SocketClient, args) -> str:
        print("bgcopy enable")
        response = self.BgcopyEnable(client).execute()
        print(f"response raw data: {response}")
        return "Done"


class BgcopyEnableOneShotHandler(Handler):
    class BgcopyEnableOneShot(MctpVdmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return VdmCmd.BackgroundCopy, 0x01, [3]

    def add_parser(self, parent_parser) -> None:
        parent_parser.add_parser(
            "bgcopy_enable_one_shot", help="bgcopy enable one shot"
        )

    def handle(self, client: SocketClient, args) -> str:
        print("bgcopy enable one shot")
        response = self.BgcopyEnableOneShot(client).execute()
        print(f"response raw data: {response}")
        return "Done"


class BgcopyDisableOneShotHandler(Handler):
    class BgcopyDisableOneShot(MctpVdmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return VdmCmd.BackgroundCopy, 0x01, [2]

    def add_parser(self, parent_parser) -> None:
        parent_parser.add_parser(
            "bgcopy_disable_one_shot", help="bgcopy disable one shot"
        )

    def handle(self, client: SocketClient, args) -> str:
        print("bgcopy disable one shot")
        response = self.BgcopyDisableOneShot(client).execute()
        print(f"response raw data: {response}")
        return "Done"


class BgcopyInitHandler(Handler):
    class BgcopyInit(MctpVdmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return VdmCmd.BackgroundCopy, 0x01, [4]

    def add_parser(self, parent_parser) -> None:
        parent_parser.add_parser("bgcopy_init", help="bgcopy init")

    def handle(self, client: SocketClient, args) -> str:
        print("bgcopy init")
        response = self.BgcopyInit(client).execute()
        print(f"response raw data: {response}")
        return "Done"


class BgcopyStatusHandler(Handler):
    class BgcopyStatus(MctpVdmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return VdmCmd.BackgroundCopy, 0x01, [5]

    def add_parser(self, parent_parser) -> None:
        parent_parser.add_parser("bgcopy_status", help="bgcopy status")

    def handle(self, client: SocketClient, args) -> str:
        print("bgcopy status")
        response = self.BgcopyStatus(client).execute()
        print(f"response raw data: {response}")
        return "Done"


class BgcopyProgressHandler(Handler):
    class BgcopyProgress(MctpVdmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return VdmCmd.BackgroundCopy, 0x02, [6]

    def add_parser(self, parent_parser) -> None:
        parent_parser.add_parser("bgcopy_progress", help="bgcopy progress")

    def handle(self, client: SocketClient, args) -> str:
        print("bgcopy progress")
        response = self.BgcopyProgress(client).execute()
        print(f"response raw data: {response}")
        return "Done"


class BgcopyPendingHandler(Handler):
    class BgcopyPending(MctpVdmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return VdmCmd.BackgroundCopy, 0x01, [7]

    def add_parser(self, parent_parser) -> None:
        parent_parser.add_parser("bgcopy_pending", help="bgcopy pending")

    def handle(self, client: SocketClient, args) -> str:
        print("bgcopy pending")
        response = self.BgcopyPending(client).execute()
        print(f"response raw data: {response}")
        return "Done"


class DownloadCoverageSession:
    """
    Session header:
    [0]   = phase
    [1]   = gcovinfo_index
    [2]   = file_name_index
    [3:4] = gcovfninfo_index
    [5]   = gcovcounter_index
    [6:7] = gcovctrinfo_index
    """

    class CoveragePhase:
        FileName = 0x00
        GcovInfo = 0x01
        GcovFnInfo = 0x02
        GcovCounterInfo = 0x03
        GcovCtrInfo = 0x04
        Finish = 0xFF

    def __init__(
        self,
        coverage_phase=0,
        gcovinfo_index=0,
        file_name_index=0,
        gcovfninfo_index=0,
        gcovcounter_index=0,
        gcovctrinfo_index=0,
    ):
        self.coverage_phase = coverage_phase
        self.gcovinfo_index = gcovinfo_index
        self.file_name_index = file_name_index
        self.gcovfninfo_index = gcovfninfo_index
        self.gcovcounter_index = gcovcounter_index
        self.gcovctrinfo_index = gcovctrinfo_index

    @classmethod
    def from_list(cls, data):
        return cls(
            coverage_phase=data[0],
            gcovinfo_index=data[1],
            file_name_index=data[2],
            gcovfninfo_index=(data[3] << 8) | data[4],
            gcovcounter_index=data[5],
            gcovctrinfo_index=(data[6] << 8) | data[7],
        )

    def to_list(self):
        return [
            self.coverage_phase,
            self.gcovinfo_index,
            self.file_name_index,
            (self.gcovfninfo_index >> 8) & 0xFF,
            self.gcovfninfo_index & 0xFF,
            self.gcovcounter_index,
            (self.gcovctrinfo_index >> 8) & 0xFF,
            self.gcovctrinfo_index & 0xFF,
        ]


class DownloadCoverageHandler(Handler):
    DownloadCoverageHeaderSize = 8
    CompilerVersion = 0x4233332A
    GcovDataMagic = 0x67636461
    GcovTagFunction = 0x01000000
    GcovTagFunctionLength = 3
    GcovUnitSize = 4

    class DownloadCoverage(MctpVdmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            version = 0x01
            session: DownloadCoverageSession = args["session"]
            return VdmCmd.DownloadCoverage, version, session.to_list()

    def add_parser(self, parent_parser) -> None:
        parent_parser.add_parser("download_coverage", help="download coverage data")

    def handle(self, client: SocketClient, args) -> str:
        print("Download Coverage Data")

        session = DownloadCoverageSession(
            DownloadCoverageSession.CoveragePhase.FileName
        )
        filename = ""
        file = None
        index = 0

        while True:
            presession = session
            response = self.DownloadCoverage(client).execute(session=session)
            # Update session from response (response is always the next state)
            session = DownloadCoverageSession.from_list(response[:8])
            index += 1
            print(f"get {index:05} chunk", end="\r")
            # If it is the Finish packet, break
            if session.coverage_phase == DownloadCoverageSession.CoveragePhase.Finish:
                if file:
                    file.close()
                print()
                break
            # If the response is only the header, skip the packet
            if len(response) == self.DownloadCoverageHeaderSize:
                continue

            if (
                presession.coverage_phase
                == DownloadCoverageSession.CoveragePhase.FileName
            ):
                """
                FileName phase:
                [0:8] = header
                [8:]  = filename
                """
                filename += "".join(chr(i) for i in response[8:])
                # print(f"response raw data: {filename}")

                if (
                    session.coverage_phase
                    == DownloadCoverageSession.CoveragePhase.GcovInfo
                ):
                    filename = filename.strip("\x00")
                    if "obj/" in filename:
                        file_path = Path("obj/" + filename.split("obj/")[1])
                    else:
                        file_path = Path(filename)
                    file_path.parent.mkdir(parents=True, exist_ok=True)
                    print(f"Create {file_path}")
                    file = open(file_path, "wb")
                    file.write(self.GcovDataMagic.to_bytes(4, "little"))
                    filename = ""
            elif (
                presession.coverage_phase
                == DownloadCoverageSession.CoveragePhase.GcovInfo
            ):
                """
                GcovInfo phase:
                [0:8]   = header
                [8:12]  = version
                [12:16] = stamp
                [16:20] = checksum
                [20:24] = n_functions
                """
                version = int.from_bytes(response[8:12], "little")
                # print(
                #     f"  gcovinfo[{presession.gcovinfo_index}] version: 0x{version:08x}"
                # )
                stamp = int.from_bytes(response[12:16], "little")
                # print(f"  gcovinfo[{presession.gcovinfo_index}] stamp: 0x{stamp:08x}")
                checksum = int.from_bytes(response[16:20], "little")
                # print(
                #     f"  gcovinfo[{presession.gcovinfo_index}] checksum: 0x{checksum:08x}"
                # )
                n_functions = int.from_bytes(response[20:24], "little")
                # print(
                #     f"  gcovinfo[{presession.gcovinfo_index}] n_functions: {n_functions}"
                # )

                file.write(self.CompilerVersion.to_bytes(4, "little"))
                file.write(stamp.to_bytes(4, "little"))
                file.write(checksum.to_bytes(4, "little"))
            elif (
                presession.coverage_phase
                == DownloadCoverageSession.CoveragePhase.GcovFnInfo
            ):
                """
                GcovFnInfo phase:
                [0:8]   = header
                [8:12]  = ident
                [12:16] = lineno_checksum
                [16:20] = cfg_checksum
                """
                ident = int.from_bytes(response[8:12], "little")
                # print(
                #     f"  gcovinfo[{presession.gcovinfo_index}] gcovfninfo[{presession.gcovfninfo_index}] ident: 0x{ident:08x}"
                # )
                lineno_checksum = int.from_bytes(response[12:16], "little")
                # print(
                #     f"  gcovinfo[{presession.gcovinfo_index}] gcovfninfo[{presession.gcovfninfo_index}] lineno_checksum: 0x{lineno_checksum:08x}"
                # )
                cfg_checksum = int.from_bytes(response[16:20], "little")
                # print(
                #     f"  gcovinfo[{presession.gcovinfo_index}] gcovfninfo[{presession.gcovfninfo_index}] cfg_checksum: 0x{cfg_checksum:08x}"
                # )

                file.write(self.GcovTagFunction.to_bytes(4, "little"))
                file.write(
                    (self.GcovTagFunctionLength * self.GcovUnitSize).to_bytes(
                        4, "little"
                    )
                )
                file.write(ident.to_bytes(4, "little"))
                file.write(lineno_checksum.to_bytes(4, "little"))
                file.write(cfg_checksum.to_bytes(4, "little"))
            elif (
                presession.coverage_phase
                == DownloadCoverageSession.CoveragePhase.GcovCounterInfo
            ):
                """
                GcovCounterInfo phase:
                [0:8]   = header
                [8:12]  = gcov_tag
                [12:16] = ctr_info.num * 2 * GcovUnitSize
                [16:20] = ctr_info.num
                """
                gcov_tag = int.from_bytes(response[8:12], "little")
                # print(
                #     f"  gcovinfo[{presession.gcovinfo_index}] gcovfninfo[{presession.gcovfninfo_index}] gcovcounterinfo[{presession.gcovcounter_index}] gcov_tag: 0x{gcov_tag:08x}"
                # )
                calculated_num = int.from_bytes(response[12:16], "little")
                # print(
                #     f"  gcovinfo[{presession.gcovinfo_index}] gcovfninfo[{presession.gcovfninfo_index}] gcovcounterinfo[{presession.gcovcounter_index}] num * 2 * GcovUnitSize: {calculated_num}"
                # )
                num = int.from_bytes(response[16:20], "little")
                # print(
                #     f"  gcovinfo[{presession.gcovinfo_index}] gcovfninfo[{presession.gcovfninfo_index}] gcovcounterinfo[{presession.gcovcounter_index}] num: {num}"
                # )

                file.write(gcov_tag.to_bytes(4, "little"))
                file.write(calculated_num.to_bytes(4, "little"))
            elif (
                presession.coverage_phase
                == DownloadCoverageSession.CoveragePhase.GcovCtrInfo
            ):
                """
                GcovCtrInfo phase:
                [0:8]  = header
                [8:16] = value
                """
                value = int.from_bytes(response[8:16], "little")
                # print(
                #     f"  gcovinfo[{presession.gcovinfo_index}] gcovfninfo[{presession.gcovfninfo_index}] gcovcounterinfo[{presession.gcovcounter_index}] gcovctrinfo[{presession.gcovctrinfo_index}] value: {value}"
                # )

                file.write(value.to_bytes(8, "little"))
                if (
                    session.coverage_phase
                    == DownloadCoverageSession.CoveragePhase.FileName
                ):
                    file.close()
            else:
                return "invalid coverage phase"
        return "Done"


class FanControlHandler(Handler):
    # Fan-control VDM (0x87) operations.
    OP_GET_PWM = 0x01
    OP_SET_PWM = 0x02
    OP_GET_TACH = 0x03  # phase 2
    OP_GET_MODE = 0x04  # phase 2
    OP_SET_MODE = 0x05  # phase 2

    class FanControl(MctpVdmCmd):
        def _req(self, **args) -> tuple[int, int, list[int]]:
            return VdmCmd.FanControl, 0x01, args["payload"]

    def add_parser(self, parent_parser) -> None:
        parser = parent_parser.add_parser(
            "fan_control", help="fan PWM / tach / mode control (VDM 0x87)"
        )
        ops = parser.add_subparsers(dest="fan_op", required=True)

        def add_index(p):
            p.add_argument(
                "--index",
                "-i",
                type=lambda x: int(x, 0),
                required=True,
                help="fan index (0-based), or 0xFF for all (default)",
            )

        add_index(ops.add_parser("get_pwm", help="read fan PWM duty"))

        p = ops.add_parser("set_pwm", help="set fan PWM duty 0-100")
        add_index(p)
        p.add_argument(
            "--pwm", "-p", type=int, required=True, help="PWM duty 0-100 (percent)"
        )

        add_index(ops.add_parser("get_tach", help="read fan tach RPM (phase 2)"))

        ops.add_parser("get_mode", help="read fan control mode (phase 2)")

        p = ops.add_parser("set_mode", help="set fan control mode (phase 2)")
        p.add_argument(
            "--mode",
            "-m",
            type=lambda x: int(x, 0),
            required=True,
            help="fan control mode",
        )

    def handle(self, client: SocketClient, args) -> str:
        op = args.fan_op
        if op == "get_pwm":
            print(f"Get Fan PWM: index={args.index:#x}")
            result = self.FanControl(client).execute(
                payload=[self.OP_GET_PWM, args.index]
            )
            return self._format_count_bytes(result, "PWM", "%")
        if op == "set_pwm":
            print(f"Set Fan PWM: index={args.index:#x} pwm={args.pwm}%")
            # completion code only (CcError raised on failure, e.g. pwm > 100)
            result = self.FanControl(client).execute(
                payload=[self.OP_SET_PWM, args.index, args.pwm]
            )
            return MctpCmd.to_hex_str(result) + "\nDone"
        if op == "get_tach":
            print(f"Get Fan Tach: index={args.index:#x}")
            result = self.FanControl(client).execute(
                payload=[self.OP_GET_TACH, args.index]
            )
            return self._format_tach(result)
        if op == "get_mode":
            print("Get Fan Mode")
            result = self.FanControl(client).execute(payload=[self.OP_GET_MODE])
            result_str = MctpCmd.to_hex_str(result)
            if result:
                result_str += "\n--------------------------------------------------"
                result_str += f"\nmode = {result[0]}"
            return result_str
        if op == "set_mode":
            print(f"Set Fan Mode: mode={args.mode}")
            result = self.FanControl(client).execute(
                payload=[self.OP_SET_MODE, args.mode]
            )
            return MctpCmd.to_hex_str(result) + "\nDone"
        return "unknown fan_control operation"

    @staticmethod
    def _format_count_bytes(result, label, unit) -> str:
        # response payload: [count, val0, val1, ...] (one byte each)
        result_str = MctpCmd.to_hex_str(result)
        if result:
            count = result[0]
            result_str += "\n--------------------------------------------------"
            for i in range(count):
                result_str += f"\n{label}[{i}] = {result[1 + i]}{unit}"
        return result_str

    @staticmethod
    def _format_tach(result) -> str:
        # response payload: [count, rpm0_hi, rpm0_lo, ...] (16-bit big-endian per fan; phase 2)
        result_str = MctpCmd.to_hex_str(result)
        if result:
            count = result[0]
            result_str += "\n--------------------------------------------------"
            for i in range(count):
                rpm = int.from_bytes(
                    bytes(result[1 + i * 2 : 3 + i * 2]), byteorder="big"
                )
                result_str += f"\nTACH[{i}] = {rpm} RPM"
        return result_str


HANDLER_DICT = {
    "raw_command": RawCommandHandler(),
    "get_version": GetVersionHandler(),
    "scan_i2c": ScanI2cHandler(),
    "read_bridge_latency": BridgeLatencyHandler(),
    "selftest": SelfTestHandler(),
    "read_gpio": ReadGpioHandler(),
    "read_gpio_v2": ReadGpioV2Handler(),
    "write_gpio": WriteGpioHandler(),
    "fan_control": FanControlHandler(),
    "download_log": DownloadLogHandler(),
    "read_devik_csr": ReadDevIkCsrHandler(),
    "program_cert": ProgramCertHandler(),
    "debugtoken_install": DebugTokenInstallHandler(),
    "debugtoken_erase": DebugTokenEraseHandler(),
    "debugtoken_query": DebugTokenQueryHandler(),
    "bgcopy_disable": BgcopyDisableHandler(),
    "bgcopy_enable": BgcopyEnableHandler(),
    "bgcopy_enable_one_shot": BgcopyEnableOneShotHandler(),
    "bgcopy_disable_one_shot": BgcopyDisableOneShotHandler(),
    "bgcopy_init": BgcopyInitHandler(),
    "bgcopy_status": BgcopyStatusHandler(),
    "bgcopy_progress": BgcopyProgressHandler(),
    "bgcopy_pending": BgcopyPendingHandler(),
    "download_coverage": DownloadCoverageHandler(),
}


def main():
    # parse argument
    parser = argparse.ArgumentParser(
        description=f"NVIDIA MCTP VDM Utility v{APP_VERSION}"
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
        if output == "Canceled":
            exit_code = 1
    except MctpVdmCmd.CcError as e:
        if args.cmd == "program_cert" and e.cc == 0x01:
            print(f"{MctpCmd.to_hex_str(e.res_pkt)}")
            status = ProgramCertHandler.decode_program_cert_status(e.res_pkt[11])
            print(f"Program cert failed: {status}")
            # "AlreadyExists" is not an error, should return exit code 0
            if status == "AlreadyExists":
                e.exit_code = 0
        else:
            print(f"[main] Error: {e}")
        exit_code = e.exit_code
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
