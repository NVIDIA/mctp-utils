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
import json
import logging
import os
import random
import sys
import traceback
import typing
from pathlib import Path
from typing import List

if __name__ == "__main__" and __package__ is None:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import mctp_utils.lib.spdm_cert_utils as cert_util

try:
    from importlib.metadata import version as _v

    APP_VERSION = _v("mctp-utils")
except Exception:
    APP_VERSION = "0.0.0+unknown"
from mctp_utils.lib.enums.mctp_enums import IntEnumStr
from mctp_utils.lib.exception import MctpException
from mctp_utils.lib.format_utils import ByteFormatter
from mctp_utils.lib.mctp import MctpCmd, MctpSpdmCmd, SmbClient, SocketClient, TCPClient
from mctp_utils.lib.mctp_server import MctpAppServer, MctpTCPServer
from mctp_utils.lib.transport_layer import MctpMQTransportLayer, MctpUsbTransportLayer

MESSAGE_TYPE = 0x05

## for request usage
# field value : [value definition, value description]
CERT_CAP_DEF = {
    0: [
        "DIGESTS_CERTIFICATE_NOT_SUPPORTED",
        "Not support DIGESTS and CERTIFICATE messages",
    ],
    1: ["DIGESTS_CERTIFICATE_SUPPORTED", "Support DIGESTS and CERTIFICATE messages"],
}
# field value : [value definition, value description]
CHAL_CAP_DEF = {
    0: ["CHALLENGE_AUTH_NOT_SUPPORTED", "Not support supports CHALLENGE_AUTH message"],
    1: ["CHALLENGE_AUTH_SUPPORTED", "support CHALLENGE_AUTH message"],
}
# field value : [value definition, value description]
MEAS_CAP_DEF = {
    0: ["MEASUREMENTS_NOT_SUPPORTED", "Not support MEASUREMENTS response"],
    1: [
        "MEASUREMENTS_SUPPORTED_NO_SIGNATURE",
        "Support MEASUREMENTS response but cannot perform signature generation",
    ],
    2: [
        "MEASUREMENTS_SUPPORTED_SIGNATURE",
        "Support MEASUREMENTS response and can generate signatures",
    ],
    3: ["RESERVED", "RESERVED"],
}
# field value : [value definition, value description]
MEAS_FRESH_CAP_DEF = {
    0: [
        "MEASUREMENTS_NOT_FRESH",
        "MEASUREMENTS returned maybe computed during the last Responder's reset",
    ],
    1: ["MEASUREMENTS_FRESH", "Always return fresh MEASUREMENTS"],
}
CAPABILITIES_V11_REQ_RES_FLAGS_BYTE0_DEF = {
    # field: [[bit positions], {field value : [value definition, value description]}, field description]
    "RESERVED": [[0], {0: ["", ""]}, "RESERVED"],
    "CERT_CAP": [[1], CERT_CAP_DEF, "CERT_CAP"],
    "CHAL_CAP": [[2], CHAL_CAP_DEF, "CHAL_CAP"],
    "MEAS_CAP": [range(3, 5), MEAS_FRESH_CAP_DEF, "MEAS_CAP"],
    "MEAS_FRESH_CAP": [[5], MEAS_FRESH_CAP_DEF, "MEAS_FRESH_CAP"],
}
ALGORITHMS_V11_REQ_RES_BASE_HASH_ALGO_BYTE0_DEF = {
    # field: [[bit positions], field description]
    "TPM_ALG_SHA_256": [[0], "TPM_ALG_SHA_256", 32],
    "TPM_ALG_SHA_384": [[1], "TPM_ALG_SHA_384", 48],
    "TPM_ALG_SHA_512": [[2], "TPM_ALG_SHA_512", 64],
    "TPM_ALG_SHA3_256": [[3], "TPM_ALG_SHA3_256", 32],
    "TPM_ALG_SHA3_384": [[4], "TPM_ALG_SHA3_384", 48],
    "TPM_ALG_SHA3_512": [[5], "TPM_ALG_SHA3_512", 64],
    "RESERVED": [range(6, 8), "RESERVED", 0],
}
ALGORITHMS_V11_REQ_RES_BASE_ASYM_ALGO_BYTE0_DEF = {
    # field: [[bit positions], field description]
    "TPM_ALG_RSASSA_2048": [[0], "TPM_ALG_RSASSA_2048 where S=256", 256],
    "TPM_ALG_RSAPSS_2048": [[1], "TPM_ALG_RSAPSS_2048 where S=256", 256],
    "TPM_ALG_RSASSA_3072": [[2], "TPM_ALG_RSASSA_3072 where S=384", 384],
    "TPM_ALG_RSAPSS_3072": [[3], "TPM_ALG_RSAPSS_3072 where S=384", 384],
    "TPM_ALG_ECDSA_ECC_NIST_P256": [
        [4],
        "TPM_ALG_ECDSA_ECC_NIST_P256 where S=64 (32-byte r followed by 32-bytes)",
        64,
    ],
    "TPM_ALG_RSASSA_4096": [[5], "TPM_ALG_RSASSA_4096 where S=512", 512],
    "TPM_ALG_RSAPSS_4096": [[6], "TPM_ALG_RSAPSS_4096 where S=512", 512],
    "TPM_ALG_ECDSA_ECC_NIST_P384": [
        [7],
        "TPM_ALG_ECDSA_ECC_NIST_P384 where S=96 (48-byte r followed by 48-bytes)",
        96,
    ],
}


class SpdmContext(object):
    def __init__(self, context_file: str) -> None:
        self.context_file = context_file
        self.responder_version_list: list[int] = []
        self.responder_base_hash_selected = None
        self.responder_digests = {f"slot_{i}": [] for i in range(8)}
        self.responder_certfication_chains = {f"slot_{i}": [] for i in range(8)}
        self.requester_L2: list[int] = []
        return

    def save_status(self) -> None:
        save_content = {
            "responder_version_list": self.responder_version_list,
            "responder_base_hash_selected": self.responder_base_hash_selected,
            "responder_digests": self.responder_digests,
            "responder_certfication_chains": self.responder_certfication_chains,
            "requester_L2": self.requester_L2,
            "VCA": self.VCA,
        }
        with open(self.context_file, "w", encoding="UTF-8") as f:
            json.dump(save_content, f)

    def load_status(self) -> None:
        if os.path.isfile(self.context_file):
            with open(self.context_file, "r", encoding="UTF-8") as f:
                load_content = json.loads(f.read())
            for key, value in load_content.items():
                self.__setattr__(key, value)

    def reset_context(self) -> None:
        self.responder_version_list = []
        self.responder_base_hash_selected = None
        self.responder_digests = {f"slot_{i}": [] for i in range(8)}
        self.responder_certfication_chains = {f"slot_{i}": [] for i in range(8)}
        self.requester_L2 = []
        self.VCA = []
        self.save_status()
        return

    def update_VCA(self, append_message: list[typing.Union[int, list[int]]]):
        for message in append_message:
            if isinstance(message, (list, tuple)):
                self.VCA.extend(message)
            elif isinstance(message, int):
                self.VCA.append(message)
            else:
                raise ValueError(f"Invalid message type: {type(message)}")
        self.save_status()
        return

    def get_VCA(self) -> list[int]:
        self.load_status()
        return self.VCA

    def update_responder_digests(self, index: int, data: list) -> None:
        self.responder_digests[f"slot_{index}"] = data
        self.save_status()
        return

    def append_version_list(self, version: int):
        self.responder_version_list.append(version)
        self.save_status()
        return

    def update_responder_base_hash_sel(self, hash_algo: str):
        self.responder_base_hash_selected = hash_algo
        self.save_status()

    def get_responder_base_hash_sel(self) -> str:
        self.load_status()
        return self.responder_base_hash_selected

    def vaild_slot_id(self, slot_id: typing.Union[int, str]) -> bool:
        self.load_status()
        return len(self.responder_digests[f"slot_{slot_id}"]) > 0

    def update_certificate_chain(self, slot_id: int, cert: list[int]):
        self.responder_certfication_chains[f"slot_{slot_id}"] = cert
        self.save_status()

    def get_certificate_chain(self, slot_id: int) -> List[int]:
        self.load_status()
        return self.responder_certfication_chains[f"slot_{slot_id}"]

    def update_measurement_L2(self, meas: list[int]):
        self.requester_L2 = meas
        self.save_status()

    def get_measurement_L2(self) -> List[int]:
        self.load_status()
        return self.requester_L2

    def get_used_spdm_version(self, spdm_version: str | None = None) -> int:
        self.load_status()
        if len(self.responder_version_list) == 0:
            return 0x10
        if spdm_version is None:
            return self.responder_version_list[0]
        if spdm_version == "1.1" and 0x11 in self.responder_version_list:
            return 0x11
        if spdm_version == "1.2" and 0x12 in self.responder_version_list:
            return 0x12
        raise ValueError(
            f"SPDM version {spdm_version} is not supported by the responder"
        )


class SPDMRequestCode(IntEnumStr):
    GET_DIGESTS = 0x81
    GET_CERTIFICATE = 0x82
    CHALLENGE = 0x83
    GET_VERSION = 0x84
    CHUNK_SEND = 0x85
    CHUNK_GET = 0x86
    GET_ENDPOINT_INFO = 0x87
    GET_MEASUREMENTS = 0xE0
    GET_CAPABILITIES = 0xE1
    GET_SUPPORTED_EVENT_TYPES = 0xE2
    NEGOTIATE_ALGORITHMS = 0xE3
    KEY_EXCHANGE = 0xE4
    FINISH = 0xE5
    PSK_EXCHANGE = 0xE6
    PSK_FINISH = 0xE7
    HEARTBEAT = 0xE8
    KEY_UPDATE = 0xE9
    GET_ENCAPSULATED_REQUEST = 0xEA
    DELIVER_ENCAPSULATED_RESPONSE = 0xEB
    END_SESSION = 0xEC
    GET_CSR = 0xED
    SET_CERTIFICATE = 0xEE
    GET_MEASUREMENT_EXTENSION_LOG = 0xEF
    SUBSCRIBE_EVENT_TYPES = 0xF0
    SEND_EVENT = 0xF1
    GET_KEY_PAIR_INFO = 0xFC
    SET_KEY_PAIR_INFO = 0xFD
    VENDOR_DEFINED_REQUEST = 0xFE
    RESPOND_IF_READY = 0xFF


class SPDMResponseCode(IntEnumStr):
    DIGESTS = 0x01
    CERTIFICATE = 0x02
    CHALLENGE_AUTH = 0x03
    VERSION = 0x04
    CHUNK_SEND_ACK = 0x05
    CHUNK_RESPONSE = 0x06
    ENDPOINT_INFO = 0x07
    MEASUREMENTS = 0x60
    CAPABILITIES = 0x61
    SUPPORTED_EVENT_TYPES = 0x62
    ALGORITHMS = 0x63
    KEY_EXCHANGE_RSP = 0x64
    FINISH_RSP = 0x65
    PSK_EXCHANGE_RSP = 0x66
    PSK_FINISH_RSP = 0x67
    HEARTBEAT_ACK = 0x68
    KEY_UPDATE_ACK = 0x69
    ENCAPSULATED_REQUEST = 0x6A
    ENCAPSULATED_RESPONSE_ACK = 0x6B
    END_SESSION_ACK = 0x6C
    CSR = 0x6D
    SET_CERTIFICATE_RSP = 0x6E
    MEASUREMENT_EXTENSION_LOG = 0x6F
    SUBSCRIBE_EVENT_TYPES_ACK = 0x70
    EVENT_ACK = 0x71
    KEY_PAIR_INFO = 0x7C
    SET_KEY_PAIR_INFO_ACK = 0x7D
    VENDOR_DEFINED_RESPONSE = 0x7E
    ERROR = 0x7F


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

    @staticmethod
    def gen_byte_field_elem(
        position: list[int],
        name: str,
        byte_def: typing.Union[None, dict] = None,
        bit_def: typing.Union[None, dict] = None,
        bit_field: typing.Union[None, list[dict]] = None,
        value_type: str = "hex",
        endian: str = "big",
    ) -> dict:
        ret: dict = {}
        ret["position"] = position
        ret["name"] = name
        ret["byte_def"] = byte_def
        ret["bit_def"] = bit_def
        ret["bit_field"] = bit_field
        ret["value_type"] = value_type
        ret["endian"] = endian
        return ret


class Handler:
    @staticmethod
    def add_arguments(parser) -> None:
        ...

    def handle(self, client: SocketClient, args) -> str:
        ...


class RawCommandHandler(Handler):
    class RawCmd(MctpCmd):
        def _req(self, **args) -> tuple[int, list[int]]:
            return args["data"]

    @staticmethod
    def add_arguments(parser) -> None:
        parser.add_argument("data", nargs="+", help="Raw data which separated by space")

    def handle(self, client: SocketClient, args) -> str:
        print(f'Raw Command: {" ".join([f"{int(x, 0):02X}" for x in args.data])}')
        result = self.RawCmd(client).execute(data=[int(x, 0) for x in args.data])
        result_str = MctpCmd.to_hex_str(result)
        return result_str


class GetVersionHandler(Handler):
    class GetVersion(MctpSpdmCmd):
        def __init__(self, client: SocketClient, spdm_context: SpdmContext):
            super().__init__(client)
            self.spdm_context = spdm_context

        # SPDMVersion V1.0 = 0x10
        # RequestCode GET_VERSION
        # Param1, Param2 Reserved = 0
        def _req(self, **args) -> tuple[int, int, list[int]]:
            self.spdm_context.reset_context()
            cmd_message = (
                self.spdm_context.get_used_spdm_version(args.get("spdm_version")),
                SPDMRequestCode.GET_VERSION,
                [0x00, 0x00],
            )
            # append the command message to VCA
            self.spdm_context.update_VCA(cmd_message)
            return cmd_message

    result_byte_field = [
        {"position": [0], "name": "SPDM Version", "byte_def": None, "bit_field": None},
        {"position": [1], "name": "Response Code", "byte_def": None, "bit_field": None},
        {"position": [2], "name": "Param 1", "byte_def": None, "bit_field": None},
        {"position": [3], "name": "Param 2", "byte_def": None, "bit_field": None},
        {"position": [4], "name": "Reserved", "byte_def": None, "bit_field": None},
        {
            "position": [5],
            "name": "Version Number Entry Count",
            "byte_def": None,
            "bit_field": None,
            "value_type": "dec",
        },
    ]

    result_version_bit_field = [
        {
            "position": [12, 15],
            "name": "Major Version",
            "bit_def": None,
            "value_type": "dec",
        },
        {
            "position": [8, 11],
            "name": "Minor Version",
            "bit_def": None,
            "value_type": "dec",
        },
        {
            "position": [4, 7],
            "name": "Update Version Number",
            "bit_def": None,
            "value_type": "dec",
        },
        {"position": [0, 3], "name": "Alpha", "bit_def": None, "value_type": "dec"},
    ]

    @staticmethod
    def add_arguments(parser) -> None:
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )

    def handle(self, client: SocketClient, spdm_context: SpdmContext, args) -> str:  # type: ignore[override]
        print("Get SPDM Version")
        result = self.GetVersion(client, spdm_context).execute(
            spdm_version=args.spdm_version
        )
        ## append the result to VCA
        spdm_context.update_VCA(result)
        result_str = MctpCmd.to_hex_str(result)
        # save the versions provide by spdm library
        number_of_version_entry = int.from_bytes(result[5:6], byteorder="big")
        for i in range(number_of_version_entry):
            entry_value = int.from_bytes(result[6 + i * 2 : 6 + 2 + i * 2], "little")
            major_version = (entry_value >> 12) & (2 ** len(range(12, 16)) - 1)
            minor_version = (entry_value >> 8) & (2 ** len(range(8, 12)) - 1)
            spdm_context.append_version_list((major_version * 16) + minor_version)

        if args.format:
            number_of_version_entry = int.from_bytes(result[5:6], byteorder="big")
            result_str += "\nSPDM library support {:d} versions\n".format(
                number_of_version_entry
            )
            for i in range(number_of_version_entry):
                entry_value = int.from_bytes(
                    result[6 + i * 2 : 6 + 2 + i * 2], "little"
                )
                major_version = (entry_value >> 12) & (2 ** len(range(12, 16)) - 1)
                minor_version = (entry_value >> 8) & (2 ** len(range(8, 12)) - 1)
                update_version_number = (entry_value >> 4) & (2 ** len(range(4, 8)) - 1)
                alpha = (entry_value >> 0) & (2 ** len(range(0, 4)) - 1)
                result_str += "Support version {:d}: {:d}.{:d}.{:d}.{:d}\n".format(
                    number_of_version_entry,
                    major_version,
                    minor_version,
                    update_version_number,
                    alpha,
                )
                self.result_byte_field.append(
                    Formatter.gen_byte_field_elem(
                        [6 + i * 2, 6 + 2 + i * 2 - 1],
                        "SPDM Version ",
                        bit_field=self.result_version_bit_field,
                        endian="little",
                    )
                )

            result_str += Formatter.format_result(result, self.result_byte_field)
            result_str += "\n--------------------------------------------------\n"
        return result_str


class GetCapabilitiesHandler(Handler):
    class GetCapabilities(MctpSpdmCmd):
        def __init__(self, client, spdm_context):
            super().__init__(client)
            self.spdm_context = spdm_context

        # req_message[0] SPDMVersion V1.1 = 0x11
        # req_message[1] RequestResponseCode GET_CAPABILITIES = 0xE1
        # res_message[2:4] Param1, Param2 Reserved = 0
        # req_message[5] CTExponent = 0
        # req_message[6:7] Reserved = 0
        # req_message[8:11] Flags
        # req_message[12:15] DataTransferSize = 0x00001000 = 1048576 (For Spdm 1.2)
        # req_message[16:19] MaxSPDMmsgSize = 0x00001000 = 1048576 (For Spdm 1.2)
        def _req(self, **args) -> tuple[int, int, list[int]]:
            spdm_version = self.spdm_context.get_used_spdm_version(
                args.get("spdm_version")
            )
            flags_byte_value = 0
            set_field_value_id_list = [
                "DIGESTS_CERTIFICATE_SUPPORTED",
                "CHALLENGE_AUTH_SUPPORTED",
            ]
            for (
                key,
                flags_field_def_list,
            ) in CAPABILITIES_V11_REQ_RES_FLAGS_BYTE0_DEF.items():
                bit_positions = flags_field_def_list[0]
                field_def_dict = flags_field_def_list[1]
                for field_def_value, field_def_list in field_def_dict.items():
                    field_def_id = field_def_list[0]
                    if field_def_id in set_field_value_id_list:
                        flags_byte_value = flags_byte_value | (
                            field_def_value << bit_positions[0]
                        )
            # construct the command message
            data_transfer_size = 1048576
            max_spdm_msg_size = 1048576
            cmd_message = (
                spdm_version,
                SPDMRequestCode.GET_CAPABILITIES,
                [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, flags_byte_value, 0x00, 0x00, 0x00]
                + (
                    list(
                        data_transfer_size.to_bytes(4, byteorder="little")
                        + max_spdm_msg_size.to_bytes(4, byteorder="little")
                    )  # Spdm 1.2
                    if spdm_version >= 0x12  # Spdm 1.2
                    else []
                ),
            )
            ## append the command message to VCA
            self.spdm_context.update_VCA(cmd_message)
            return cmd_message

    flag_bit_field = [
        {"position": [0], "name": "CACHE_CAP", "bit_def": None, "value_type": "dec"},
        {"position": [1], "name": "CERT_CAP", "bit_def": None, "value_type": "dec"},
        {"position": [2], "name": "CHAL_CAP", "bit_def": None, "value_type": "dec"},
        {
            "position": [3, 4],
            "name": "MEAS_CAP",
            "bit_def": {
                0b00: "The Responder shall not support MEASUREMENTS response capabilities.",
                0b01: "The Responder shall support MEASUREMENTS response but cannot perform signature generation for this response.",
                0b10: "The Responder shall support MEASUREMENTS response and can generate signatures for this response.",
                0b11: "Reserved.",
            },
            "value_type": "dec",
        },
        {
            "position": [5],
            "name": "MEAS_FRESH_CAP",
            "bit_def": None,
            "value_type": "dec",
        },
        {"position": [6], "name": "ENCRYPT_CAP", "bit_def": None, "value_type": "dec"},
        {"position": [7], "name": "MAC_CAP", "bit_def": None, "value_type": "dec"},
        {"position": [8], "name": "MUT_AUTH_CAP", "bit_def": None, "value_type": "dec"},
        {"position": [9], "name": "KEY_EX_CAP", "bit_def": None, "value_type": "dec"},
        {
            "position": [10, 11],
            "name": "PSK_CAP",
            "bit_def": {
                0b00: "Responder shall not support Pre-Shared Key capabilities.",
                0b01: "Responder shall support Pre-Shared Key but does not provide ResponderContext for session key derivation.",
                0b10: "Responder shall support Pre-Shared Key and provides ResponderContext for session key derivation.",
                0b11: "Reserved.",
            },
            "value_type": "dec",
        },
        {"position": [12], "name": "ENCAP_CAP", "bit_def": None, "value_type": "dec"},
        {"position": [13], "name": "HBEAT_CAP", "bit_def": None, "value_type": "dec"},
        {"position": [14], "name": "KEY_UPD_CAP", "bit_def": None, "value_type": "dec"},
        {
            "position": [15],
            "name": "HANDSHAKE_IN_THE_CLEAR_CAP",
            "bit_def": None,
            "value_type": "dec",
        },
        {
            "position": [16],
            "name": "PUB_KEY_ID_CAP",
            "bit_def": None,
            "value_type": "dec",
        },
        {"position": [17], "name": "CHUNK_CAP", "bit_def": None, "value_type": "dec"},
        {
            "position": [18],
            "name": "ALIAS_CERT_CAP",
            "bit_def": None,
            "value_type": "dec",
        },
        {
            "position": [19],
            "name": "SET_CERT_CAP",
            "bit_def": None,
            "value_type": "dec",
        },
        {"position": [20], "name": "CSR_CAP", "bit_def": None, "value_type": "dec"},
        {
            "position": [21],
            "name": "CERT_INSTALL_RESET_CAP",
            "bit_def": None,
            "value_type": "dec",
        },
        {
            "position": [22, 23],
            "name": "EP_INFO_CAP",
            "bit_def": {
                0b00: "The Responder shall not support ENDPOINT_INFO response capabilities.",
                0b01: "The Responder shall support the ENDPOINT_INFO response but cannot perform signature generation for this response.",
                0b10: "The Responder shall support the ENDPOINT_INFO response and can generate signatures for this response.",
                0b11: "Reserved.",
            },
            "value_type": "dec",
        },
        {"position": [24], "name": "MEL_CAP", "bit_def": None, "value_type": "dec"},
        {"position": [25], "name": "EVENT_CAP", "bit_def": None, "value_type": "dec"},
        {
            "position": [26, 27],
            "name": "MULTI_KEY_CAP",
            "bit_def": {
                0b00: "Responder shall not support Multiple Asymmetric Key capabilities.",
                0b01: "Responder shall only support Multiple Asymmetric Key capabilities.",
                0b10: "Responder shall support Multiple Asymmetric Key capabilities, and Requester can use ResponderMultiKeyConn as Multiple Asymmetric Key Negotiation describes.",
                0b11: "Reserved.",
            },
            "value_type": "dec",
        },
        {
            "position": [28],
            "name": "GET_KEY_PAIR_INFO_CAP",
            "bit_def": None,
            "value_type": "dec",
        },
        {
            "position": [29],
            "name": "SET_KEY_PAIR_INFO_CAP",
            "bit_def": None,
            "value_type": "dec",
        },
        {
            "position": [30, 31],
            "name": "Reserved",
            "bit_def": None,
            "value_type": "dec",
        },
    ]

    result_byte_field = [
        {"position": [0], "name": "SPDM Version", "byte_def": None, "bit_field": None},
        {"position": [1], "name": "Response Code", "byte_def": None, "bit_field": None},
        {"position": [2], "name": "Param 1", "byte_def": None, "bit_field": None},
        {"position": [3], "name": "Param 2", "byte_def": None, "bit_field": None},
        {"position": [4], "name": "Reserved", "byte_def": None, "bit_field": None},
        {
            "position": [5],
            "name": "CTExponent",
            "byte_def": None,
            "bit_field": None,
            "value_type": "dec",
        },
        {"position": [6, 7], "name": "Reserved", "byte_def": None, "bit_field": None},
        {
            "position": [8, 11],
            "name": "Flag",
            "byte_def": None,
            "bit_field": flag_bit_field,
            "endian": "little",
        },
    ]

    @staticmethod
    def add_arguments(parser) -> None:
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )

    def handle(self, client: SocketClient, spdm_context: SpdmContext, args) -> str:
        print("Get Capabilities")
        result = self.GetCapabilities(client, spdm_context).execute(
            spdm_version=args.spdm_version
        )
        ## append the result to VCA
        spdm_context.update_VCA(result)
        result_str = MctpCmd.to_hex_str(result)
        if args.format:
            # calculate the ct time
            ct_exponent_time = 2 ** (int.from_bytes(result[5:6], byteorder="big"))
            self.result_byte_field[5]["name"] = (
                self.result_byte_field[5]["name"] + f" {ct_exponent_time} µs"
            )

            result_str += Formatter.format_result(result, self.result_byte_field)
            result_str += "\n--------------------------------------------------\n"
        return result_str


class GetNegotiateAlgorithmsHandler(Handler):
    class GetNegotiateAlgorithms(MctpSpdmCmd):
        def __init__(self, client, spdm_context):
            super().__init__(client)
            self.spdm_context = spdm_context

        def _req(self, **args) -> tuple[int, int, list[int]]:
            # req_message[0] SPDMVersion V1.1 = 0x11
            # req_message[1] RequestResponseCode NEGOTIATE_ALGORITHMS = 0xE3
            # res_message[2] Param1 = 0, Number of algorithms structure tables in this request using ReqAlgStruct
            # res_message[3] Param2 = 0, Reserved
            # res_message[4:5] Length = 32, Length of the entire request message
            # req_message[6] MeasurementSpecification = 1, Bit 0=DMTF, follows DMTF measurment spec
            # req_message[7] Reserved = 0
            # req_message[8:11] BaseAsymAlgo = 0x80, TPM_ALG_ECDSA_ECC_NIST_P384 where S=96
            # req_message[12:15] BaseHashAlgo = 0x02, TPM_ALG_SHA_384
            # req_message[16:27] Reserved = 0
            # req_message[28] ExtAsymCount = 0
            # req_message[29] ExtHashCount = 0
            # req_message[30:31] Reserved = 0
            # req_message[32:] absent per above parameters
            # parameter values from TestSpdmResponderDeviceRawTestCase12 :
            base_asym_algo_0 = 0
            base_hash_algo = 0
            set_base_asym_algo_0_id_list = ["TPM_ALG_ECDSA_ECC_NIST_P384"]
            set_base_hash_algo_id_list = ["TPM_ALG_SHA_384"]
            for set_algo in set_base_asym_algo_0_id_list:
                algo_def = ALGORITHMS_V11_REQ_RES_BASE_ASYM_ALGO_BYTE0_DEF.get(
                    set_algo, None
                )
                if algo_def:
                    bit_positions = algo_def[0]
                    for i in bit_positions:
                        base_asym_algo_0 = base_asym_algo_0 | (1 << i)
            for set_algo in set_base_hash_algo_id_list:
                algo_def = ALGORITHMS_V11_REQ_RES_BASE_HASH_ALGO_BYTE0_DEF.get(
                    set_algo, None
                )
                if algo_def:
                    bit_positions = algo_def[0]
                    for i in bit_positions:
                        base_hash_algo = base_hash_algo | (1 << i)
            req_message = [
                self.spdm_context.get_used_spdm_version(args.get("spdm_version")),
                SPDMRequestCode.NEGOTIATE_ALGORITHMS,
                0x00,
                0x00,
                0x00,
                0x00,
                0x01,
                0x00,
                base_asym_algo_0,
                0x00,
                0x00,
                0x00,
                base_hash_algo,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
            ]
            req_message[4] = len(req_message) & (2 ** len(range(0, 8)) - 1)
            req_message[5] = (len(req_message) >> 8) & (2 ** len(range(8, 16)) - 1)

            cmd_message = (req_message[0], req_message[1], req_message[2:])
            # append the command message to VCA
            self.spdm_context.update_VCA(cmd_message)
            return cmd_message

    result_byte_field = [
        {"position": [0], "name": "SPDM Version", "byte_def": None, "bit_field": None},
        {"position": [1], "name": "Response Code", "byte_def": None, "bit_field": None},
        {"position": [2], "name": "Param 1", "byte_def": None, "bit_field": None},
        {"position": [3], "name": "Param 2", "byte_def": None, "bit_field": None},
        {"position": [4, 5], "name": "Length", "byte_def": None, "bit_field": None},
        {
            "position": [6],
            "name": "MeasurementSpecificationSel",
            "byte_def": None,
            "bit_field": None,
        },
        {
            "position": [7],
            "name": "OtherParamsSelection",
            "byte_def": None,
            "bit_field": None,
        },
        {
            "position": [8, 11],
            "name": "MeasurementHashAlgo",
            "byte_def": None,
            "bit_field": None,
        },
        {
            "position": [12, 15],
            "name": "BaseAsymSel",
            "byte_def": None,
            "bit_field": None,
        },
        {
            "position": [16, 19],
            "name": "BaseHashSel",
            "byte_def": None,
            "bit_field": None,
        },
        {"position": [20, 30], "name": "Reserved", "byte_def": None, "bit_field": None},
        {
            "position": [31],
            "name": "MELspecificationSel",
            "byte_def": None,
            "bit_field": None,
        },
        {
            "position": [32],
            "name": "ExtAsymSelCount",
            "byte_def": None,
            "bit_field": None,
        },
        {
            "position": [33],
            "name": "ExtHashSelCount",
            "byte_def": None,
            "bit_field": None,
        },
        {"position": [34, 35], "name": "Reserved", "byte_def": None, "bit_field": None},
        {
            "position": [36, 128],
            "name": "ExtAsymSel + ExtHashSel + RespAlgStruct",
            "byte_def": None,
            "bit_field": None,
        },
    ]

    @staticmethod
    def add_arguments(parser) -> None:
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )

    def handle(self, client: SocketClient, spdm_context: SpdmContext, args) -> str:
        print("Negotiate Algorithms")
        result = self.GetNegotiateAlgorithms(client, spdm_context).execute(
            spdm_version=args.spdm_version
        )
        # append the result to VCA
        spdm_context.update_VCA(result)
        result_str = MctpCmd.to_hex_str(result)

        # Save negotiated base hash algorithm
        rsp_bash_hash_sel = int.from_bytes(bytearray(result[16:20]), byteorder="little")
        for hash_algo in ALGORITHMS_V11_REQ_RES_BASE_HASH_ALGO_BYTE0_DEF:
            algo_attr = ALGORITHMS_V11_REQ_RES_BASE_HASH_ALGO_BYTE0_DEF.get(
                hash_algo, None
            )
            hash_bit_position = 0
            for i in algo_attr[0]:
                hash_bit_position |= 1 << i
            if hash_bit_position == rsp_bash_hash_sel:
                spdm_context.update_responder_base_hash_sel(hash_algo)
                break

        if args.format:
            result_str += Formatter.format_result(result, self.result_byte_field)
            result_str += "\n--------------------------------------------------\n"
        return result_str


class GetDigestsHandler(Handler):
    class GetDigests(MctpSpdmCmd):
        def __init__(self, client, spdm_context):
            super().__init__(client)
            self.spdm_context = spdm_context

        def _req(self, **args) -> tuple[int, int, list[int]]:
            # req_message[0] SPDMVersion V1.1 = 0x11
            # req_message[1] RequestResponseCode GET_DIGESTS = 0x81
            # res_message[2] Param1 = 0, Reserved
            # res_message[3] Param2 = 0, Reserved
            req_message = [
                self.spdm_context.get_used_spdm_version(args.get("spdm_version")),
                SPDMRequestCode.GET_DIGESTS,
                0x00,
                0x00,
            ]
            return req_message[0], req_message[1], req_message[2:]

    param2_bit_field = [
        {"position": [0, 7], "name": "Slot Mask", "bit_def": None, "value_type": "dec"},
    ]

    result_byte_field = [
        {"position": [0], "name": "SPDM Version", "byte_def": None, "bit_field": None},
        {"position": [1], "name": "Response Code", "byte_def": None, "bit_field": None},
        {"position": [2], "name": "Param 1", "byte_def": None, "bit_field": None},
        {
            "position": [3],
            "name": "Param 2",
            "byte_def": None,
            "bit_field": param2_bit_field,
        },
    ]

    @staticmethod
    def add_arguments(parser) -> None:
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )

    def handle(self, client: SocketClient, spdm_context: SpdmContext, args) -> str:
        print("Get Digests")
        result = self.GetDigests(client, spdm_context).execute(
            spdm_version=args.spdm_version
        )
        result_str = MctpCmd.to_hex_str(result)

        number_of_slot = 0
        for i in range(8):
            if (int.from_bytes(result[3:4], "big") >> i) & 0x1:
                byte_field_ele = Formatter.gen_byte_field_elem(
                    position=[
                        4 + number_of_slot * 48,
                        4 + (number_of_slot + 1) * 48 - 1,
                    ],
                    name=f"Digest of slot {i}",
                )
                spdm_context.update_responder_digests(
                    i, result[4 + number_of_slot * 48 : 4 + (number_of_slot + 1) * 48]
                )
                self.result_byte_field.append(byte_field_ele)
                number_of_slot = number_of_slot + 1

        if args.format:
            result_str += Formatter.format_result(result, self.result_byte_field)
            result_str += "\n--------------------------------------------------\n"
        return result_str


class GetCertificateHandler(Handler):
    class GetCertificate(MctpSpdmCmd):
        def __init__(self, client, spdm_context):
            super().__init__(client)
            self.spdm_context = spdm_context

        def _req(self, **args) -> tuple[int, int, list[int]]:
            # req_message[0] SPDMVersion V1.1 = 0x11
            # req_message[1] RequestResponseCode GET_CERTIFICATE = 0x82
            # res_message[2] Param1 = 0, bit 0~3 is the slot index (0~7)
            # res_message[3] Param2 = 0, Reserved
            # res_message[4:5] the offset of certificate chain on the slot
            # res_message[6:7] length of certificate chain want to request 0xffff means that request entire certificate chain on the slot
            slot_id = int(args["args"].slot)
            if self.spdm_context.vaild_slot_id(slot_id) is False:
                print("Invalid slot of certificate, but this command will continue.")

            req_message = [
                self.spdm_context.get_used_spdm_version(args["args"].spdm_version),
                SPDMRequestCode.GET_CERTIFICATE,
                0x00 + slot_id,
                0x00,
                args["offset"] & 0xFF,
                (args["offset"] & 0xFF00) >> 8,
                args["chunk_size"] & 0x00FF,
                (args["chunk_size"] & 0xFF00) >> 8,
            ]
            return req_message[0], req_message[1], req_message[2:]

    param1_bit_field = [
        {
            "position": [0, 3],
            "name": "Slot Number (0-7)",
            "bit_def": None,
            "value_type": "dec",
        },
        {"position": [4, 7], "name": "Reserved", "bit_def": None, "value_type": "dec"},
    ]

    result_byte_field = [
        {"position": [0], "name": "SPDM Version", "byte_def": None, "bit_field": None},
        {"position": [1], "name": "Response Code", "byte_def": None, "bit_field": None},
        {
            "position": [2],
            "name": "Param 1",
            "byte_def": None,
            "bit_field": param1_bit_field,
            "value_type": "dec",
        },
        {"position": [3], "name": "Param 2", "byte_def": None, "bit_field": None},
        {
            "position": [4, 5],
            "name": "PortionLength",
            "byte_def": None,
            "bit_field": None,
            "endian": "little",
            "value_type": "dec",
        },
        {
            "position": [6, 7],
            "name": "RemainderLength",
            "byte_def": None,
            "bit_field": None,
            "endian": "little",
            "value_type": "dec",
        },
        {},  # assign later in handle function
    ]

    @staticmethod
    def add_arguments(parser) -> None:
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )
        parser.add_argument(
            "--slot",
            "-s",
            default=0,
            type=int,
            help="the slot id to the certificate chain in 0-index",
        )
        parser.add_argument(
            "--offset",
            "-o",
            default=0,
            type=int,
            help="the offset of certificate chain to request",
        )
        parser.add_argument(
            "--length",
            "-l",
            default=0xFFFF,
            type=int,
            help="the length of certificate chain to request",
        )
        parser.add_argument(
            "--read_once",
            action="store_true",
            help="read certificate chain once according to the given parameter, otherwise the program will read to the end of certificate chain",
        )
        parser.add_argument(
            "--root_cert",
            type=str,
            default="",
            help="if root_cert is given the get_certificate will check both is same (file name: xxx.der)",
        )
        parser.add_argument(
            "--output",
            type=str,
            default="",
            help="output name, save the whole chain in der format",
        )

        def exist_dir(path_str):
            if path_str is None:
                return None
            path = Path(path_str)
            if not path.is_dir():
                raise argparse.ArgumentTypeError(f"Path does not exist: {path}")
            return path

        parser.add_argument(
            "--output_pem_path",
            type=exist_dir,
            default=None,
            help="output path to save certificates in pem format",
        )
        parser.add_argument(
            "--cert_prefix",
            type=str,
            default="",
            help="prefix for output certificate filenames (default: L)",
        )

    def handle(self, client: SocketClient, spdm_context: SpdmContext, args) -> str:  # type: ignore[override]
        print("Get Certificate")
        root_cert: List[int] = None
        if args.root_cert:
            with open(args.root_cert, "rb") as f:
                root_cert = [int(i, 16) for i in f.read().hex(" ").split(" ")]

        slot = int(args.slot)
        loop_count = 0
        cert_chain = []
        chunk_size = args.length
        remain_length = 1
        offset = args.offset

        while remain_length != 0:
            result = self.GetCertificate(client, spdm_context).execute(
                args=args, offset=offset, chunk_size=chunk_size
            )
            cert_chain = cert_chain + result[8:]
            remain_length = result[6] + result[7] * 256
            portion_length = result[4] + result[5] * 256
            offset += portion_length
            result_str = MctpCmd.to_hex_str(result)
            self.result_byte_field[-1] = Formatter.gen_byte_field_elem(
                position=[8, 8 + portion_length - 1], name="CertChain"
            )
            loop_count += 1
            if args.read_once:
                remain_length = 0

            if args.format:
                result_str += f"\nThe {loop_count} times of get certificate"
                result_str += Formatter.format_result(result, self.result_byte_field)
                result_str += f"\ncertificate chain remain : {remain_length} bytes\n"
                result_str += "\n--------------------------------------------------\n"
            print(result_str)

        verify_res = ""
        if args.read_once or args.offset != 0:
            print(f"{'-'*15}skip certificate chain and digest check{'-'*15}")
        else:  # only check when request complete certificate chain
            if spdm_context.vaild_slot_id(int(args.slot)) is False:
                print(
                    f"{'-'*15}certificate chain digest check fail (not found cert in slot){'-'*15}"
                )
                verify_res += (
                    "certificate chain digest check fail (not found cert in slot)\n"
                )
            elif (
                cert_util.check_digest(
                    spdm_context.responder_digests[f"slot_{slot}"], cert_chain
                )
                is False
            ):
                print(f"{'-'*15}certificate chain digest check fail{'-'*15}")
                verify_res += "certificate chain digest check fail\n"
            else:
                print(f"{'-'*15}certificate chain digest check pass{'-'*15}")
            # only update when request complete certificate chain
            spdm_context.update_certificate_chain(int(args.slot), cert_chain)

            if cert_util.verify_certificate_chain(cert_chain, root_cert) is False:
                print(f"{'-'*15}certificate chain verify fail{'-'*15}")
                verify_res += "certificate chain verify fail\n"
            else:
                print(f"{'-'*15}certificate chain verify pass{'-'*15}")
        # save the whole chain
        if args.output != "":
            with open(args.output, "wb") as f:
                f.write(
                    bytes(
                        cert_chain[
                            2
                            + 2  # Length
                            +  # Reserved
                            # Digest of the Root Certificate
                            ALGORITHMS_V11_REQ_RES_BASE_HASH_ALGO_BYTE0_DEF.get(
                                spdm_context.get_responder_base_hash_sel(), None
                            )[2] :
                        ]
                    )
                )
        if args.output_pem_path != None:
            cert_util.parse_spdm_cert_chain_into_pem(
                cert_chain, args.output_pem_path, args.cert_prefix
            )
        # in this function, the message will print at the while loop, since it may call many times
        # return the verify result for main func to set exit code based on verify result
        return verify_res


class GetMeasurementsHandler(Handler):
    _req_msg = []

    class GetMeasurements(MctpSpdmCmd):
        def __init__(self, client, spdm_context):
            super().__init__(client)
            self.spdm_context = spdm_context

        def _req(self, **args) -> tuple[int, int, list[int]]:
            # req_message[0] SPDMVersion V1.1 = 0x11
            # req_message[1] RequestResponseCode GET_MEASUREMENTS = 0xE0
            # res_message[2] Param1 = 0x01, set bit 0 for requesting measurement with signature, set bit 1 for requesting raw bit stream otherwise is hash value; others bits 2-7 are reserved.
            # res_message[3] Param2 = 0, index of measurement, 0x00 for requesting the total number of measurment index, 0xff for requesting all of the measurement value.
            # res_message[4:35] Nonce
            # res_message[36] Slot ID : bit 0:3, others bits are reserved
            no_signature = args["args"].no_signature
            measurement_index = int(args["args"].index)
            slot_id = int(args["args"].slot)
            if no_signature:  # send the measurement without request signature
                return (
                    self.spdm_context.get_used_spdm_version(args["args"].spdm_version),
                    SPDMRequestCode.GET_MEASUREMENTS,
                    [0x00, measurement_index],
                )

            nonce = [random.randint(0, 255) for i in range(32)]
            req_message = (
                [
                    self.spdm_context.get_used_spdm_version(args["args"].spdm_version),
                    SPDMRequestCode.GET_MEASUREMENTS,
                    0x01,
                    measurement_index,
                ]
                + nonce
                + [slot_id]
            )
            self._req_msg = req_message

            if self.spdm_context.vaild_slot_id(slot_id) is False:
                print("Invalid slot of certificate, but this command will continue.")

            return req_message[0], req_message[1], req_message[2:]

    param2_bit_field = [
        {
            "position": [0, 3],
            "name": "Slot Number (0-7) or the pub key was provisioned to the requester previously",
            "bit_def": None,
            "value_type": "dec",
        },
        {
            "position": [4, 5],
            "name": "Content change",
            "bit_def": None,
            "value_type": "dec",
        },
        {"position": [6, 7], "name": "Reserved", "bit_def": None, "value_type": "dec"},
    ]

    result_byte_field = [
        {"position": [0], "name": "SPDM Version", "byte_def": None, "bit_field": None},
        {"position": [1], "name": "Response Code", "byte_def": None, "bit_field": None},
        {
            "position": [2],
            "name": "Param 1 (Reserved or the total number of the measuraments)",
            "byte_def": None,
            "bit_field": None,
        },
        {
            "position": [3],
            "name": "Param 2",
            "byte_def": None,
            "bit_field": param2_bit_field,
        },
        {
            "position": [4],
            "name": "NumberOfBlock",
            "byte_def": None,
            "bit_field": None,
            "value_type": "dec",
        },
        {
            "position": [5, 7],
            "name": "MeasurementRecordLength",
            "byte_def": None,
            "bit_field": None,
            "value_type": "dec",
            "endian": "little",
        },
    ]

    @staticmethod
    def add_arguments(parser) -> None:
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=False,
            help="parse/format result",
        )
        parser.add_argument(
            "--index",
            "-i",
            type=lambda x: int(x, 0),
            default=0,
            help="the index of get measurement",
        )
        parser.add_argument(
            "--slot",
            "-s",
            default=0,
            help="the slot id to the certificate chain in 0-index",
        )
        parser.add_argument(
            "--no_signature",
            "-n",
            default=False,
            action="store_true",
            help="request the spdm measurement without the signature",
        )
        parser.add_argument(
            "--output",
            type=str,
            default="",
            help="output name, save the measurement transcript with signature",
        )

    def handle(self, client: SocketClient, spdm_context: SpdmContext, args) -> str:
        print("Get Measurements")
        req, result = self.GetMeasurements(client, spdm_context).execute(
            True, args=args
        )
        number_of_block = int.from_bytes(result[4:5], "little")
        measurement_record_length = int.from_bytes(result[5:8], "little")
        if measurement_record_length > 0:
            start_of_measurement_data = 8
            # for parser the measurement data
            for i in range(number_of_block):
                # index
                self.result_byte_field.append(
                    Formatter.gen_byte_field_elem(
                        [start_of_measurement_data, start_of_measurement_data],
                        "\tMeasurementIndex",
                        value_type="dec",
                    )
                )
                start_of_measurement_data += 1
                # specification
                self.result_byte_field.append(
                    Formatter.gen_byte_field_elem(
                        [start_of_measurement_data, start_of_measurement_data],
                        "\tMeasurementSpecification",
                    )
                )
                start_of_measurement_data += 1
                # measurement size
                self.result_byte_field.append(
                    Formatter.gen_byte_field_elem(
                        [start_of_measurement_data, start_of_measurement_data + 1],
                        "\tMeasurementSize",
                        endian="little",
                    )
                )
                start_of_measurement_data += 2
                ## Measurement in DMTF format
                self.result_byte_field.append(
                    Formatter.gen_byte_field_elem(
                        [start_of_measurement_data, start_of_measurement_data],
                        "\t\tDMTFSpecMeasurementValueType",
                    )
                )
                start_of_measurement_data += 1
                self.result_byte_field.append(
                    Formatter.gen_byte_field_elem(
                        [start_of_measurement_data, start_of_measurement_data + 1],
                        "\t\tDMTFSpecMeasurementValueSize",
                        endian="little",
                        value_type="dec",
                    )
                )
                dmtf_spec_measurement_value_size = int.from_bytes(
                    result[start_of_measurement_data : start_of_measurement_data + 2],
                    "little",
                )
                start_of_measurement_data += 2
                self.result_byte_field.append(
                    Formatter.gen_byte_field_elem(
                        [
                            start_of_measurement_data,
                            start_of_measurement_data
                            + dmtf_spec_measurement_value_size
                            - 1,
                        ],
                        "\t\tDMTFSpecMeasurementValue",
                    )
                )
                start_of_measurement_data += dmtf_spec_measurement_value_size

        # nonce
        self.result_byte_field.append(
            Formatter.gen_byte_field_elem(
                [measurement_record_length + 8, measurement_record_length + 8 + 32 - 1],
                "Nonce",
            )
        )

        self.result_byte_field.append(
            Formatter.gen_byte_field_elem(
                [
                    measurement_record_length + 8 + 32,
                    measurement_record_length + 8 + 32 + 2 - 1,
                ],
                "OpaqueDataLength",
            )
        )
        opaque_data_length = int.from_bytes(
            result[
                measurement_record_length
                + 8
                + 32 : measurement_record_length
                + 8
                + 32
                + 2
            ],
            "little",
        )
        if opaque_data_length > 0:
            self.result_byte_field.append(
                Formatter.gen_byte_field_elem(
                    [
                        measurement_record_length + 8 + 32 + 2,
                        measurement_record_length + 8 + 32 + 2 + opaque_data_length - 1,
                    ],
                    "OpaqueData",
                )
            )
        # this part is not needed if not request the signature
        if not args.no_signature:
            signature_length = (384 // 8) * 2
            self.result_byte_field.append(
                Formatter.gen_byte_field_elem(
                    [
                        measurement_record_length + 8 + 32 + 2 + opaque_data_length,
                        measurement_record_length
                        + 8
                        + 32
                        + 2
                        + opaque_data_length
                        + signature_length
                        - 1,
                    ],
                    "Signature",
                )
            )

        result_str = MctpCmd.to_hex_str(result)
        if args.format:
            result_str += Formatter.format_result(result, self.result_byte_field)
            result_str += "\n--------------------------------------------------\n"

        # start verify the signature with cert
        if not args.no_signature:
            spdm_context.update_measurement_L2(
                spdm_context.get_measurement_L2()
                + req
                + result[
                    0 : measurement_record_length + 8 + 32 + 2 + opaque_data_length
                ]
            )
            signature = result[
                measurement_record_length + 8 + 32 + 2 + opaque_data_length :
            ]
            signing_context = None
            # prepare the tbs data for signature verification
            tbs_data = spdm_context.get_measurement_L2()
            if spdm_context.get_used_spdm_version(args.spdm_version) >= 0x12:
                pre_context = [ord(i) for i in "dmtf-spdm-v1.2.*" * 4]
                post_context = [ord(i) for i in "responder-measurements signing"]
                need_blank = [0] * (100 - len(post_context) - len(pre_context))
                signing_context = pre_context + need_blank + post_context
                tbs_data = spdm_context.get_VCA() + tbs_data

            if cert_util.verify_signature(
                tbs_data,
                signing_context,
                signature,
                spdm_context.get_certificate_chain(int(args.slot)),
            ):
                result_str += f"{'-'*15}measurement signature check pass{'-'*15}"
                if args.output != "":
                    with open(args.output, "wb") as fout:
                        fout.write(bytes(spdm_context.get_measurement_L2() + signature))
                # Reset L2
                spdm_context.update_measurement_L2([])
            else:
                result_str += f"{'-'*15}measurement signature check fail{'-'*15}"
        else:
            spdm_context.update_measurement_L2(
                spdm_context.get_measurement_L2() + req + result
            )
        return result_str


class RunToNegotiateAlgorithmsHandler(Handler):
    @staticmethod
    def add_arguments(parser) -> None:
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=True,
            help="parse/format result",
        )

    def handle(self, client: SocketClient, spdm_context: SpdmContext, args) -> str:
        """Execute: get_version -> get_capabilities -> negotiate_algorithms"""

        commands = ["get_version", "get_capabilities", "negotiate_algorithms"]
        handler_dict = {
            "get_version": GetVersionHandler(),
            "get_capabilities": GetCapabilitiesHandler(),
            "negotiate_algorithms": GetNegotiateAlgorithmsHandler(),
        }

        for cmd in commands:
            print(f"\n=== Executing {cmd} ===")
            output = handler_dict[cmd].handle(client, spdm_context, args)
            print(f"{output}\n=== Executed {cmd} ===\n")
        return ""


class RunToGetMeasurementsHandler(Handler):
    @staticmethod
    def add_arguments(parser) -> None:
        # Add format argument with default=True for composite commands
        parser.add_argument(
            "--format",
            "-f",
            action="store_true",
            default=True,
            help="parse/format result",
        )

        # Add certificate-specific arguments
        parser.add_argument(
            "--slot",
            "-s",
            default=0,
            type=int,
            help="the slot id to the certificate chain in 0-index",
        )
        parser.add_argument(
            "--offset",
            "-o",
            default=0,
            type=int,
            help="the offset of certificate chain to request",
        )
        parser.add_argument(
            "--length",
            "-l",
            default=0xFFFF,
            type=int,
            help="the length of certificate chain to request",
        )
        parser.add_argument(
            "--read_once",
            action="store_true",
            help="read certificate chain once according to the given parameter, otherwise the program will read to the end of certificate chain",
        )
        parser.add_argument(
            "--root_cert",
            type=str,
            default="",
            help="if root_cert is given the get_certificate will check both is same (file name: xxx.der)",
        )
        parser.add_argument(
            "--output",
            type=str,
            default="",
            help="output name, save the whole chain in der format OR measurement transcript with signature",
        )

        def exist_dir(path_str):
            if path_str is None:
                return None
            path = Path(path_str)
            if not path.is_dir():
                raise argparse.ArgumentTypeError(f"Path does not exist: {path}")
            return path

        parser.add_argument(
            "--output_pem_path",
            type=exist_dir,
            default=None,
            help="output path to save certificates in pem format",
        )
        parser.add_argument(
            "--cert_prefix",
            type=str,
            default="",
            help="prefix for output certificate filenames (default: L)",
        )

        # Add measurement-specific arguments
        parser.add_argument(
            "--index",
            "-i",
            type=lambda x: int(x, 0),
            default=255,
            help="the index of get measurement",
        )
        parser.add_argument(
            "--no_signature",
            "-n",
            default=False,
            action="store_true",
            help="request the spdm measurement without the signature",
        )

    def handle(self, client: SocketClient, spdm_context: SpdmContext, args) -> str:
        """Execute: get_version -> get_capabilities -> negotiate_algorithms -> get_digests -> get_certificate -> get_measurements"""

        commands = [
            "get_version",
            "get_capabilities",
            "negotiate_algorithms",
            "get_digests",
            "get_certificate",
            "get_measurements",
        ]
        handler_dict = {
            "get_version": GetVersionHandler(),
            "get_capabilities": GetCapabilitiesHandler(),
            "negotiate_algorithms": GetNegotiateAlgorithmsHandler(),
            "get_digests": GetDigestsHandler(),
            "get_certificate": GetCertificateHandler(),
            "get_measurements": GetMeasurementsHandler(),
        }

        for cmd in commands:
            print(f"\n=== Executing {cmd} ===")
            output = handler_dict[cmd].handle(client, spdm_context, args)
            print(f"{output}\n=== Executed {cmd} ===\n")
        return ""


def main():
    # parse argument
    parser = argparse.ArgumentParser(
        description=f"NVIDIA MCTP SPDM Utility v{APP_VERSION}"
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
        "--context",
        "-c",
        required=False,
        default="spdm_context_status.json",
        help="path to spdm context status file",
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
    parser.add_argument(
        "--spdm_version",
        required=False,
        default=None,
        choices=["1.1", "1.2"],
        type=str,
        help="Force SPDM version (default: auto detect the lowest supported version)",
    )
    parser.add_argument("--client", action="store_true", help="only run as client")

    # Create handlers with context
    HANDLER_DICT = {
        "raw_command": RawCommandHandler(),
        "get_version": GetVersionHandler(),
        "get_capabilities": GetCapabilitiesHandler(),
        "negotiate_algorithms": GetNegotiateAlgorithmsHandler(),
        "get_digests": GetDigestsHandler(),
        "get_certificate": GetCertificateHandler(),
        "get_measurements": GetMeasurementsHandler(),
        "run_to_negotiate_algorithms": RunToNegotiateAlgorithmsHandler(),
        "run_to_get_measurements": RunToGetMeasurementsHandler(),
    }

    # Create parsers and add arguments for each command
    COMMAND_HELP = {
        "raw_command": "Send MCTP raw command",
        "get_version": "Get SPDM version",
        "get_capabilities": "Get capabilities",
        "negotiate_algorithms": "Negotiate algorithms",
        "get_digests": "Get digests",
        "get_certificate": "Get certificate",
        "get_measurements": "Get measurements",
        "run_to_negotiate_algorithms": "get_version -> get_capabilities -> negotiate_algorithms",
        "run_to_get_measurements": "get_version -> get_capabilities -> negotiate_algorithms -> get_digests -> get_certificate -> get_measurements",
    }

    subparsers = parser.add_subparsers(dest="cmd")
    for cmd_name, handler in HANDLER_DICT.items():
        help_text = COMMAND_HELP.get(cmd_name, f"{cmd_name} command")
        cmd_parser = subparsers.add_parser(cmd_name, help=help_text)
        handler.add_arguments(cmd_parser)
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
    # Create SPDM context with specified file
    spdm_context = SpdmContext(args.context)
    exit_code = 0
    try:
        # Execute the command using its handler
        output = HANDLER_DICT[args.cmd].handle(client, spdm_context, args)
        print(output)

        if "fail" in output:
            raise MctpSpdmCmd.SpdmVerificationFailed(
                "Certificate chain verification failed"
            )
    except (
        MctpSpdmCmd.SpdmResponderErrorCode,
        MctpSpdmCmd.SpdmVerificationFailed,
    ) as e:
        print(e)
        exit_code = e.exit_code
    except MctpException as e:
        print(f"[main] Error: {e}")
        traceback.print_exc()  # print the full traceback
        exit_code = e.exit_code
    except BaseException as e:
        # remove raise and print full traceback instead to ensure exit code is 1
        print(f"[main] Error: {e}")
        traceback.print_exc()
        exit_code = 1
    finally:
        client.close()

    sys.exit(exit_code)


if __name__ == "__main__":
    main()
