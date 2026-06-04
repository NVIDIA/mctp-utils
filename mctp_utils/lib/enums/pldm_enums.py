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

from mctp_utils.lib.enums.mctp_enums import IntEnumStr, IntFlagStr


class CMD_PLDM(IntEnumStr):
    GET_FIRMWARE_PARAMETERS = 0x02
    REQUEST_UPDATE = 0x10
    GET_PACKAGE_DATA = 0x11
    GET_DEVICE_METADATA = 0x12
    PASS_COMPONENT_TABLE = 0x13
    UPDATE_COMPONENT = 0x14
    REQUEST_FIRMWARE_DATA = 0x15
    TRANSFER_COMPLETE = 0x16
    VERIFY_COMPLETE = 0x17
    APPLY_COMPLETE = 0x18
    GET_COMPONENT_OPAQUE_DATA = 0x19
    ACTIVATE_FIRMWARE = 0x1A
    GET_STATUS = 0x1B
    CANCEL_UPDATE_COMPONENT = 0x1C
    CANCEL_UPDATE = 0x1D
    GET_PROT_VER = 0xFE  # protocol version check for new pldm iid change
    GET_RESPONSE = 0xFF  # sythetic opcode


class COMPLETION_CODE(IntEnumStr):
    OK = 0x00
    BAD_LENGTH = 0x01
    MISMATCH_OP = 0x02
    CMD_TIMEOUT = 0xFB
    MISMATCH_IID = 0xFC
    INVALID = 0xFD
    UNEXPECTED_STATE = 0xFE
    PENDING = 0xFF
    NOT_IN_UPDATE_MODE = 0x80  # Occurs mostly with cancelUpdate command
    INVALID_STATE_FOR_COMMAND = 0x84
    UNABLE_TO_INITIATE_UPDATE = 0x8A


class FD_STATE(IntEnumStr):
    IDLE = 0x00
    LEARN_COMPONENTS = 0x01
    READY_XFER = 0x02
    DOWNLOAD = 0x03
    VERIFY = 0x04
    APPLY = 0x05
    ACTIVATE = 0x06


class TRANSFER_FLAG(IntFlagStr):
    TFLAG_STATRT = 0x01
    TFLAG_MID = 0x02
    TFLAG_END = 0x04
    TFLAG_STATRT_END = 0x05


class DEVICE_STATUS(IntEnumStr):
    """Device status states for PLDM firmware update"""

    IDLE = 0
    LEARN_COMPONENTS = 1
    READY_XFER = 2
    DOWNLOAD = 3
    VERIFY = 4
    APPLY = 5
    ACTIVATE = 6


class VERSION_STRING_TYPE(IntEnumStr):
    """Version String type for PLDM command"""

    UNKNOWN = 0
    ASCII = 1
    UTF_8 = 2
    UTF_16 = 3
    UTF_16LE = 4
    UTF_16BE = 5


class COMPLETION_CODE_FW_DATA(IntEnumStr):
    """
    Completion code used in response for requestFirmwareData request from FD
    """

    OK = 0x00  # base completion code
    DATA_OUT_OF_RANGE = 0x82
    INVALID_TRANSFER_LENGTH = 0x83


class Mappings:
    # Define mappings to parse PLDM response
    VERSION_STRING_TYPE = {
        0: "UNKNOWN",
        1: "ASCII",
        2: "UTF_8",
        3: "UTF_16",
        4: "UTF_16LE",
        5: "UTF_16BE",
    }
    GET_STATUS_REASON_CODE = {
        0: "Initialization of firmware device has occurred.",
        1: "ActivateFirmware command was received.",
        2: "CancelUpdate command was received.",
        3: "Timeout occurred when in LEARN COMPONENT state.",
        4: "Timeout occurred when in READY XFER state.",
        5: "Timeout occurred when in DOWNLOAD state.",
        6: "Timeout occurred when in VERIFY state.",
        7: "Timeout occurred when in APPLY state",
    }
    GET_STATUS_STATE = {
        0: "IDLE",
        1: "LEARN COMPONENTS",
        2: "READY XFER",
        3: "DOWNLOAD",
        4: "VERIFY",
        5: "APPLY",
        6: "ACTIVATE",
    }
    GET_STATUS_AUX_STATE = {
        # Meaningful when in Download, Verify, Apply, or Activate state
        0: "Operation in progress.",
        1: "Operation successful.",
        2: "Operation failed: FD/FDP shall provide Error Code in AuxStateStatus field.",
        3: "Value used when FD/FDP is in IDLE, Learn Components, or Ready Xfer state.",
    }
    GET_STATUS_AUX_STATE_STATUS = {
        0x00: "AuxState is In Progress or Success.",
        0x01: "0x01 - 0x08: Reserved",
        0x09: "Timeout occurred while performing action.",
        0x0A: "Generic Error has occurred.",
    }


class AGGREGATE(IntEnumStr):
    """
    Defines messages, commands and parameters to indentify a response as Aggregate
    """

    # type 6
    FIRMWARE_MSG = 0x06  # With AGGREAGATE_GET_ROT_STATE_CMD
    GET_ROT_STATE_CMD = 0x01
    # type 4
    DIAG_MSG = 0x04
    DEVICE_RESET_STAT = 0x00
    # type 3
    TELEMETRY_MSG = 0x03
    TELEMETRY_TEMPERATURE_CMD = 0x00
    TELEMETRY_POWERDRAW_CMD = 0x03
    TELEMETRY_VOLTAGE_CMD = 0x0F
    AGGREGATE_TELEMETRY_REQUEST = 0xFF
