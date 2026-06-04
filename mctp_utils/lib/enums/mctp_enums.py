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

from enum import IntEnum, IntFlag


class IntEnumStr(IntEnum):
    """
    A class to represent a code number.
    """

    def __str__(self):
        return f"{self.name} (0x{self.value:02x})"

    def __format__(self, format_spec: str) -> str:
        if format_spec and format_spec.lower().endswith("x"):
            return format(int(self), format_spec)
        return str(self)

    @classmethod
    def from_val(cls, val: int) -> "IntEnumStr":
        ret = cls._value2member_map_.get(val, None)
        if ret is None:

            class UnknownEnum(IntEnumStr):
                UNKNOWN = val

            return UnknownEnum(val)
        return ret


class IntFlagStr(IntFlag):
    """
    A class to represent a code number.
    """

    def __str__(self):
        return f"{self.name} (0x{self.value:02x})"


class MCTP_MESSAGE_TYPE(IntEnumStr):
    MCTP_CONTROL = 0x00
    PLDM = 0x01
    NCSI = 0x02
    ETHERNET = 0x03
    NVM_EXPRESS = 0x04
    SPDM = 0x05
    SECURE_MESSAGING = 0x06
    CXL_FM_API = 0x07
    CXL_CCI = 0x08
    PCIe_MI = 0x09
    NSM = 0x7E
    VDM = 0x7F
