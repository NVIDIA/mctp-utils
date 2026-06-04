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

import logging
import os
from typing import BinaryIO, Optional

from mctp_utils.lib.enums.pldm_enums import VERSION_STRING_TYPE

logger = logging.getLogger(__name__)


class FW_DEVICE:
    """
    RecordLength: 2 bytes
    DescriptorCount: 1 byte
    DeviceUpdateOptionFlags: 4 bytes
    ComponentImageSetVersionStringType: 1 byte
    ComponentImageSetVersionStringLength: 1 byte
    FirmwareDevicePackageDataLength: 2 bytes
    ApplicableComponents: variable length
    ComponentImageSetVersionString: variable length
    RecordDescriptors: variable length
    FirmwareDevicePackageData: variable length
    """

    def __init__(self, file, logger, bitmap_len):
        self._file = file
        self._log = logger
        self._bitmap_len = bitmap_len
        self._record_len = None
        self._desc_cnt = None
        self._upd_opt_flags = None
        self._ver_str_type = None
        self._ver_str_len = None
        self._pkg_data_len = None
        self._applicable_comp_idx = None
        self._ver_str = None
        self._record_desc = None  # skip parsing
        self._pkg_data = None  # skip parsing

    @property
    def record_len(self) -> Optional[int]:
        """Record length (2 bytes little endian)"""
        return self._record_len

    @property
    def descriptor_count(self) -> Optional[int]:
        """Descriptor count (1 byte)"""
        return self._desc_cnt

    @property
    def device_update_option_flags(self) -> Optional[int]:
        """Device update option flags (4 bytes little endian)"""
        return self._upd_opt_flags

    @property
    def ver_str_type(self) -> Optional[int]:
        """Component version string type (1 byte)"""
        return self._ver_str_type

    @property
    def ver_str_len(self) -> Optional[int]:
        """Component version string length (1 byte)"""
        return self._ver_str_len

    @property
    def pkg_data_len(self) -> Optional[int]:
        """Firmware device package data length (2 bytes little endian)"""
        return self._pkg_data_len

    @property
    def applicable_components(self) -> Optional[int]:
        """Applicable components (variable length)"""
        return self._applicable_comp_idx

    @property
    def ver_str(self) -> Optional[str]:
        """Component version string"""
        return self._ver_str

    @property
    def record_descriptors(self) -> Optional[list[dict]]:
        """Record descriptors (variable length)"""
        return self._record_desc

    @property
    def pkg_data(self) -> Optional[bytes]:
        """Firmware device package data (variable length)"""
        return self._pkg_data

    def get_applicable_component_index(self, applicable_component: int):
        """
        Return list of indices of applicable component images from
        applicable_component index bitmap.
        """
        indices = []
        for shift in range(self._bitmap_len):
            # for each index check if the bit at that position is set in applicable_component
            mask = 1 << shift
            result = applicable_component & mask
            if result == mask:
                indices.append(shift)
        return indices

    def parse(self):
        self._record_len = PLDM_PKG.parse_uint(self._file, 2)
        self._desc_cnt = PLDM_PKG.parse_uint(self._file, 1)
        self._upd_opt_flags = PLDM_PKG.parse_uint(self._file, 4)
        self._ver_str_type = PLDM_PKG.parse_uint(self._file, 1)
        self._ver_str_len = PLDM_PKG.parse_uint(self._file, 1)
        self._pkg_data_len = PLDM_PKG.parse_uint(self._file, 2)
        applicable_component = PLDM_PKG.parse_uint(self._file, self._bitmap_len // 8)
        self._applicable_comp_idx = self.get_applicable_component_index(
            applicable_component
        )
        self._ver_str = PLDM_PKG.parse_variable_string(self._file, self._ver_str_len)
        # self._record_desc = PLDM_PKG.parse_variable_string(self._file, self._record_desc_len)
        # self._pkg_data = PLDM_PKG.parse_variable_string(self._file, self._pkg_data_len)

        self._log.debug(f"    Record length: {self._record_len}")
        self._log.debug(f"    Descriptor count: {self._desc_cnt}")
        self._log.debug(f"    Device update option flags: {self._upd_opt_flags}")
        self._log.debug(f"    Version string type: {self._ver_str_type}")
        self._log.debug(f"    Version string length: {self._ver_str_len}")
        self._log.debug(
            f"    Firmware device package data length: {self._pkg_data_len}"
        )
        self._log.debug(f"    Applicable components: {self._applicable_comp_idx}")
        self._log.debug(f"    Version string: {self._ver_str}")
        self._log.debug(f"    Record descriptors: (SKIPPED)")
        self._log.debug(f"    Firmware device package data: (SKIPPED)")


class COMP_IMG:
    """
    ComponentClassification: 2 bytes
    ComponentIdentifier: 2 bytes
    ComponentComparisonStamp: 4 bytes
    ComponentOptions: 2 bytes
    RequestedComponentActivationMethod: 2 bytes
    ComponentLocationOffset: 4 bytes
    ComponentSize: 4 bytes
    ComponentVersionStringType: 1 byte
    ComponentVersionStringLength: 1 byte
    ComponentVersionString: variable length
    """

    def __init__(self, file, logger):
        self._file = file
        self._log = logger
        self._comp_class = None
        self._id = None
        self._comp_stamp = None
        self._options = None
        self._act_method = None
        self._location_offset = None
        self._size = None
        self._ver_str_type = None
        self._ver_str_len = None
        self._ver_str = None

    @property
    def comp_class(self) -> Optional[int]:
        """Component classification (2 bytes little endian)"""
        return self._comp_class

    @property
    def id(self) -> Optional[int]:
        """Component identifier (2 bytes little endian)"""
        return self._id

    @property
    def comp_stamp(self) -> Optional[int]:
        """Component comparison stamp (4 bytes little endian)"""
        return self._comp_stamp

    @property
    def options(self) -> Optional[int]:
        """Component options (2 bytes little endian)"""
        return self._options

    @property
    def act_method(self) -> Optional[int]:
        """Requested component activation method (2 bytes little endian)"""
        return self._act_method

    @property
    def location_offset(self) -> Optional[int]:
        """Component location offset (4 bytes little endian)"""
        return self._location_offset

    @property
    def size(self) -> Optional[int]:
        """Component size (4 bytes little endian)"""
        return self._size

    @property
    def ver_str_type(self) -> Optional[int]:
        """Component version string type (1 byte)"""
        return self._ver_str_type

    @property
    def ver_str_len(self) -> Optional[int]:
        """Component version string length (1 byte)"""
        return self._ver_str_len

    @property
    def ver_str(self) -> Optional[str]:
        """Component version string"""
        return self._ver_str

    def parse(self):
        """
        See Component Image Information Area in (Table 3 - PLDM firmware package header) for overall PLDM component format.
        """
        # Starting ComponentImageInformation in Table 3. See Table 6 – Component image information for details.
        self._comp_class = PLDM_PKG.parse_uint(self._file, 2)
        self._id = PLDM_PKG.parse_uint(self._file, 2)
        self._comp_stamp = PLDM_PKG.parse_uint(self._file, 4)
        self._options = PLDM_PKG.parse_uint(self._file, 2)
        self._act_method = PLDM_PKG.parse_uint(self._file, 2)
        self._location_offset = PLDM_PKG.parse_uint(self._file, 4)
        self._size = PLDM_PKG.parse_uint(self._file, 4)
        self._ver_str_type = PLDM_PKG.parse_uint(self._file, 1)
        self._ver_str_len = PLDM_PKG.parse_uint(self._file, 1)
        self._ver_str = PLDM_PKG.parse_variable_string(self._file, self._ver_str_len)

        self._log.debug(f"    ComponentClassification: {self._comp_class}")
        self._log.debug(f"    ComponentIdentifier: {hex(self._id)}")
        self._log.debug(f"    ComponentComparisonStamp: {hex(self._comp_stamp)}")
        self._log.debug(f"    ComponentOptions: {self._options}")
        self._log.debug(f"    RequestedComponentActivationMethod: {self._act_method}")
        self._log.debug(f"    ComponentLocationOffset: {self._location_offset}")
        self._log.debug(f"    ComponentSize: {self._size}")
        self._log.debug(f"    ComponentVersionStringType: {self._ver_str_type}")
        self._log.debug(f"    ComponentVersionStringLength: {self._ver_str_len}")
        self._log.debug(f"    ComponentVersionString: {self._ver_str}")


class PLDM_PKG:
    _PLDM_FW_UUID_LEN = 16
    _PLDM_UUID = (
        0xF0,
        0x18,
        0x87,
        0x8C,
        0xCB,
        0x7D,
        0x49,
        0x43,
        0x98,
        0x00,
        0xA0,
        0x2F,
        0x05,
        0x9A,
        0xCA,
        0x02,
    )
    _HDR_INFO_COMP_BITMAP_LEN_OFFSET = 32
    _HDR_INFO_VER_STR_LEN_OFFSET = 35

    _MAX_TRANSFER_SIZE = 0x1000
    _MAX_TRANSFER_CNT = 1

    def __init__(self, imgfile) -> None:
        self._log = logging.getLogger(self.__class__.__name__)  # Debug print
        self._file = imgfile
        self._fw_devices: list[FW_DEVICE] = list()
        self._comp_imgs: list[COMP_IMG] = list()
        self._pkg_data_len = 0
        self._version_string_type = VERSION_STRING_TYPE.ASCII
        self._version_string_length = 0
        self.version_byte = bytearray()
        self._version_string = ""
        self._sanity_check()

    def _sanity_check(self):
        if not self._file or not os.path.exists(self._file):
            raise IOError(
                "The pkg file doesn't exist, invalid path: {}".format(self._file)
            )

    @property
    def fw_devices(self):
        return self._fw_devices

    @property
    def comp_imgs(self):
        return self._comp_imgs

    @property
    def img_path(self):
        return self._file

    @property
    def max_transfer_cnt(self):
        return PLDM_PKG._MAX_TRANSFER_CNT

    @property
    def max_transfer_size(self):
        return PLDM_PKG._MAX_TRANSFER_SIZE

    @staticmethod
    def parse_uint(file: BinaryIO, length: int) -> int:
        int_uint = int.from_bytes(file.read(length), "little")
        return int_uint

    @staticmethod
    def parse_variable_string(file: BinaryIO, length: int) -> str:
        ver = file.read(length).decode(encoding="ascii")
        return ver

    def parse_fw_pkg_header(self):
        self._log.debug("===== Parsing PLDM firmware package header ======")
        with open(self._file, "rb") as rf:
            # check file's header to make sure its the pldm format
            uuid = rf.read(self._PLDM_FW_UUID_LEN)
            if (
                len([i for i, j in zip(bytearray(uuid), self._PLDM_UUID) if i == j])
                == self._PLDM_FW_UUID_LEN
            ):
                # move to hdr info comp bitmap len
                rf.seek(self._HDR_INFO_COMP_BITMAP_LEN_OFFSET)
                hdr_info_comp_bitmap_len = self.parse_uint(rf, 2)
                self._log.debug(
                    "  0x{:02x}: Header info: Component bitmap length: {}".format(
                        self._HDR_INFO_COMP_BITMAP_LEN_OFFSET, hdr_info_comp_bitmap_len
                    )
                )
                # move to hdr info version string length
                rf.seek(self._HDR_INFO_VER_STR_LEN_OFFSET)
                hdr_info_ver_str_len = self.parse_uint(rf, 1)
                self._log.debug(
                    "  0x{:02x}: Header info: Version string length: {}".format(
                        self._HDR_INFO_VER_STR_LEN_OFFSET, hdr_info_ver_str_len
                    )
                )
                # Start parsing version string. First needs to use version string length to get raw version string.
                self._version_string_length = hdr_info_ver_str_len
                self._version_string = self.parse_variable_string(
                    rf, hdr_info_ver_str_len
                )
                # since version string type is 1 (ASCII), parse the raw version string to ASCII.
                # TODO: Support other version string types for version string parsing.
                self.version_byte = [ord(c) for c in self._version_string]
                self._log.debug(
                    "  Header info: Version string: %s", self._version_string
                )
                self._log.debug("  Header info: Version bytes: %s", self.version_byte)

                # Firmware Device Identification Area: move to devIdRecordCnt offset
                devid_record_cnt_offset = (
                    self._HDR_INFO_VER_STR_LEN_OFFSET + hdr_info_ver_str_len + 1
                )
                rf.seek(devid_record_cnt_offset)
                devid_record_cnt = self.parse_uint(rf, 1)
                self._log.debug(
                    "  0x{:02x}: deviceIdRecordCnt: {}".format(
                        devid_record_cnt_offset, devid_record_cnt
                    )
                )

                if devid_record_cnt == 0:
                    raise ValueError(
                        "No firmware devices found in the firmware package"
                    )
                if devid_record_cnt > 1:
                    self._log.warning(
                        f"There are {devid_record_cnt} firmware devices in the firmware package, will only update first FD"
                    )

                self._log.debug("===== Parsing firmware device id record ======")
                next_devid_record_offset = devid_record_cnt_offset + 1
                for i in range(devid_record_cnt):
                    self._log.debug("  Firmware Device ID %d", i)
                    rf.seek(next_devid_record_offset)
                    fd = FW_DEVICE(rf, self._log, hdr_info_comp_bitmap_len)
                    fd.parse()
                    next_devid_record_offset += fd.record_len
                    self._fw_devices.append(fd)

                # Component Image Information Area: move to component img cnt
                compimg_cnt_offset = next_devid_record_offset
                rf.seek(compimg_cnt_offset)
                compimg_cnt = self.parse_uint(rf, 2)
                self._log.debug(
                    "  0x{:02x}: compImgCnt: {}".format(compimg_cnt_offset, compimg_cnt)
                )

                self._log.debug("===== Parsing component image info ======")
                for i in range(compimg_cnt):
                    self._log.debug("  Component Image %d", i)
                    comp = COMP_IMG(rf, self._log)
                    comp.parse()
                    self._comp_imgs.append(comp)
            else:
                raise ValueError("The pkg is not a PLDM format file")

    def update_max_transfer_size(self, size: int) -> None:
        PLDM_PKG._MAX_TRANSFER_SIZE = size
