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


class ByteFormatter:
    """A namespace for formatting utility functions."""

    _truncate_max_len = -1

    @classmethod
    def configure(cls, truncate_max_len: int = -1) -> None:
        """
        Configure the formatter.
        Args:
            truncate_max_len: > 0, Maximum number of bytes to include in the output string.
                If <= 0, no truncation will be performed.
        """
        cls._truncate_max_len = truncate_max_len

    @staticmethod
    def bytes_to_str(payload: bytearray, truncate_max_len: int = None) -> str:
        """
        Converts a bytearray to a string of hex values.
        If the payload length exceeds max_len, it will be truncated.

        Args:
            payload: The bytearray to convert
            truncate_max_len: override the class variable _truncate_max_len temporarily.
                If None, use the class variable _truncate_max_len.

        Returns:
            A string representation of the payload in hex format
        """
        if not payload:
            return ""

        truncate_max_len = (
            truncate_max_len if truncate_max_len else ByteFormatter._truncate_max_len
        )

        output = [f"0x{byte:02X}" for byte in payload]

        if truncate_max_len > 0:
            output = output[:truncate_max_len]
            if len(payload) > truncate_max_len:
                output.append("...(truncated)")
        output = " ".join(output)
        return output
