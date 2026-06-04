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

import logging
import socket
from abc import ABC, abstractmethod
from typing import Union

from mctp_utils.lib.enums.mctp_enums import MCTP_MESSAGE_TYPE
from mctp_utils.lib.enums.pldm_enums import (
    AGGREGATE,
    CMD_PLDM,
    COMPLETION_CODE,
    COMPLETION_CODE_FW_DATA,
)
from mctp_utils.lib.exception import MctpException
from mctp_utils.lib.format_utils import ByteFormatter
from mctp_utils.lib.pldm_pkg_utils import PLDM_PKG
from mctp_utils.lib.transport_layer import TCPHeader
from retry import retry
from tqdm import tqdm


class SocketClient(ABC):
    """
    Abstract base class for socket-based MCTP clients.
    Provides a common interface for different socket implementations.
    """

    def __init__(self, s_eid: int, d_eid: int) -> None:
        self._log = logging.getLogger(self.__class__.__name__)
        self._s_eid = s_eid
        self._d_eid = d_eid
        self._sock = None

    @abstractmethod
    def write(
        self,
        message: list[int],
        to: bool = True,
    ) -> None:
        """
        Writes data to the socket.

        Args:
            message: List of integers representing the message to send
        """
        raise NotImplementedError

    @abstractmethod
    def read(self) -> list[int]:
        """
        Reads data from the socket.

        Returns:
            List of integers representing the received message
        """
        raise NotImplementedError

    def print_hex(self, prefix: str, data: list[int]) -> None:
        """
        Utility method to print data in hexadecimal format.

        Args:
            prefix: String prefix for the log message
            data: List of integers to print in hex format
        """
        self._log.debug(f'{prefix} {" ".join([f"{x:02X}" for x in data])}')

    def close(self) -> None:
        """Close the socket connection and clean up resources from client side."""
        self._sock.close()


class TCPClient(SocketClient):
    def __init__(
        self, s_eid: int, d_eid: int, host: str = "localhost", port: int = 5000
    ) -> None:
        super().__init__(s_eid, d_eid)
        self._host = host
        self._port = port
        self._connect()

    def _connect(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.settimeout(30)  # 30 second timeout
        try:
            self._sock.connect((self._host, self._port))
        except Exception as e:
            self._log.error(f"Failed to connect to server: {e}")
            raise
        self._log.info("Connecting to server...")

    def write(
        self,
        message: list[int],
        to: bool = True,
    ) -> int:
        msg_tag = 0  # default msg_tag
        header = TCPHeader(
            self._s_eid, self._d_eid, msg_tag, to, len(message)
        )  # msg_tag will be ignored if to is True
        try:
            self._log.debug(
                f"[TX][sEid={self._s_eid}][dEid={self._d_eid}][msgTag={msg_tag}][to={to}]: {ByteFormatter.bytes_to_str(message)}"
            )  # TODO: message contains MCTP_ENUMS, needs to deal with this when using bytes_to_str.
        except Exception:
            self._log.debug(
                f"[TX][sEid={self._s_eid}][dEid={self._d_eid}][msgTag={msg_tag}][to={to}]: {message[:15]}...(truncated if >15 bytes)"
            )
        self._sock.sendall(header.encode() + bytes(message))

    def register_socket(self, message: list[int]) -> None:
        # If client is a responder, it should register by msg_type and dst_eid
        header = TCPHeader(
            self._s_eid, self._d_eid, 0, True, len(message)
        )  # msg_tag, to are randomly set
        self._log.debug(
            f"Registering client's socket for [dEid={self._d_eid}]: {ByteFormatter.bytes_to_str(message)}"
        )
        self._sock.sendall(header.encode() + bytes(message))

    def _read(self, length: int) -> bytearray:
        data = bytearray()
        while len(data) < length:
            self._log.debug(f" Waiting for {length - len(data)} bytes")
            chunk = self._sock.recv(length - len(data))
            if not chunk:
                raise ConnectionAbortedError(
                    f"[TCP Client] No data received from socket, expected to receive {length - len(data)} bytes. Server is not responding."
                )
            data.extend(chunk)
        return data

    def read(self) -> list[int]:
        header = self._read(TCPHeader.HEADER_LEN)
        header = TCPHeader.decode(header)
        payload = self._read(header.payload_len)
        self._log.debug(
            f"[RX][sEid={header.s_eid}][dEid={header.d_eid}][msgTag={header.msg_tag}][to={header.to}]: {ByteFormatter.bytes_to_str(payload)}"
        )
        return list(payload)


class SmbClient(SocketClient):
    SOCKET = "\0mctp-smbus"

    def __init__(self, s_eid: int, d_eid: int, msg_type: int) -> None:
        super().__init__(s_eid, d_eid)
        self._log.debug(f"Connect to socket: {self.SOCKET}")
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self._sock.connect(self.SOCKET)
        self._sock.send(bytes([msg_type]))

    def write(self, message: list[int], to: bool = True) -> None:
        self.print_hex(
            ">TX>", message
        )  # TODO: use formatter.bytes_to_str(message) to print
        self._sock.send(bytes([self._d_eid] + message))

    def read(self) -> list[int]:
        # Response has been verified in mctpapp
        message: bytes = self._sock.recv(4096)
        message: list[int] = list(message)
        packet: list[int] = message[1:]  # Remove redundant dest eid from mctpapp
        self.print_hex("<RX<", packet)
        return packet


class SpiClient(SocketClient):
    SOCKET = "\0mctp-spb"

    def __init__(self, s_eid: int, d_eid: int, msg_type: int) -> None:
        super().__init__(s_eid, d_eid)
        self._log.debug(f"Connect to socket: {self.SOCKET}")
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self._sock.connect(self.SOCKET)
        self._sock.send(bytes([msg_type]))

    def write(self, message: list[int], to: bool = True) -> None:
        self.print_hex(">TX>", message)
        self._sock.send(bytes([self._d_eid] + message))

    def read(self) -> list[int]:
        # Response has been verified in mctpapp
        message: bytes = self._sock.recv(4096)
        message: list[int] = list(message)
        packet: list[int] = message[1:]  # Remove redundant dest eid from mctpapp
        self.print_hex("<RX<", packet)
        return packet


class MctpCmd:
    class InvalidPacket(MctpException):
        ...

    class CcError(MctpException):
        def __init__(self, res_pkt: Union[int, list[int]]) -> None:
            if isinstance(res_pkt, list):
                cc = res_pkt[9]
                self._res_pkt = res_pkt
            else:
                self._res_pkt = None
                cc = res_pkt
            ERROR_DICT = {
                0x01: "ErrorGeneral",
                0x02: "ErrorInvalidData",
                0x03: "ErrorInvalidLength",
                0x04: "ErrorNotReady",
                0x05: "ErrorUnsupportedCmd",
                0x06: "ErrorUnsupportedMsgType",
            }
            # Get error description from dictionary, or use a default message if not found
            error_msg = ERROR_DICT.get(cc, "Completion code not defined in Python")

            # Call the base Exception class with the formatted error message
            super().__init__(f"CC is {cc:02X}, Error msg is {error_msg}")

            # Store the error code
            self._cc = cc

        @property
        def cc(self) -> int:
            return self._cc

        @property
        def res_pkt(self) -> list[int]:
            return self._res_pkt

    class CcReasonError(MctpException):
        """Error class for commands that include both completion code and reason code"""

        def __init__(self, res_pkt: list[int]) -> None:
            self._res_pkt = res_pkt
            # Completion code is at position [7]
            cc = res_pkt[7]
            # Reason code is 2 bytes: [9] is high byte, [8] is low byte
            if len(res_pkt) > 9:
                reason_code = (res_pkt[9] << 8) | res_pkt[8]
                self._reason_code = reason_code
            else:
                self._reason_code = None

            ERROR_DICT = {
                0x01: "ErrorGeneral",
                0x02: "ErrorInvalidData",
                0x03: "ErrorInvalidLength",
                0x04: "ErrorNotReady",
                0x05: "ErrorUnsupportedCmd",
                0x06: "ErrorUnsupportedMsgType",
            }
            # Get error description from dictionary, or use a default message if not found
            error_msg = ERROR_DICT.get(cc, "Completion code not defined in Python")

            # Build error message with reason code
            if self._reason_code is not None:
                error_text = f"CC is {cc:02X}, Error msg is {error_msg}, Reason code is 0x{self._reason_code:04X}"
            else:
                error_text = f"CC is {cc:02X}, Error msg is {error_msg}"

            # Call the base Exception class with the formatted error message
            super().__init__(error_text)

            # Store the error code
            self._cc = cc

        @property
        def cc(self) -> int:
            return self._cc

        @property
        def reason_code(self) -> int:
            return self._reason_code

        @property
        def res_pkt(self) -> list[int]:
            return self._res_pkt

    @staticmethod
    def to_hex_str(result: list[int]) -> str:
        return f'Response: {" ".join([f"0x{x:02X}" for x in result])}'

    def __init__(self, client: SocketClient) -> None:
        self._log = logging.getLogger(self.__class__.__name__)
        self._client = client

    def execute(self, **arg) -> list[int]:
        req_pkt = self._req(**arg)
        self._client.write(req_pkt)
        res_pkt = self._client.read()
        return res_pkt[4:]

    def _req(self, **args) -> tuple[int, list[int]]:
        ...


class MctpPLDMCmd(MctpCmd):
    MCTP_MESSAGE_TYPE = 0x01
    PLDM_TYPE_FW_UPDATE = 0x05
    PREV_MESSAGE = list()

    class PLDMStateError(MctpException):
        pass

    def _create_req(self, cmd: CMD_PLDM, msg: list[int]) -> list[int]:
        packet = []

        packet.append(MCTP_MESSAGE_TYPE.PLDM)  # IC + MCTP message type for PLDM
        packet.append(0x81)  # rq (1) + d (0) + rsvd (0) + instance ID (1)
        packet.append(self.PLDM_TYPE_FW_UPDATE)  # PLDM Command Type
        packet.append(cmd)
        packet.extend(msg)

        self._log.debug("Creating PLDM Over MCTP Request: %s", packet)
        return packet

    def _create_res(self, cmd: CMD_PLDM, message, req_rq_byte=0x81):
        """
        Creating response packet based on firmware data request.
        Also need to keep iid from request and modify rq bit to 0
        """
        response = []

        response.append(MCTP_MESSAGE_TYPE.PLDM)
        response.append(req_rq_byte & 0x7F)  # set req bit to 0
        response.append(self.PLDM_TYPE_FW_UPDATE)
        response.append(cmd)
        response.extend(message)

        self._log.debug(
            "Sending firmware data. Response: %s...(truncated if >15 bytes)",
            response[:15],
        )

        return response

    def _verify_res(self, req_pkt: list[int], res_pkt: list[int]) -> None:
        """
        Verify the response from the PLDM over MCTP command
        """
        # Verify message type matches
        if req_pkt[0] != res_pkt[0]:
            req_mt, res_mt = f"0x{req_pkt[0]:02X}", f"0x{res_pkt[0]:02X}"
            raise MctpPLDMCmd.InvalidPacket(f"Message type mismatch {req_mt}:{res_mt}")

        # For response: rq=0, d=0, instance_id should match request
        if res_pkt[1] & 0xC0 != 0x00:  # Check rq and d bits are 0
            resp_flags = f"0x{res_pkt[1]:02X}"
            raise MctpPLDMCmd.InvalidPacket(f"Invalid response flags {resp_flags}")

        if (req_pkt[1] & 0x1F) != (res_pkt[1] & 0x1F):  # Compare instance IDs
            req_iid = f"0x{req_pkt[1] & 0x1F:02X}"
            res_iid = f"0x{res_pkt[1] & 0x1F:02X}"
            raise MctpPLDMCmd.InvalidPacket(f"Instance ID mismatch {req_iid}:{res_iid}")

        # Header version/PLDM type
        if req_pkt[2] != res_pkt[2]:
            req_hdr, res_hdr = f"0x{req_pkt[2]:02X}", f"0x{res_pkt[2]:02X}"
            raise MctpPLDMCmd.InvalidPacket(
                f"Header version/PLDM type mismatch {req_hdr}:{res_hdr}"
            )

        # PLDM type - Fix to handle both string and integer types
        if req_pkt[3] != res_pkt[3]:
            req_cmd, res_cmd = f"0x{req_pkt[3]:02X}", f"0x{res_pkt[3]:02X}"
            raise MctpPLDMCmd.InvalidPacket(
                f"Command code mismatch {req_cmd}:{res_cmd}"
            )

        # Completion code
        if res_pkt[4] != COMPLETION_CODE.OK:
            if res_pkt[4] == COMPLETION_CODE.NOT_IN_UPDATE_MODE:
                raise MctpPLDMCmd.PLDMStateError("Not in update mode")
            cc = f"0x{res_pkt[4]:02X}"
            raise MctpPLDMCmd.InvalidPacket(f"Completion code not success {cc}")

    @retry((socket.timeout), tries=2, delay=1)
    def execute(
        self,
        cmd: int,
        message: list[int],
        **kwargs,
    ) -> list[int]:
        for k, v in kwargs.items():
            if k == "cmd" or k == "message":
                continue
            if isinstance(v, int):
                message.append(v)
            else:
                message.extend(v)

        req_pkt = self._create_req(cmd, message)
        self._client.write(req_pkt)
        res_pkt = self._client.read()
        self._verify_res(req_pkt, res_pkt)
        return res_pkt[5:]

    def send_fw_data(self, cmd: int, fw_data: list[int]) -> None:
        """
        Sending firmware data to FD.
        This function is sepated from _create_res is because we need to receive and send several times.
        """
        self._log.debug("Sending firmware data...")
        offset, length = 0, 4096
        comp_img_size = len(fw_data)
        baseline_transfer_size = 32  # 0x20
        fd_request_idx = 4  # In FD request, its payload data starts at index 4

        response = list()

        with tqdm(
            total=comp_img_size,
            desc="Transferring",
            bar_format="{desc}: {percentage:3.0f}%|{bar}| offset={n_fmt}/{total_fmt}, length={unit}",
        ) as pbar:
            while offset < comp_img_size:
                fd_request = self._client.read()

                if fd_request and fd_request[3] == CMD_PLDM.TRANSFER_COMPLETE:
                    # self._log.debug("Transfer complete")
                    transfer_result = 0
                    transfer_response = self._create_res(
                        CMD_PLDM.TRANSFER_COMPLETE,
                        [transfer_result],
                        req_rq_byte=fd_request[1],
                    )
                    self._client.write(transfer_response)
                    break

                # Parsing offset and length from FD request
                offset, length = int.from_bytes(
                    fd_request[fd_request_idx : fd_request_idx + 4], byteorder="little"
                ), int.from_bytes(
                    fd_request[fd_request_idx + 4 : fd_request_idx + 8],
                    byteorder="little",
                )
                if pbar.n != 0 and offset <= pbar.n:
                    self._log.warning(
                        "Offset is less than progress bar, offset: %d, progress bar: %d",
                        offset,
                        pbar.n,
                    )
                # Update progress bar
                pbar.unit = str(length)
                pbar.n = offset
                pbar.refresh()

                # Preparing component image requested
                payload = fw_data[offset : offset + length]
                if len(payload) < length:
                    payload += [0] * (length - len(payload))  # padding

                # Preparing completion code
                completion_code = COMPLETION_CODE_FW_DATA.OK
                if offset + length > comp_img_size + baseline_transfer_size:
                    self._log.warning(
                        "Data out of range, offset+length: %d, comp_img_size + base_line_transfer_size: %d",
                        offset + length,
                        comp_img_size + baseline_transfer_size,
                    )
                    completion_code = COMPLETION_CODE_FW_DATA.DATA_OUT_OF_RANGE
                elif (
                    length < baseline_transfer_size
                    or length > PLDM_PKG._MAX_TRANSFER_SIZE
                ):
                    self._log.warning(
                        "Invalid transfer length, length: %d, base_line_transfer_size: %d, max_transfer_size: %d",
                        length,
                        baseline_transfer_size,
                        PLDM_PKG._MAX_TRANSFER_SIZE,
                    )
                    completion_code = COMPLETION_CODE_FW_DATA.INVALID_TRANSFER_LENGTH
                self._log.debug(
                    "Completion code prepared in response for firmware data request: %d",
                    completion_code,
                )

                message = [completion_code] + payload
                response = self._create_res(cmd, message, req_rq_byte=fd_request[1])
                self._client.write(response, to=False)

            pbar.n = comp_img_size
            pbar.refresh()


class MctpCtrlCmd(MctpCmd):
    def __init__(self, client: SocketClient) -> None:
        super().__init__(client)

    @classmethod
    def _create_req(cls, cmd: int, msg: list[int]) -> list[int]:
        packet = []
        packet.append(MCTP_MESSAGE_TYPE.MCTP_CONTROL)  # msg type, mctp ctrl
        packet.append(0x81)  # rq + d + rsvd + instance ID
        packet.append(cmd & 0xFF)  # command code
        packet.extend(msg)  # message
        return packet

    @classmethod
    def _verify_res(cls, req_pkt: list[int], res_pkt: list[int]) -> None:
        if req_pkt[0] != res_pkt[0]:
            raise MctpCtrlCmd.InvalidPacket(
                f"Message type mismatch 0x{req_pkt[0]:02X}:0x{res_pkt[0]:02X}"
            )
        if req_pkt[1] & 0x1F != res_pkt[1] & 0x1F:
            raise MctpCtrlCmd.InvalidPacket(
                f"Instance ID mismatch {req_pkt[1] & 0x1F}:{res_pkt[1] & 0x1F}"
            )
        if req_pkt[2] != res_pkt[2]:
            raise MctpCtrlCmd.InvalidPacket(
                f"Command code mismatch {req_pkt[2]}:{res_pkt[2]}"
            )
        if res_pkt[3] != 0:
            raise MctpCtrlCmd.CcError(res_pkt[3])

    def execute(self, **arg) -> list[int]:
        cmd, message = self._req(**arg)
        req_pkt = self._create_req(cmd, message)
        self._client.write(req_pkt)
        res_pkt = self._client.read()
        self._verify_res(req_pkt, res_pkt)
        return res_pkt[4:]


class MctpVdmCmd(MctpCmd):
    @classmethod
    def _create_req(cls, cmd: int, ver: int, msg: list[int]) -> list[int]:
        packet = []
        packet.append(MCTP_MESSAGE_TYPE.VDM)  # msg type, vendor defined: IANA
        packet.extend([0x47, 0x16, 0x00, 0x00])  # NV IANA
        packet.append(0x81)  # rq + d + rsvd + instance ID
        packet.append(0x01)  # Nvidia Message Type
        packet.append(cmd & 0xFF)  # VDM command code
        packet.append(ver & 0xFF)  # VDM command version
        packet.extend(msg)  # message
        return packet

    @classmethod
    def _verify_res(cls, req_pkt: list[int], res_pkt: list[int]) -> None:
        if req_pkt[0] != res_pkt[0]:
            raise MctpVdmCmd.InvalidPacket(
                f"Message type mismatch 0x{req_pkt[0]:02X}:0x{res_pkt[0]:02X}"
            )
        if req_pkt[1:5] != list(res_pkt[1:5]):
            raise MctpVdmCmd.InvalidPacket(
                f"IANA mismatch {req_pkt[1:5]}:{list(res_pkt[1:5])}"
            )
        if req_pkt[5] & 0x1F != res_pkt[5] & 0x1F:
            raise MctpVdmCmd.InvalidPacket(
                f"Instance ID mismatch {req_pkt[5] & 0x1F}:{res_pkt[5] & 0x1F}"
            )
        if req_pkt[6] != res_pkt[6]:
            raise MctpVdmCmd.InvalidPacket(
                f"Nvidia message type mismatch {req_pkt[6]}:{res_pkt[6]}"
            )
        if req_pkt[7] != res_pkt[7]:
            raise MctpVdmCmd.InvalidPacket(
                f"VDM command code mismatch {req_pkt[7]}:{res_pkt[7]}"
            )
        if req_pkt[8] != res_pkt[8]:
            raise MctpVdmCmd.InvalidPacket(
                f"VDM command version mismatch {req_pkt[8]}:{res_pkt[8]}"
            )
        if res_pkt[9] != 0:
            raise MctpVdmCmd.CcError(res_pkt)

    def execute(self, **arg) -> list[int]:
        cmd, ver, message = self._req(**arg)
        req_pkt = self._create_req(cmd, ver, message)
        self._client.write(req_pkt)
        res_pkt = self._client.read()
        self._verify_res(req_pkt, res_pkt)
        return res_pkt[10:]


class MctpSpdmCmd(MctpCmd):
    class SpdmMessageOutOfSyncError(MctpException):
        ...

    class SpdmResponderErrorCode(MctpException):
        ...

    class SpdmVerificationFailed(MctpException):
        ...

    @classmethod
    def _create_req(cls, ver: int, request_cmd: int, msg: list[int]) -> list[int]:
        packet = []
        packet.append(MCTP_MESSAGE_TYPE.SPDM)  # msg type, SPDM message type
        packet.append(ver)  # SPDM Version V1.0 = 0x10
        packet.append(request_cmd)  # SPDM request command
        packet.extend(msg)  # message
        return packet

    @classmethod
    def _verify_res(cls, req_pkt: list[int], res_pkt: list[int]) -> None:
        # common usage of req/res code pairs
        SPDM_REQ_RES_CODE_DEF = {
            0x84: 0x04,  # GET_VERSION : VERSION
            0xE1: 0x61,  # GET_CAPABILITIES : CAPABILITIES
            0xE3: 0x63,  # NEGOTIATE_ALGORITHMS : ALGORITHMS
            0x81: 0x01,  # GET_DIGESTS : DIGESTS
            0x82: 0x02,  # GET_CERTIFICATE : CERTIFICATE
            0xE0: 0x60,  # GET_MEASUREMENTS : MEASUREMENTS
        }
        if req_pkt[0] != res_pkt[0]:
            raise MctpSpdmCmd.InvalidPacket(
                f"Message type mismatch {req_pkt[0]}:{res_pkt[0]}"
            )
        if res_pkt[0] != MCTP_MESSAGE_TYPE.SPDM:
            raise MctpSpdmCmd.InvalidPacket("Response MCTP Message Type is not SPDM")

        SPDM_CODE_ERROR = 0x7F
        # check the response pair match, is not match, will raise error
        req_spdm_code = req_pkt[2]
        res_spdm_code = res_pkt[2]
        if (
            req_spdm_code in SPDM_REQ_RES_CODE_DEF
            and res_spdm_code != SPDM_CODE_ERROR
            and SPDM_REQ_RES_CODE_DEF[req_spdm_code] != res_spdm_code
        ):
            raise cls.SpdmMessageOutOfSyncError(
                f"response code is {ByteFormatter.bytes_to_str(res_pkt[2:3],100)} expecting {ByteFormatter.bytes_to_str([SPDM_REQ_RES_CODE_DEF.get(req_pkt[2])],100)}, message: {ByteFormatter.bytes_to_str(res_pkt,100)}"
            )

        # receive the error response
        if res_spdm_code == SPDM_CODE_ERROR:
            raise cls.SpdmResponderErrorCode(
                f"response code is {ByteFormatter.bytes_to_str([res_spdm_code],100)}, spdm context enter error status, message: {ByteFormatter.bytes_to_str(res_pkt,100)}"
            )
        return None

    def execute(self, need_req_pkt: bool = False, **arg) -> list[int]:
        cmd, ver, message = self._req(**arg)
        req_pkt = self._create_req(cmd, ver, message)
        self._client.write(req_pkt)
        res_pkt = self._client.read()
        self._verify_res(req_pkt, res_pkt)
        if need_req_pkt is True:
            return (req_pkt[1:], res_pkt[1:])
        else:
            # drop the byte of message type (0x05)
            return res_pkt[1:]


class MctpNsmCmd(MctpCmd):
    @classmethod
    def _create_req(cls, type: int, cmd: int, msg: list[int]) -> list[int]:
        packet = []
        packet.append(MCTP_MESSAGE_TYPE.NSM)  # msg type, vendor defined: PCI
        packet.extend([0x10, 0xDE])  # NV PCI Vendor ID
        packet.append(0x81)  # rq + d + rsvd + instance ID
        packet.append(0x89)  # OCP + OCP Type + OCP Version
        packet.append(type & 0xFF)  # Nvidia Message Type
        packet.append(cmd & 0xFF)  # NSM command code
        packet.append(len(msg))  # data size
        packet.extend(msg)  # data
        return packet

    @classmethod
    def _verify_res(cls, req_pkt: list[int], res_pkt: list[int]) -> None:
        size = int.from_bytes(res_pkt[10:12], byteorder="little")
        if req_pkt[0] != res_pkt[0]:
            raise MctpNsmCmd.InvalidPacket(
                f"Message type mismatch 0x{req_pkt[0]:02X}:0x{res_pkt[0]:02X}"
            )
        if req_pkt[1:3] != list(res_pkt[1:3]):
            raise MctpNsmCmd.InvalidPacket(
                f"PCI vendor ID mismatch {req_pkt[1:3]}:{list(res_pkt[1:3])}"
            )
        if req_pkt[3] & 0x1F != res_pkt[3] & 0x1F:
            raise MctpNsmCmd.InvalidPacket(
                f"Instance ID mismatch {req_pkt[3] & 0x1F}:{res_pkt[3] & 0x1F}"
            )
        if req_pkt[4] != res_pkt[4]:
            raise MctpNsmCmd.InvalidPacket(
                f"OCP, OCP type, OCP version mismatch {req_pkt[4]}:{res_pkt[4]}"
            )
        if req_pkt[5] != res_pkt[5]:
            raise MctpNsmCmd.InvalidPacket(
                f"Nvidia message type mismatch {req_pkt[5]}:{res_pkt[5]}"
            )
        if req_pkt[6] != res_pkt[6]:
            raise MctpNsmCmd.InvalidPacket(
                f"NSM command code mismatch {req_pkt[6]}:{res_pkt[6]}"
            )
        if res_pkt[7] != 0:
            raise MctpNsmCmd.CcReasonError(res_pkt)
        # Skip the size check for get rot state information (no data size for get rot state information)
        # Also skip for aggregate messages and debug token commands
        if (
            (
                req_pkt[5] == AGGREGATE.FIRMWARE_MSG
                and req_pkt[6] == AGGREGATE.GET_ROT_STATE_CMD
            )
            or (
                req_pkt[5] == AGGREGATE.TELEMETRY_MSG
                and req_pkt[6] == AGGREGATE.TELEMETRY_TEMPERATURE_CMD
                and req_pkt[8] == AGGREGATE.AGGREGATE_TELEMETRY_REQUEST
            )
            or (
                req_pkt[5] == AGGREGATE.TELEMETRY_MSG
                and req_pkt[6] == AGGREGATE.TELEMETRY_POWERDRAW_CMD
                and req_pkt[8] == AGGREGATE.AGGREGATE_TELEMETRY_REQUEST
            )
            or (
                req_pkt[5] == AGGREGATE.TELEMETRY_MSG
                and req_pkt[6] == AGGREGATE.TELEMETRY_VOLTAGE_CMD
                and req_pkt[8] == AGGREGATE.AGGREGATE_TELEMETRY_REQUEST
            )
            or (
                req_pkt[5] == AGGREGATE.DIAG_MSG
                and req_pkt[6] == AGGREGATE.DEVICE_RESET_STAT
            )
            or (
                req_pkt[5] == 0x04 and req_pkt[6] in (0x01, 0x02, 0x03)
            )  # Debug Token: Install(0x01), Erase(0x02), Query(0x03)
            or (req_pkt[5] == 0x00 and req_pkt[6] == 0x11)  # Get Device Capabilities V2
        ):
            return
        else:
            if size != len(res_pkt[12:]):
                raise MctpNsmCmd.InvalidPacket(
                    f"Data size mismatch {size}:{len(res_pkt[12:])}"
                )

    def execute(self, **arg) -> list[int]:
        type, cmd, message = self._req(**arg)
        req_pkt = self._create_req(type, cmd, message)
        self._client.write(req_pkt)
        res_pkt = self._client.read()
        self._verify_res(req_pkt, res_pkt)
        # get rot state information don't have reserved (2 bytes) & data size (2 bytes)
        if (
            (
                req_pkt[5] == AGGREGATE.FIRMWARE_MSG
                and req_pkt[6] == AGGREGATE.GET_ROT_STATE_CMD
            )
            or (
                req_pkt[5] == AGGREGATE.TELEMETRY_MSG
                and req_pkt[6] == AGGREGATE.TELEMETRY_TEMPERATURE_CMD
                and req_pkt[8] == AGGREGATE.AGGREGATE_TELEMETRY_REQUEST
            )
            or (
                req_pkt[5] == AGGREGATE.TELEMETRY_MSG
                and req_pkt[6] == AGGREGATE.TELEMETRY_POWERDRAW_CMD
                and req_pkt[8] == AGGREGATE.AGGREGATE_TELEMETRY_REQUEST
            )
            or (
                req_pkt[5] == AGGREGATE.TELEMETRY_MSG
                and req_pkt[6] == AGGREGATE.TELEMETRY_VOLTAGE_CMD
                and req_pkt[8] == AGGREGATE.AGGREGATE_TELEMETRY_REQUEST
            )
            or (
                req_pkt[5] == AGGREGATE.DIAG_MSG
                and req_pkt[6] == AGGREGATE.DEVICE_RESET_STAT
            )
            or (req_pkt[5] == 0x00 and req_pkt[6] == 0x11)  # Get Device Capabilities V2
        ):
            return res_pkt[8:]
        else:
            return res_pkt[12:]


class MctpNsmCmdV2(MctpCmd):
    @classmethod
    def _create_req(cls, type: int, cmd: int, msg: list[int]) -> list[int]:
        packet = []
        packet.append(MCTP_MESSAGE_TYPE.NSM)  # msg type, vendor defined – PCI
        packet.extend([0x10, 0xDE])  # NV PCI Vendor ID
        packet.append(0x81)  # rq + d + rsvd + instance ID
        packet.append(0x8A)  # OCP + OCP Type + OCP Version
        packet.append(type & 0xFF)  # Nvidia Message Type
        packet.append(cmd & 0xFF)  # NSM command code
        packet.append(0x00)  # reserved
        # 2 bytes for data size (little-endian)
        data_size = len(msg)
        packet.extend(
            [data_size & 0xFF, (data_size >> 8) & 0xFF]
        )  # data size as 2 bytes
        packet.extend([0x00, 0x00])  # 2 bytes padding after data size
        packet.extend(msg)  # data
        return packet

    @classmethod
    def _verify_res(cls, req_pkt: list[int], res_pkt: list[int]) -> None:
        size = int.from_bytes(res_pkt[10:12], byteorder="little")
        if req_pkt[0] != res_pkt[0]:
            raise MctpNsmCmd.InvalidPacket(
                f"Message type mismatch 0x{req_pkt[0]:02X}:0x{res_pkt[0]:02X}"
            )
        if req_pkt[1:3] != list(res_pkt[1:3]):
            raise MctpNsmCmd.InvalidPacket(
                f"PCI vendor ID mismatch {req_pkt[1:3]}:{list(res_pkt[1:3])}"
            )
        if req_pkt[3] & 0x1F != res_pkt[3] & 0x1F:
            raise MctpNsmCmd.InvalidPacket(
                f"Instance ID mismatch {req_pkt[3] & 0x1F}:{res_pkt[3] & 0x1F}"
            )
        if req_pkt[4] != res_pkt[4]:
            raise MctpNsmCmd.InvalidPacket(
                f"OCP, OCP type, OCP version mismatch {req_pkt[4]}:{res_pkt[4]}"
            )
        if req_pkt[5] != res_pkt[5]:
            raise MctpNsmCmd.InvalidPacket(
                f"Nvidia message type mismatch {req_pkt[5]}:{res_pkt[5]}"
            )
        if req_pkt[6] != res_pkt[6]:
            raise MctpNsmCmd.InvalidPacket(
                f"NSM command code mismatch {req_pkt[6]}:{res_pkt[6]}"
            )
        if res_pkt[7] != 0:
            raise MctpNsmCmd.CcReasonError(res_pkt)
        # Skip the size check for get rot state information and debug token commands
        if (req_pkt[5] == 0x06 and req_pkt[6] == 0x01) or (
            req_pkt[5] == 0x04 and req_pkt[6] in (0x01, 0x02, 0x03)
        ):  # Debug Token: Install(0x01), Erase(0x02), Query(0x03)
            return
        else:
            if size != len(res_pkt[12:]):
                raise MctpNsmCmd.InvalidPacket(
                    f"Data size mismatch {size}:{len(res_pkt[12:])}"
                )

    def execute(self, **arg) -> list[int]:
        type, cmd, message = self._req(**arg)
        req_pkt = self._create_req(type, cmd, message)
        self._client.write(req_pkt)
        res_pkt = self._client.read()
        self._verify_res(req_pkt, res_pkt)
        # get rot state information don't have reserved (2 bytes) & data size (2 bytes)
        if req_pkt[5] == 0x06 and req_pkt[6] == 0x01:
            return res_pkt[8:]
        else:
            return res_pkt[12:]
