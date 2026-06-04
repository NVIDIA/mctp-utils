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

import atexit
import logging
import socket
import socketserver
import subprocess
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar, Dict, Optional, Type, TypeVar

from mctp_utils.lib.enums.mctp_enums import MCTP_MESSAGE_TYPE
from mctp_utils.lib.exception import InvalidPacket
from mctp_utils.lib.format_utils import ByteFormatter
from mctp_utils.lib.transport_layer import MctpTransportLayer, TCPHeader


class MctpServer(ABC):
    """Abstract base class for MCTP server implementations."""

    @abstractmethod
    def start(self, background: bool = False) -> None:
        """Starts the MCTP server.

        Args:
            background (bool, optional): If True, the server will run in the background and cleanup when exit. Defaults to False.
        """
        pass


class MctpAppServer(MctpServer):
    """
    Originally MCTPAPP. This server class serves as MCTP Daemon to communicate with medium.
    This AppServer is used for medium {smbus, spb}.
    """

    def __init__(self, mctpapp: Path, s_eid: int, medium: str) -> None:
        self.mctp_server = self.server.mctp_server
        self._log = logging.getLogger(self.__class__.__name__)
        self._cmd = f"sudo {mctpapp} -v -e {s_eid:x} {medium} 1"

    def _close_daemon(self) -> None:
        subprocess.run(
            "sudo killall mctpapp",
            shell=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )

    def _start(self) -> None:
        self._log.debug(f"{self._cmd}")
        with open("mctpapp.log", "w") as fp:
            try:
                subprocess.run(self._cmd, shell=True, stdout=fp, stderr=fp, check=True)
            except KeyboardInterrupt:
                self._log.info("Exiting...")

    def start(self, background: bool = False) -> None:
        self._log.info("Starting MCTPAPP Server...")
        atexit.register(self._close_daemon)
        if background:
            thread = threading.Thread(name="mctpapp", target=self._start, daemon=True)
            thread.start()
        else:
            self._start()


Self = TypeVar("Self", bound="MctpHeader")


@dataclass()
class MctpHeader:
    """
    MCTP header as defined in the MCTP specification.
    """

    HEADER_LEN: ClassVar[int] = 4
    d_eid: int
    s_eid: int
    som: bool
    eom: bool
    seq: int
    to: bool
    msg_tag: int
    header_version: int = 1

    @classmethod
    def decode(cls: Type[Self], message: bytearray) -> Self:
        """
        Decodes a bytearray into a MctpHeader object.
        """
        if len(message) < cls.HEADER_LEN:
            raise ValueError(
                f"Message too short for MCTP header, expected {cls.HEADER_LEN} bytes, got {len(message)}"
            )

        header_version = message[0] & 0x0F
        d_eid = message[1] & 0xFF
        s_eid = message[2] & 0xFF

        flags = message[3]
        som = bool(flags & (1 << 7))
        eom = bool(flags & (1 << 6))
        seq = (flags >> 4) & 0b11
        to = bool(flags & (1 << 3))
        msg_tag = flags & 0b111

        return cls(d_eid, s_eid, som, eom, seq, to, msg_tag, header_version)

    def encode(self) -> bytearray:
        """
        Encodes a MctpHeader object into a bytearray.
        """
        header = bytearray()
        header.append(self.header_version & 0x0F)  # rsvd + hdr version
        header.append(self.d_eid & 0xFF)  # destination endpoint ID
        header.append(self.s_eid & 0xFF)  # source endpoint ID
        header.append(
            (
                (1 if self.som else 0) << 7  # 1 bit, som
                | (1 if self.eom else 0) << 6  # 1 bit, eom
                | (self.seq & 0b11) << 4  # 2 bit, pkt seq
                | (1 if self.to else 0) << 3  # 1 bit, to
                | (self.msg_tag & 0b111) << 0  # 3 bit, msg tag
            )
        )
        return header

    def __eq__(self, other: object) -> bool:
        """
        Compares two MctpHeader objects.
        Note: `som`, `eom`, `seq` and `to` are not considered for equality
        """
        if isinstance(other, MctpHeader):
            return (self.d_eid, self.s_eid, self.to, self.msg_tag) == (
                other.d_eid,
                other.s_eid,
                other.to,
                other.msg_tag,
            )
        return False

    def __hash__(self) -> int:
        """
        Returns a hash value for the MctpHeader object.
        Note: `som`, `eom`, `seq` and `to` are not considered for hash
        """
        return hash((self.d_eid, self.s_eid, self.to, self.msg_tag))


@dataclass(frozen=True)
class EIDPair:
    s_eid: int
    d_eid: int


@dataclass(frozen=True)
class Identity:
    """
    Represents a client identity using SEID and message tag.
    """

    s_eid: int
    msg_tag: int

    def __eq__(self, other: object) -> bool:
        """
        Compares two Identity objects based on SEID and tag.
        """
        if isinstance(other, Identity):
            return (self.s_eid, self.msg_tag) == (other.s_eid, other.msg_tag)
        return False

    def __str__(self) -> str:
        """
        String representation of the Identity object.
        """
        return f"Identity(SEID={self.s_eid}, tag={self.msg_tag})"


class MctpTCPServer(MctpServer):
    """
    A TCP server that bridges MCTP communication over a given transport layer
    to multiple TCP clients. It manages client connections and routes messages
    between the transport layer and the corresponding client based on a
    message type identifier.
    """

    class MctpRequestHandler(socketserver.BaseRequestHandler):
        """
        Handles individual client connections. Responsible for receiving client
        requests, updating mappings, and forwarding write requests to the
        transport layer via the main server instance.
        """

        def setup(self):
            self.mctp_server: MctpTCPServer = self.server.mctp_server
            self._log = logging.getLogger(self.__class__.__name__)
            self._log.info(f"New client connection from {self.client_address}")

        def _read(self, length: int) -> bytearray:
            try:
                data = bytearray()
                bytes_remaining = length

                while bytes_remaining > 0:
                    chunk = self.request.recv(bytes_remaining)
                    if not chunk:
                        if data:
                            raise ConnectionAbortedError(
                                "Connection closed by client while reading"
                            )
                        return data

                    data.extend(chunk)
                    bytes_remaining -= len(chunk)

                return data
            except socket.timeout:
                # Timeout specifically during recv
                raise TimeoutError(
                    f"Timeout waiting for data from client {self.client_address}"
                )
            except Exception as e:
                self._log.error(f"Error reading from client {self.client_address}: {e}")
                raise  # Re-raise other errors

        def handle(self):
            """
            Receives data from the client and processes it.
            """
            # Store identity associated with this handler for verification and cleanup
            id: Optional[Identity] = None
            msg_type, d_eid = None, None

            while not self.mctp_server._shutdown_event.is_set():
                try:
                    # Read TCP header
                    data = self._read(TCPHeader.HEADER_LEN)
                    if not data:
                        self._log.info(
                            f"Client {self.client_address} connection closed."
                        )
                        break

                    tcp_header = TCPHeader.decode(data)
                    self._log.debug(f"Received TCP header: {tcp_header}")
                    # Read payload based on TCP header length
                    payload = self._read(tcp_header.payload_len)
                    if not payload:
                        raise ConnectionAbortedError(
                            "Connection closed by client while reading"
                        )
                    if (
                        len(payload) != tcp_header.payload_len
                    ):  # check legnth consistency
                        self._log.error(
                            f"[TCP Server] Received invalid payload length for register socket. Expected {tcp_header.payload_len}, got {len(payload)}, payload: {ByteFormatter.bytes_to_str(payload)}"
                        )
                        raise RuntimeError(
                            f"[TCP Server] Received invalid payload length for register socket. Expected {tcp_header.payload_len}, got {len(payload)}"
                        )

                    self._log.debug(
                        f"Received payload: {ByteFormatter.bytes_to_str(payload)}"
                    )

                    if tcp_header.payload_len == 2:
                        # This is a message to register socket
                        self._log.debug(
                            f"[TCP Server] Registering socket for deid={tcp_header.d_eid}, msg_type={payload[0]}"
                        )
                        msg_type, d_eid = payload[0], tcp_header.d_eid
                        if (
                            msg_type != MCTP_MESSAGE_TYPE.PLDM
                        ):  # only PLDM fw update uses msg_type and deid to register socket
                            self._log.error(
                                f"[TCP Server] Received invalid msg_type for register socket. Expected PLDM={MCTP_MESSAGE_TYPE.PLDM}, got {msg_type}, payload: {ByteFormatter.bytes_to_str(payload)}"
                            )
                        self.mctp_server.register_socket_by_msg_type(
                            tcp_header.d_eid, msg_type, self.request
                        )
                        continue

                    if not id:
                        if not tcp_header.to:
                            self._log.warning(
                                f"Client {self.client_address} sent first message with TO=0, terminating connection."
                            )
                            break

                        id = self.mctp_server.register_socket(
                            EIDPair(tcp_header.s_eid, tcp_header.d_eid), self.request
                        )
                    else:
                        if tcp_header.to:
                            tcp_header.msg_tag = (
                                id.msg_tag
                            )  # re-use the same msg_tag for the same client's request

                    try:
                        if id.msg_tag != tcp_header.msg_tag:
                            self._log.warning(
                                f"id and TCP_HEADER's tag are different. id: {id}, tcp_header.msg_tag: {tcp_header.msg_tag}, tcp_header.to: {tcp_header.to}"
                            )
                        bytes_written = self.mctp_server.write(
                            id.s_eid,
                            tcp_header.d_eid,
                            id.msg_tag,
                            tcp_header.to,
                            payload,
                        )
                        self._log.debug(
                            f"wrote {bytes_written} payload bytes for ID={id} to transport layer."
                        )
                    except Exception as e:
                        self._log.error(
                            f"Error writing to transport layer for {self.client_address} {id}: {e}"
                        )
                        break

                except TimeoutError:
                    # Catch timeout from self._read()
                    self._log.warning(
                        f"Timeout waiting for data from client {self.client_address}. Closing connection."
                    )
                    break
                except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
                    self._log.info(f"Client {self.client_address} connection lost.")
                    break
                except InvalidPacket as e:
                    self._log.error(
                        f"Invalid TCP packet received from client {self.client_address}: {e}. Closing connection."
                    )
                    break
                except Exception as e:
                    self._log.error(f"Error handling client {self.client_address}: {e}")
                    break

            if msg_type and d_eid:
                self.mctp_server.unregister_socket_by_msg_type(d_eid, msg_type)

            if id:
                self.mctp_server.unregister_socket(id.s_eid, id.msg_tag, self.request)

    def __init__(
        self,
        transport_layer: MctpTransportLayer,
        host="localhost",
        port=5000,
        forward_nsm_events: bool = False,
        max_payload_size: int = 68,
    ):
        """
        Args:
            forward_nsm_events: If True, NSM messages with TO=1 will be
                forwarded to registered TCP clients.  If False (default) such
                messages are silently dropped.
        """
        self._log = logging.getLogger(self.__class__.__name__)
        self._transport_layer = transport_layer
        self._host = host
        self._port = port
        self._forward_nsm_events = forward_nsm_events
        self._max_payload_size = max_payload_size

        self._dict_lock = threading.Lock()
        self._mapping: Dict[
            int, Dict[int, socket.socket]
        ] = {}  # seid -> {tag -> socket}

        socketserver.ThreadingTCPServer.allow_reuse_address = True
        # socketserver.ThreadingTCPServer.timeout = 15
        self._server = socketserver.ThreadingTCPServer(
            (self._host, self._port), self.MctpRequestHandler
        )
        self._server.mctp_server = self

        self._shutdown_event = threading.Event()
        self._reader_thread = None
        self._server_thread = None
        self._log.debug(
            f"MctpServer initialized. Listening on {self._host}:{self._port}. Using transport: {type(transport_layer).__name__}. NSM event forwarding: {self._forward_nsm_events}"
        )

    def register_socket(
        self,
        eid_pair: EIDPair,
        socket: socket.socket,
    ) -> Identity:
        """
        Registers a socket for a given SEID and tag.
        msg_tag will be assigned.
        An RuntimeError will be raised if msg_tag can't be assigned due to insufficient tags (An SEID can have at most 7 msg_tags)
        """
        with self._dict_lock:
            msg_tag_map = self._mapping.setdefault(eid_pair.s_eid, {})
            if len(msg_tag_map) >= 8:
                raise RuntimeError(
                    f"No available message tags for SEID {eid_pair.s_eid}. Allocated: {msg_tag_map.keys()}"
                )
            assigned_msg_tag = msg_tag_map.keys()
            for potential_tag in range(0, 8):
                if potential_tag not in assigned_msg_tag:
                    msg_tag_map[potential_tag] = socket
                    id = Identity(eid_pair.s_eid, potential_tag)
                    self._log.debug(
                        f"Registered new client: {id}, current mapping: {self._mapping}"
                    )
                    return id

            self._log.error(
                f"No available message tags for SEID {eid_pair.s_eid} though is should be checked before"
            )
            raise RuntimeError(
                f"No available message tags for SEID {eid_pair.s_eid}. Allocated: {msg_tag_map.keys()}"
            )

    def unregister_socket(self, s_eid: int, msg_tag: int, socket: socket.socket):
        """
        Unregisters a socket for a given seid and msg_tag.
        """
        with self._dict_lock:
            msg_tag_map = self._mapping.setdefault(s_eid, {})
            if msg_tag not in msg_tag_map:
                self._log.warning(
                    f"Attempted to unregister msg_tag {msg_tag} for {s_eid}, but it was not found in the registered set: {msg_tag_map.keys()}"
                )
                return
            recorded_socket = msg_tag_map.pop(msg_tag)
            if not msg_tag_map:
                self._mapping.pop(s_eid)
            if recorded_socket == socket:
                self._log.debug(f"Deregistered msg_tag {msg_tag} for SEID={s_eid}")
            else:
                self._log.warning(
                    f"Socket mismatch during deregistration for SEID={s_eid}. Expected {socket}, found {recorded_socket}"
                )

    def register_socket_by_msg_type(
        self, d_eid: int, msg_type: int, socket: socket.socket
    ) -> None:
        """
        Registers a socket for a given DEID and msg_type.
        This is to deal with PLDM's request from FD.
        """
        with self._dict_lock:
            self._mapping[(msg_type, d_eid)] = socket

        self._log.debug(
            f"[TCP Server] Registered socket for msg_type={msg_type}, d_eid={d_eid}. Current mapping: {self._mapping}"
        )

    def unregister_socket_by_msg_type(self, d_eid: int, msg_type: int) -> None:
        """
        Unregisters a socket for a given DEID and msg_type.
        """
        with self._dict_lock:
            self._mapping.pop((msg_type, d_eid))

        self._log.debug(
            f"[TCP Server] Unregistered socket for msg_type={msg_type}, d_eid={d_eid}. Current mapping: {self._mapping}"
        )

    def get_socket_by_msg_type(
        self, msg_type: int, s_eid: int
    ) -> Optional[socket.socket]:
        """
        Returns the socket for a given message type and source EID combination.
        """
        with self._dict_lock:
            return self._mapping.get(
                (msg_type, s_eid)
            )  # reverse the direction because this func will be called by endpoint

    def get_socket(self, id: Identity) -> Optional[socket.socket]:
        """
        Returns the socket for a given identity.
        """
        with self._dict_lock:
            msg_mapping = self._mapping.get(id.s_eid)
            if msg_mapping:
                return msg_mapping.get(id.msg_tag)
            else:
                self._log.warning(f"No socket found for {id}")
                return None

    def _dispatch_message(self, header: MctpHeader, payload: bytearray) -> None:
        """
        Dispatches a message to the appropriate client socket based on DEID and tag.
        Special case:
            1. PLDM message with TO=1. We'll use (msg_type, s_eid) to get the socket.
            2. TO=1 but not PLDM and not NSM message. Discard.
        """
        self._log.info(
            f"Dispatching: {header} Payload: {ByteFormatter.bytes_to_str(payload)}"
        )
        # If to is true, we only accept PLDM or NSM request.
        # If PLDM message, we should use (msg_type, s_eid) to get the socket.
        if header.to:
            if payload[0] not in (MCTP_MESSAGE_TYPE.NSM, MCTP_MESSAGE_TYPE.PLDM):
                self._log.warning(
                    "[TCP DISPATCH] Received event message. Non-PLDM/NSM with TO=1 – discarded."
                )
                return

            if payload[0] == MCTP_MESSAGE_TYPE.NSM:
                if not self._forward_nsm_events:
                    self._log.debug(
                        f"[TCP DISPATCH] NSM event forwarding is disabled. Discarding NSM event: {ByteFormatter.bytes_to_str(payload)}"
                    )
                    return
                id = Identity(header.d_eid, header.msg_tag)
                target_socket = self.get_socket(id)
            else:  # PLDM
                target_socket = self.get_socket_by_msg_type(payload[0], header.s_eid)
        else:
            id = Identity(header.d_eid, header.msg_tag)
            target_socket = self.get_socket(id)

        if target_socket:
            # Create TCP header for the client
            tcp_header = TCPHeader(
                header.d_eid,
                header.s_eid,
                header.msg_tag,
                header.to,
                len(payload),
            )
            try:
                full_tcp_message = tcp_header.encode() + payload
                self._log.debug(
                    f"Sending {len(full_tcp_message)} bytes to {target_socket.getpeername()} for DEID {header.d_eid} tag {header.msg_tag}"
                )
                target_socket.sendall(full_tcp_message)
            except Exception as e:
                self._log.error(
                    f"Error sending message to {target_socket.getpeername()} for DEID {header.d_eid} tag {header.msg_tag}: {e}"
                )
                # Clean up socket and mapping if send fails
                try:
                    target_socket.close()
                except Exception:
                    pass  # Ignore errors during close
                # TODO: don't unregister here, handle will do it. We should use threading.Event() to handle this signal
        else:
            self._log.warning(
                f"In dispatch_message: No socket found for DEID {header.d_eid} tag {header.msg_tag}. TO={header.to} Msg_type={payload[0]}. Discarding message: {ByteFormatter.bytes_to_str(payload)}"
            )

    def _reader_loop(self):
        """
        Continuously reads from the transport layer and dispatches messages
        to the appropriate client socket.
        """
        self._log.debug("Reader thread started.")

        # If we have current message in the loop, meaning we haven't received EOM yet
        current_message_header: Optional[MctpHeader] = None
        current_message_payload: Optional[bytearray] = None
        # Dictionary to save payloads with MctpHeader as key, this is a workaround for header mismatch
        self._message_buffer: Dict[
            MctpHeader, bytearray
        ] = {}  # MctpHeader -> bytearray

        while not self._shutdown_event.is_set():
            try:
                # Read one logical packet/message from the transport layer
                message = self._transport_layer.read()

                if not message:
                    time.sleep(0.01)
                    continue

                # Check for shutdown signal
                if message == bytearray([0xFF, 0xFF, 0xFF, 0xFF]):
                    self._log.debug(
                        "Received shutdown signal from transport layer, exiting reader loop."
                    )
                    break

                new_header = MctpHeader.decode(message)
                new_payload = message[MctpHeader.HEADER_LEN :]
                self._log.debug(
                    f"[RX Transport] {new_header} data: {ByteFormatter.bytes_to_str(new_payload)}"
                )
                # Error handling for header mismatch
                # 1. No current header but received packet without SOM (meaning this is the middle of multi-packet)
                #    check buffer if match and use it as current header, else discard
                # 2. Have current header but received packet with different header (w/ or w/o SOM)
                #    if w/ SOM, use it as current header and save the old current header to buffer
                #    if w/o SOM, check buffer if match and use it as current header, else discard
                if (current_message_header is None and not new_header.som) or (
                    current_message_header is not None
                    and current_message_header != new_header
                    and not new_header.som
                ):
                    self._log.debug(
                        f"Received mismatching header packet. Current: {current_message_header}, New: {new_header}, search from buffer."
                    )
                    if new_header in self._message_buffer:
                        # Save current message to buffer and switch to the matching one
                        self._message_buffer[
                            current_message_header
                        ] = current_message_payload
                        # Use the matching header from the buffer as the current_message_header (to retrieve the correct seq)
                        current_message_header = next(
                            key
                            for key in self._message_buffer.keys()
                            if key == new_header
                        )
                        current_message_payload = self._message_buffer.pop(
                            current_message_header
                        )
                        self._log.info(
                            f"Matched message from buffer. Header: {current_message_header}, Payload: {ByteFormatter.bytes_to_str(current_message_payload)}"
                        )
                    else:
                        self._log.debug(
                            f"No message found in buffer for {new_header}, discard."
                        )
                        continue
                elif (
                    current_message_header is not None
                    and current_message_header != new_header
                    and new_header.som
                ):
                    # Save the current message to buffer and start a new message
                    self._log.debug(
                        f"Received mismatching header packet. Current: {current_message_header}, New: {new_header}. Save current to buffer."
                    )
                    self._message_buffer[
                        current_message_header
                    ] = current_message_payload
                    current_message_header = None
                    current_message_payload = None

                if not current_message_header:  # Start a new message
                    # Filter single packet event
                    if new_header.som and new_header.eom and new_header.to:
                        self._log.debug(
                            f"Received single packet request. Header: {new_header}."
                        )  # TODO: remove this two lines print
                        self._log.debug(
                            f"Payload: {ByteFormatter.bytes_to_str(new_payload)}"
                        )
                        # The reason to check event after the above check is that we don't have MSG_TYPE header if it is the middle of a multi-packet message
                        if new_payload[0] == MCTP_MESSAGE_TYPE.NSM:
                            # Check if NSM event forwarding is enabled
                            if not self._forward_nsm_events:
                                self._log.debug(
                                    f"Received single packet NSM event. NSM event forwarding is disabled. Discarding: {ByteFormatter.bytes_to_str(new_payload)}"
                                )
                                continue
                        elif new_payload[0] != MCTP_MESSAGE_TYPE.PLDM:
                            # Only accept PLDM or NSM request
                            self._log.warning(
                                f"Received single packet event. Header: {new_header}. Data: {ByteFormatter.bytes_to_str(new_payload)}. Discarding."
                            )
                            continue

                    current_message_header = new_header
                    current_message_payload = new_payload

                elif current_message_header == new_header:  # Continue existing message
                    expected_seq = (current_message_header.seq + 1) % 4
                    if (
                        new_header.seq != expected_seq
                    ):  # Sequence number mismatch - discard message
                        self._log.error(
                            f"Sequence number mismatch. Expected {expected_seq}, got {new_header.seq}. Discarding current message assembly. Current Header: {current_message_header}"
                        )
                        current_message_header = None
                        current_message_payload = None
                        continue

                    current_message_header = new_header
                    current_message_payload.extend(new_payload)  # Assembly

                else:
                    raise RuntimeError(
                        f"Unexpected case. Current:{current_message_header}, New:{new_header}."
                    )

                if current_message_header is not None and current_message_header.eom:
                    self._log.debug(
                        f"Completed message reassembly. Header: {current_message_header}, Payload: {ByteFormatter.bytes_to_str(current_message_payload)}"
                    )
                    self._dispatch_message(
                        current_message_header, current_message_payload
                    )
                    current_message_header = None
                    current_message_payload = None

            except TimeoutError:
                if current_message_header is not None:
                    self._log.warning(
                        f"Timeout from transport layer while waiting for EOM. Discarding partially assembled message. Header: {current_message_header}"
                    )
                current_message_header = None
                current_message_payload = None
                continue
            except InvalidPacket as e:
                self._log.error(f"Invalid packet received from transport layer: {e}")
                current_message_header = None
                current_message_payload = None
                continue
            except Exception as e:
                self._log.exception(
                    f"Unexpected error in reader thread: {e}. Stopping reader loop."
                )
                self._shutdown_event.set()  # Signal server shutdown
                break

        self._log.debug("[TCP] Reader thread finished.")

    def write(self, s_eid: int, d_eid: int, msg_tag: int, to: bool, payload: bytearray):
        """
        Writes payload to the transport layer with proper MCTP headers.
        Splits the payload into chunks not exceeding 64 bytes each.
        """
        self._log.debug(f"Writing payload of {len(payload)} bytes to transport layer")

        total_bytes_written = 0
        seq = 0
        num_chunks = (
            len(payload) + self._max_payload_size - 1
        ) // self._max_payload_size

        for i in range(
            0, len(payload), self._max_payload_size
        ):  # i is more like a offset to the start of next seq position
            chunk = payload[i : i + self._max_payload_size]
            som = i == 0
            eom = i + self._max_payload_size >= len(payload)

            header = MctpHeader(
                d_eid=d_eid,
                s_eid=s_eid,
                som=som,
                eom=eom,
                seq=seq,
                to=to,
                msg_tag=msg_tag,
            ).encode()

            packet = header + chunk

            try:
                bytes_written = self._transport_layer.write(packet)
                total_bytes_written += bytes_written
                chunk_index = i // self._max_payload_size + 1
                self._log.debug(
                    f"Wrote packet {chunk_index}/{num_chunks}: som={som}, eom={eom}, seq={seq}, size={len(packet)} bytes"
                )

                seq = (seq + 1) % 4

            except Exception as e:
                self._log.error(f"Error writing to transport layer: {e}")
                raise

        self._log.debug(
            f"Successfully wrote {total_bytes_written} bytes in {num_chunks} packets"
        )
        return total_bytes_written

    def start(self, background: bool = False):
        """Starts the background reader thread and the TCP server. It will block until KeyboardInterrupt."""
        if self._reader_thread is not None and self._reader_thread.is_alive():
            self._log.warning("Server already started.")
            return

        self._log.info("Starting MctpServer...")
        self._shutdown_event.clear()

        self._reader_thread = threading.Thread(
            name="mctp_tcp_server_reader", target=self._reader_loop, daemon=True
        )
        self._reader_thread.start()
        try:
            self._log.debug(f"TCP Server listening on {self._host}:{self._port}")
            self._server_thread = threading.Thread(
                name="mctp_tcp_server", target=self._server.serve_forever, daemon=True
            )
            self._server_thread.start()
            atexit.register(self._stop)
            if not background:
                self._listen_on_shutdown_event()  # TODO: if not background, we can run non-daemon server thread without this wait ?
            else:
                try:
                    socket.create_connection((self._host, self._port), timeout=3.0)
                    self._log.info("TCP server is ready to accept connections")
                except socket.error as e:
                    self._log.warning(f"TCP server is not ready yet: {e}")
        except KeyboardInterrupt:
            self._log.info("KeyboardInterrupt received.")
        except Exception as e:
            self._log.exception(f"Unexpected error in start(): {e}")

    def _listen_on_shutdown_event(self):
        self._shutdown_event.wait()

    def _stop(self):
        """Shuts down the server, reader thread, and transport layer."""
        self._log.info("[TCP] Stopping MctpServer...")

        self._shutdown_event.set()

        self._server.shutdown()
        self._server.server_close()
        self._log.debug("TCP server shutdown.")

        try:  # should stop transport layer first to avoid read error
            self._log.info("Closing transport layer...")
            self._transport_layer.close()
            self._log.info("Transport layer closed successfully.")
        except Exception as e:
            self._log.error(f"Error closing transport layer: {e}")

        self._log.info("Waiting for TCP layer to stop...")
        if self._reader_thread and self._reader_thread.is_alive():
            # the thread is blocked in a USB read operation when the shutdown is initiated.
            self._reader_thread.join(timeout=10.0)
            if self._reader_thread.is_alive():
                self._log.warning("Reader thread did not stop within timeout.")
        self._reader_thread = None

        if self._server_thread and self._server_thread.is_alive():
            self._log.info("Waiting for server thread to stop...")
            self._server_thread.join(timeout=5.0)
            if self._server_thread.is_alive():
                self._log.warning("Server thread did not stop within timeout.")

        with self._dict_lock:
            self._mapping.clear()

        self._log.info("MctpServer stopped.")
