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
import struct
import sys
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import ClassVar, Type, TypeVar

try:
    import posix_ipc  # type: ignore
except Exception:
    posix_ipc = None  # type: ignore[assignment]
import usb.core
import usb.util
from mctp_utils.lib.exception import InvalidPacket
from mctp_utils.lib.format_utils import ByteFormatter
from usb.backend import libusb1


class MctpTransportLayer(ABC):
    """
    Abstract base class defining the interface for MCTP transport layers.

    Subclasses must implement the read and write methods to handle the specifics
    of the underlying communication medium (e.g., USB, I2C, SPI) and any necessary
    data formatting or wrapping required by that medium. Initialization should be
    done in the __init__ method, and cleanup in the close method.
    """

    def __init__(self):
        self._log = logging.getLogger(self.__class__.__name__)
        self.shutdown_signal = bytearray([0xFF, 0xFF, 0xFF, 0xFF])

    @abstractmethod
    def write(self, data: bytearray) -> int:
        """
        Writes data over the communication medium.
        This method should handle any medium-specific framing/wrapping.

        Args:
            data: A bytearray object representing the raw MCTP message payload to send.

        Returns:
            The number of *payload* bytes written.

        Raises:
            NotImplementedError: If the method is not implemented by the subclass.
            Exception: Subclasses may raise exceptions related to communication errors
                       (e.g., timeout, connection issues).
        """
        raise NotImplementedError

    @abstractmethod
    def read(self) -> bytearray:
        """
        Reads data from the communication medium.
        This method should handle any medium-specific framing/unwrapping and verification.

        Returns:
            A bytearray object representing the raw MCTP message payload received.
            Returns an empty bytearray if no data is available (e.g., on timeout).

        Raises:
            NotImplementedError: If the method is not implemented by the subclass.
            Exception: Subclasses may raise exceptions related to communication errors
                       (e.g., timeout, connection issues, invalid format).
        """
        raise NotImplementedError

    @abstractmethod
    def close(self):
        """
        Cleans up or closes the communication layer.
        Subclasses MUST implement this to release resources (e.g., close device).
        """
        raise NotImplementedError


class MctpUsbTransportLayer(MctpTransportLayer):
    """
    MCTP transport layer implementation for USB using pyusb.
    Handles device discovery, endpoint management, and raw USB reads/writes.
    Adds/removes the 4-byte DMTF USB header.
    Initialization happens upon instantiation.
    """

    DMTF_ID = 0x1AB4
    HEADER_LEN = 4

    def __init__(
        self,
        vid: int = 0x0955,
        pid: int = 0x0000,
        bus_number: int = 0,
        device_number: int = 0,
        timeout: int = 30000,
    ) -> None:
        super().__init__()
        self._vid = vid
        self._pid = pid
        self._bus_number = bus_number
        self._device_number = device_number
        self._timeout = timeout
        self._dev = None
        self._ep_out = None
        self._ep_in = None
        self._read_buffer = bytearray()  # Initialize the read buffer
        self._shutdown = (
            threading.Event()
        )  # Initialize shutdown event, will be set by close()
        self._write_lock = threading.Lock()

        # --- Initialization moved from start() to __init__ ---
        self._log.info(
            "Initializing USB transport: VID=0x%04X, PID=0x%04X, bus=%s, device=%s...",
            self._vid,
            self._pid,
            self._bus_number,
            self._device_number,
        )
        be = libusb1.get_backend()
        try:
            if bus_number and device_number:
                self._dev = usb.core.find(
                    custom_match=lambda d: d.bus == bus_number
                    and d.address == device_number,
                    backend=be,
                )
            elif pid == 0:
                devices = list(
                    usb.core.find(find_all=True, idVendor=self._vid, backend=be)
                )
                if not devices:
                    raise ValueError(f"No device found with VID=0x{self._vid:04X}")
                self._dev = devices[0]  # Use the first found device if no PID specified
            else:
                self._dev = usb.core.find(
                    idVendor=self._vid, idProduct=self._pid, backend=be
                )

            if self._dev is None:
                pid_str = f"0x{self._pid:04X}" if self._pid else "any"
                raise ValueError(
                    f"USB device not found: VID=0x{self._vid:04X}, PID={pid_str}"
                )

            self._log.info(
                "Found device: VID=0x%04X, PID=0x%04X, BUS=%s, DEVICE=%s",
                self._dev.idVendor,
                self._dev.idProduct,
                self._dev.bus,
                self._dev.address,
            )

            if sys.platform.startswith("linux") and self._dev.is_kernel_driver_active(
                0
            ):
                self._log.debug("Detaching kernel driver from interface 0")
                self._dev.detach_kernel_driver(0)

            self._log.debug("Claiming interface 0")
            usb.util.claim_interface(self._dev, 0)

            cfg = self._dev.get_active_configuration()
            intf = cfg[(0, 0)]

            self._ep_out = usb.util.find_descriptor(
                intf,
                custom_match=lambda e: usb.util.endpoint_direction(e.bEndpointAddress)
                == usb.util.ENDPOINT_OUT,
            )
            self._ep_in = usb.util.find_descriptor(
                intf,
                custom_match=lambda e: usb.util.endpoint_direction(e.bEndpointAddress)
                == usb.util.ENDPOINT_IN,
            )

            if not self._ep_out:
                raise ValueError("ENDPOINT_OUT not found on interface 0")
            self._log.debug(
                "Found ENDPOINT_OUT: Address=0x%02X",
                self._ep_out.bEndpointAddress,
            )
            if not self._ep_in:
                raise ValueError("ENDPOINT_IN not found on interface 0")
            self._log.debug(
                "Found ENDPOINT_IN: Address=0x%02X",
                self._ep_in.bEndpointAddress,
            )

            self._log.info("USB transport layer initialized successfully.")

        except usb.core.USBError as e:
            self._log.error("USB Error during initialization: %s", e)
            # Clean up resources if initialization fails partially
            self.close()
            raise ConnectionError(f"Failed to initialize USB transport: {e}") from e
        except Exception as e:
            self._log.error("Unexpected error during USB initialization: %s", e)
            # Clean up resources if initialization fails partially
            self.close()
            raise ConnectionError(f"Failed to initialize USB transport: {e}") from e

    def close(self):
        """Release the USB device and interface."""
        self._shutdown.set()  # Signal shutdown

        if self._dev:
            self._log.debug(
                "Closing USB transport: VID=0x%04X PID=0x%04X, BUS=%s, DEVICE=%s...",
                self._dev.idVendor,
                self._dev.idProduct,
                self._dev.bus,
                self._dev.address,
            )
            try:
                if self._ep_in or self._ep_out:
                    # Only release interface if endpoints were found (implies claimed)
                    usb.util.release_interface(self._dev, 0)
                    self._log.debug("Released USB interface 0.")

                try:
                    self._log.debug("Disposing USB resources...")
                    usb.util.dispose_resources(self._dev)
                except Exception as e:
                    self._log.error("Error disposing USB resources: %s", e)
                self._log.debug("Released USB device resources.")
            except usb.core.USBError as e:
                self._log.error("Error releasing USB device: %s", e)
            except Exception as e:
                self._log.error("Unexpected error during USB close: %s", e)
            finally:
                self._dev = None
                self._ep_in = None
                self._ep_out = None
                self._read_buffer = bytearray()  # Reset the read buffer
                self._log.info("USB transport layer closed successfully.")
        else:
            self._log.debug(
                "USB transport layer close() called but device was not initialized or already closed."
            )

    def _header_encode(self, payload_len: int) -> bytearray:
        """Creates the 4-byte DMTF USB header using struct."""
        packet_len = payload_len + self.HEADER_LEN
        # Truncate packet_len to fit in a single byte for the header, log if necessary
        header_len_byte = packet_len & 0xFF
        if packet_len > 255:
            self._log.warning(
                "Packet length (%d) exceeds 255. Header length byte will truncate to %d.",
                packet_len,
                header_len_byte,
            )

        # '>' = big-endian
        # H = unsigned short (2 bytes) for DMTF ID
        # B = unsigned char (1 byte) for Reserved (0x00)
        # B = unsigned char (1 byte) for Length
        try:
            header_bytes = struct.pack(">HBB", self.DMTF_ID, 0x00, header_len_byte)
            return bytearray(header_bytes)
        except struct.error as e:
            self._log.error("Struct packing error: %s", e)
            raise ValueError("Failed to pack USB header") from e

    def write(self, data: bytearray) -> int:
        """
        Writes data to the USB OUT endpoint, prepending the DMTF header.
        """
        if self._ep_out is None:
            raise ConnectionError("USB transport layer not initialized or closed.")

        payload_len = len(data)
        header = self._header_encode(payload_len)

        packet = header + data
        self._log.info("[TX] %s", ByteFormatter.bytes_to_str(packet))

        try:
            with self._write_lock:
                bytes_written = self._ep_out.write(packet, timeout=self._timeout)

            if bytes_written < len(packet):
                raise ConnectionError(
                    f"USB write error: Only wrote {bytes_written} bytes (less than packet length {len(packet)})."
                )

            return bytes_written - self.HEADER_LEN  # Return payload bytes count

        except usb.core.USBTimeoutError:
            self._log.error("USB write timeout (%dms)", self._timeout)
            raise TimeoutError(f"USB write timeout ({self._timeout}ms)")
        except usb.core.USBError as e:
            self._log.error("USB write error: %s", e)
            if e.errno == 32:
                raise ConnectionAbortedError("USB write failed: Broken pipe") from e
            raise ConnectionError(f"USB write error: {e}") from e
        except Exception as e:
            self._log.error("Unexpected USB write error: %s", e)
            raise

    def _verify_header(self, header: bytearray) -> int:
        """Verifies the received USB header and returns the payload length."""
        if len(header) < self.HEADER_LEN:
            # Should not happen if called after reading HEADER_LEN bytes, but check defensively
            raise InvalidPacket(
                f"Header too short: Expected {self.HEADER_LEN} bytes, got {len(header)}."
            )

        try:
            received_dmtf_id, reserved, packet_len = struct.unpack(">HBB", header)
        except struct.error as e:
            self._log.error("Struct unpacking error on header: %s", e)
            raise InvalidPacket(f"Failed to unpack USB header: {e}") from e

        if received_dmtf_id != self.DMTF_ID:
            raise InvalidPacket(
                f"DMTF ID mismatch. Expected 0x{self.DMTF_ID:04X}, received 0x{received_dmtf_id:04X}"
            )

        if reserved != 0x00:
            self._log.warning("Reserved byte in header is non-zero: %#04x", reserved)

        if packet_len < self.HEADER_LEN:
            raise InvalidPacket(
                f"Invalid packet length in header ({packet_len}). Must be >= {self.HEADER_LEN}."
            )

        payload_len = packet_len - self.HEADER_LEN
        return payload_len

    def _read(self, length: int) -> bytearray:
        """
        Reads exactly the specified number of bytes from the USB IN endpoint,
        using an internal buffer populated by reading wMaxPacketSize chunks.

        Args:
            length: Number of bytes to read

        Returns:
            A bytearray containing exactly 'length' bytes of data
            Returns bytearray([0xFF, 0xFF, 0xFF, 0xFF]) if transport layer is shutting down
        """
        if not self._ep_in:
            raise ConnectionError("USB transport layer not initialized or closed.")

        # While buffer doesn't have enough data
        while not self._shutdown.is_set() and len(self._read_buffer) < length:
            try:
                chunk = self._ep_in.read(self._ep_in.wMaxPacketSize, self._timeout)
                if chunk:
                    self._log.debug(
                        "[Internal Buffer] Read %d bytes from USB IN endpoint (max_packet_size=%d).",
                        len(chunk),
                        self._ep_in.wMaxPacketSize,
                    )
                    self._read_buffer.extend(chunk)
                    self._log.debug(
                        "[Internal Buffer] current buffer size: %d",
                        len(self._read_buffer),
                    )
                else:
                    self._log.warning(
                        "USB read returned 0 bytes before timeout or required length met."
                    )
            except usb.core.USBError:
                if self._shutdown.is_set():
                    self._log.debug(
                        "USB transport layer is shutting down while reading, returning shutdown signal."
                    )
                    return bytearray([0xFF, 0xFF, 0xFF, 0xFF])
                raise

        if self._shutdown.is_set():
            self._log.warning(
                "USB transport layer shuts down, returning shutdown signal."
            )
            return bytearray([0xFF, 0xFF, 0xFF, 0xFF])

        # If we reach here, buffer has enough data
        data_to_return = self._read_buffer[:length]
        self._read_buffer = self._read_buffer[length:]  # Update buffer by slicing
        self._log.debug(
            "[Internal Buffer] Consumed %d bytes, remaining %d bytes.",
            length,
            len(self._read_buffer),
        )
        return data_to_return

    def read(self) -> bytearray:
        """
        Reads data from the USB IN endpoint, verifies and removes the DMTF header.
        Returns only the payload.
        Returns bytearray([0xFF, 0xFF, 0xFF, 0xFF]) if transport layer is shutting down.
        """
        if not self._ep_in:
            raise ConnectionError("USB transport layer not initialized or closed.")

        try:
            header = self._read(self.HEADER_LEN)
            if header == bytearray([0xFF, 0xFF, 0xFF, 0xFF]):
                self._log.debug("Received shutdown signal from transport layer.")
                return header

            payload_len = self._verify_header(header)

            if payload_len > 0:
                payload = self._read(payload_len)
                self._log.info("[RX] %s", ByteFormatter.bytes_to_str(header + payload))
                return payload
            else:
                self._log.warning("Received header with empty payload.")
                return bytearray()

        except usb.core.USBTimeoutError:
            # self._log.warning(f"USB read timeout ({self._timeout}ms) while reading.")
            raise TimeoutError("USB read timeout while reading")
        except InvalidPacket as e:
            self._log.error("USB read error: %s", e)
            raise
        except usb.core.USBError as e:
            if e.errno == 32:
                self._log.error("USB read error: Broken pipe (errno 32)")
                raise ConnectionAbortedError("USB read error: Broken pipe") from e
            else:
                self._log.error("USB read error: %s", e)
                raise ConnectionError(f"USB read error: {e}") from e
        except Exception as e:
            self._log.error("Unexpected USB read error: %s", e)
            raise


class MctpMQTransportLayer(MctpTransportLayer):
    """
    Transport layer for Message Queue.
    """

    class MQHeader:
        LENGTH: ClassVar[
            int
        ] = 4  # packet_length(2) + packet_interface(1) + reserved0(1)
        logger: ClassVar[logging.Logger] = logging.getLogger(__qualname__)

        def __init__(self, data_length: int, interface: int = 14, reserved0: int = 0):
            self.packet_length = data_length
            self.packet_interface = interface
            self.reserved0 = reserved0

        def encode(self) -> bytearray:
            # form MQ header
            packet_length = struct.pack("<H", self.packet_length)
            packet_interface = struct.pack("<B", self.packet_interface)
            reserved0 = struct.pack("<B", self.reserved0)
            return bytearray(packet_length + packet_interface + reserved0)

        @classmethod
        def decode(cls, data: bytearray) -> "MctpMQTransportLayer.MQHeader":
            cls._verify_data(data)
            header = data[: cls.LENGTH]

            cls.logger.debug(
                "Decoding MQ header: %s", ByteFormatter.bytes_to_str(header)
            )
            packet_length, packet_interface, reserved0 = struct.unpack("<HBB", header)
            return cls(packet_length, packet_interface, reserved0)

        @classmethod
        def _verify_data(cls, data: bytearray) -> None:
            if len(data) < cls.LENGTH:
                raise InvalidPacket(
                    f"Data too short: Expected {cls.LENGTH} bytes, got {len(data)}"
                )

    def __init__(self):
        super().__init__()
        self.w_mq_name = "/mcuapp_to_testapp"
        self.r_mq_name = "/testapp_to_mcuapp"
        if posix_ipc is None:
            raise RuntimeError(
                "MctpMQTransportLayer requires posix_ipc and is supported only on Linux."
            )
        try:
            self.w_mq = posix_ipc.MessageQueue(
                self.w_mq_name, read=False, write=True
            )  # posix_ipc.O_WRONLY
            self.r_mq = posix_ipc.MessageQueue(self.r_mq_name, read=True, write=False)
        except Exception as e:
            self._log.error("Failed to initialize Message Queue: %s", e)
            raise ConnectionError(f"Failed to initialize Message Queue: {e}") from e
        self._read_buffer = bytearray()
        self._shutdown = threading.Event()

    def write(self, data: bytearray) -> int:
        """
        Writes data to the Message Queue.
        """
        mq_header = self.MQHeader(
            MctpMQTransportLayer.MQHeader.LENGTH + len(data)
        ).encode()
        packet = mq_header + data
        self._log.debug("Writing %d bytes to %s", len(packet), self.w_mq_name)
        self.w_mq.send(packet)
        return len(packet)

    def _read(self, length: int) -> bytearray:
        """
        Reads specified number of bytes from the r_mq.
        Until the specified number of bytes is read or exception happens.
        """
        if not self.r_mq:
            raise ConnectionError("Message Queue not initialized or closed.")

        while not self._shutdown.is_set() and len(self._read_buffer) < length:
            try:
                msg, _ = self.r_mq.receive(timeout=0.5)
            except posix_ipc.BusyError as e:
                if str(e) == "The queue is empty":
                    self._log.debug("The queue is empty, continue reading ...")
                    continue
                else:
                    self._log.error("Unexpected error: %s", e)
                    raise e

            if msg:
                self._log.debug(
                    "[Internal Buffer] Received %d bytes from r_mq", len(msg)
                )
                self._read_buffer.extend(msg)
                self._log.debug(
                    "[Internal Buffer] current buffer size: %d",
                    len(self._read_buffer),
                )
            else:
                self._log.warning("Received empty message from r_mq")
                break

        if self._shutdown.is_set():
            self._log.debug("[Transport] Sending shutdown signal")
            return self.shutdown_signal

        packet = self._read_buffer[:length]
        self._read_buffer = self._read_buffer[length:]
        self._log.debug(
            "[Internal Buffer] Consumed %d bytes, remaining %d bytes.",
            length,
            len(self._read_buffer),
        )
        return packet

    def read(self) -> bytearray:
        """
        Reads data from the Message Queue, verifies MQ header, and removes header.
        Returns only the payload.
        """
        # read header
        header = self._read(MctpMQTransportLayer.MQHeader.LENGTH)
        if header == self.shutdown_signal:
            self._log.debug("[Transport] Received shutdown signal")
            return header

        # verify header
        self._verify_header(header)

        # read the remaining data
        packet_len = self.MQHeader.decode(header).packet_length
        payload = self._read(packet_len - MctpMQTransportLayer.MQHeader.LENGTH)
        self._log.debug("[RX] %s", ByteFormatter.bytes_to_str(header + payload))
        return payload

    def _verify_header(self, header: bytearray) -> None:
        if len(header) < MctpMQTransportLayer.MQHeader.LENGTH:
            raise InvalidPacket(
                f"Header too short: Expected {MctpMQTransportLayer.MQHeader.LENGTH} bytes, got {len(header)}"
            )

    def close(self):
        """
        Closes the Message Queue.
        Called externally when transport layer is needed to be closed.
        """
        self._shutdown.set()
        self._log.info("Setting shutdown event")
        self.w_mq.close()
        self.r_mq.close()


Self = TypeVar("Self", bound="TCPHeader")


@dataclass
class TCPHeader:
    """Custom protocol for TCP transport layer.
    Note: Payload length does not include header itself.
    """

    HEADER_LEN: ClassVar[
        int
    ] = 7  # 1: S_EID, 1: D_EID, 1:(RSV[4], TO[1], MSGTAG[3]), 4: PAYLOAD_LEN
    s_eid: int
    d_eid: int
    msg_tag: int
    to: bool
    payload_len: int

    @classmethod
    def decode(cls: Type[Self], data: bytearray) -> Self:
        if len(data) < cls.HEADER_LEN:
            raise ValueError(
                f"Header too short: Expected {cls.HEADER_LEN} bytes, got {len(data)}"
            )

        s_eid, d_eid, tag, payload_len = struct.unpack(">BBBI", data[:7])
        return cls(
            s_eid,
            d_eid,
            tag & 0b111,
            bool(tag & (1 << 3)),
            payload_len,
        )

    def encode(self) -> bytearray:
        return bytearray(
            struct.pack(
                ">BBBI",
                self.s_eid,
                self.d_eid,
                self.to << 3 | self.msg_tag,
                self.payload_len,
            )
        )
