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
from mctp_utils.lib.enums.pldm_enums import (
    CMD_PLDM,
    COMPLETION_CODE,
    FD_STATE,
    TRANSFER_FLAG,
    Mappings,
)
from mctp_utils.lib.exception import MctpException
from mctp_utils.lib.format_utils import ByteFormatter
from mctp_utils.lib.mctp import MctpPLDMCmd, SmbClient, SocketClient, TCPClient
from mctp_utils.lib.mctp_server import MctpAppServer, MctpTCPServer
from mctp_utils.lib.pldm_pkg_utils import PLDM_PKG
from mctp_utils.lib.transport_layer import MctpMQTransportLayer, MctpUsbTransportLayer

logger = logging.getLogger(__name__)

MESSAGE_TYPE = 0x01


class Handler:
    def add_parser(self, parent_parser) -> None:
        ...

    def handle(self, client: SocketClient, args) -> str:
        ...


class PLDM_UPDATER(MctpPLDMCmd):
    def __init__(self, client: SocketClient, args) -> None:
        self.client = client
        self.args = args
        self.state: FD_STATE = FD_STATE.IDLE


class PLDM_FW_UPDATE:
    """
    This class aims to provide functions to do pldm firmware update, get status, and get firmware parameters.
    """

    def update_fw(self, client: SocketClient, args) -> str:
        """
        A function to do pldm firmware update.
        fwpkg file is a required argument for this function.
        """
        print(
            f"[PLDM] Registering socket for deid={args.dst_eid}, msg_type={MESSAGE_TYPE}",
            flush=True,
        )
        client.register_socket(bytes([MESSAGE_TYPE, args.dst_eid]))

        logger.debug("Checking device status, should be idle")

        # check for reset
        pldm_cmd = MctpPLDMCmd(client)
        status = pldm_cmd.execute(CMD_PLDM.GET_STATUS, [])[0]
        # logger.info("Get Status: %d", status)
        print(f"Get Status: {FD_STATE(status)}")
        if status != int(FD_STATE.IDLE):
            pldm_cmd.execute(CMD_PLDM.CANCEL_UPDATE, [])
            status = pldm_cmd.execute(CMD_PLDM.GET_STATUS, [])[0]
            if status != int(FD_STATE.IDLE):
                raise RuntimeError("Failed to reset device")

        # logger.info("Parsing firmware package from: %s", args.fwpkg)
        print(f"Parsing firmware package from: {args.fwpkg}")
        pkg = PLDM_PKG(args.fwpkg)
        pkg.parse_fw_pkg_header()
        pkg.update_max_transfer_size(args.max_transfer_size)

        # Only support updating one firmware device
        fd = pkg.fw_devices[0]
        comp_num = len(fd.applicable_components)

        # Prepare payload
        max_transfer_size = int.to_bytes(pkg.max_transfer_size, 4, byteorder="little")
        num_components = list(int.to_bytes(comp_num, 2, byteorder="little"))
        max_xfer_cnt = list(int.to_bytes(pkg.max_transfer_cnt, 1, byteorder="little"))
        pkg_data_len = list(int.to_bytes(fd.pkg_data_len, 2, byteorder="little"))
        version_string_type = list(
            int.to_bytes(pkg._version_string_type, 1, byteorder="little")
        )
        version_string_length = list(
            int.to_bytes(pkg._version_string_length, 1, byteorder="little")
        )

        logger.debug(f"Max transfer size, 4 bytes: {max_transfer_size}")
        logger.debug(f"Comp num, 2 bytes: {num_components}")
        logger.debug(f"MaximumOutstandingTransferRequests: {max_xfer_cnt}")
        logger.debug(f"PackageDataLength: {pkg_data_len}")
        logger.debug(f"Version string type: {version_string_type}")
        logger.debug(f"Version string length: {version_string_length}")
        logger.debug(f"Version string: {pkg._version_string}")
        logger.debug(f"Version bytes: {pkg.version_byte}")

        # update firmware
        # logger.info("Start updating firmware")
        print("Start updating firmware")
        pldm_cmd.execute(
            CMD_PLDM.REQUEST_UPDATE,
            [],
            max_transfer=max_transfer_size,
            num_components=num_components,
            MaximumOutstandingTransferRequests=max_xfer_cnt,
            pkg_data_len=pkg_data_len,
            version_string_type=version_string_type,
            version_string_length=version_string_length,
            version_string_bytes=pkg.version_byte,
        )

        try:
            for idx in fd.applicable_components:
                if idx == 0:
                    tflag = TRANSFER_FLAG.TFLAG_STATRT
                elif idx == comp_num - 1:
                    tflag = TRANSFER_FLAG.TFLAG_END
                else:
                    tflag = TRANSFER_FLAG.TFLAG_MID
                if comp_num == 1:
                    tflag = TRANSFER_FLAG.TFLAG_STATRT_END

                comp_classification = list(
                    int.to_bytes(pkg.comp_imgs[idx].comp_class, 2, byteorder="little")
                )
                comp_identifier = list(
                    int.to_bytes(pkg.comp_imgs[idx].id, 2, byteorder="little")
                )
                comp_stamp = list(
                    int.to_bytes(pkg.comp_imgs[idx].comp_stamp, 4, byteorder="little")
                )
                pldm_cmd.execute(
                    CMD_PLDM.PASS_COMPONENT_TABLE,
                    [],
                    tflag=tflag,
                    comp_class=comp_classification,
                    comp_id=comp_identifier,
                    class_index=0,
                    stamp=comp_stamp,
                    ver_str_type=version_string_type,
                    ver_str_len=version_string_length,
                    ver_bytes=pkg.version_byte,
                )

            force_update = args.force_update
            for idx in fd.applicable_components:
                comp_classification = list(
                    int.to_bytes(pkg.comp_imgs[idx].comp_class, 2, byteorder="little")
                )
                comp_identifier = list(
                    int.to_bytes(pkg.comp_imgs[idx].id, 2, byteorder="little")
                )
                comp_stamp = list(
                    int.to_bytes(pkg.comp_imgs[idx].comp_stamp, 4, byteorder="little")
                )
                comp_size = list(
                    int.to_bytes(pkg.comp_imgs[idx].size, 4, byteorder="little")
                )
                # Even though ComponentOptions is 2 bytes, PLDM spec requires 4 bytes for update options.
                update_options = list(
                    int.to_bytes(
                        pkg.comp_imgs[idx].options | force_update,
                        4,
                        byteorder="little",
                    )
                )
                pldm_cmd.execute(
                    CMD_PLDM.UPDATE_COMPONENT,
                    [],
                    comp_class=comp_classification,
                    comp_id=comp_identifier,
                    class_index=0,
                    stamp=comp_stamp,
                    size=comp_size,
                    options=update_options,
                    ver_str_type=version_string_type,
                    ver_str_len=version_string_length,
                    ver_bytes=pkg.version_byte,
                )
                # Request Firmware Data from FD
                comp_img = self._load_fwimg(
                    args.fwpkg,
                    pkg.comp_imgs[idx].location_offset,
                    pkg.comp_imgs[idx].size,
                )

                print(
                    f"Sending firmware data (comp_id={hex(pkg.comp_imgs[idx].id)}) to FD...",
                    flush=True,
                )

                pldm_cmd.send_fw_data(CMD_PLDM.REQUEST_FIRMWARE_DATA, fw_data=comp_img)
                print("Transfer complete", flush=True)

                verify_complete_req = client.read()
                if verify_complete_req[3] != CMD_PLDM.VERIFY_COMPLETE:
                    raise RuntimeError(
                        "Not a verify complete command: %s" % verify_complete_req[3]
                    )
                if verify_complete_req[4] != 0x00:
                    raise RuntimeError(
                        "Verify complete request not successful: %s"
                        % verify_complete_req[4]
                    )
                verify_complete_res = pldm_cmd._create_res(
                    CMD_PLDM.VERIFY_COMPLETE, [COMPLETION_CODE.OK]
                )
                client.write(verify_complete_res, to=False)
                print("Verify complete", flush=True)

                apply_complete_req = client.read()
                if apply_complete_req[3] != CMD_PLDM.APPLY_COMPLETE:
                    raise RuntimeError(
                        "Not a apply complete command: %s" % apply_complete_req[3]
                    )
                if apply_complete_req[4] != 0x00 and apply_complete_req[4] != 0x01:
                    raise RuntimeError(
                        "Apply complete request not successful: %s"
                        % apply_complete_req[4]
                    )
                # Check if apply_complete_req[4] is 0x01 (indicating activation methods are provided)
                if apply_complete_req[4] == 0x01:
                    # Parse activation methods from bytes 5 and 6 (little endian int16)
                    activation_methods = int.from_bytes(
                        apply_complete_req[5:7], byteorder="little"
                    )

                    # Create a list to store the activation methods
                    methods = []

                    # Check each bit and add the corresponding method to the list
                    if activation_methods & (1 << 5):
                        methods.append("AC power cycle")
                    if activation_methods & (1 << 4):
                        methods.append("DC power cycle")
                    if activation_methods & (1 << 3):
                        methods.append("System reboot")
                    if activation_methods & (1 << 2):
                        methods.append("Medium-specific reset")
                    if activation_methods & (1 << 1):
                        methods.append("Self-Contained")
                    if activation_methods & (1 << 0):
                        methods.append("Automatic")

                    # Print the activation methods
                    if methods:
                        print(
                            f"Activation methods required: {', '.join(methods)}",
                            flush=True,
                        )
                    else:
                        print(
                            "No activation methods specified despite activation required flag",
                            flush=True,
                        )
                apply_complete_res = pldm_cmd._create_res(
                    CMD_PLDM.APPLY_COMPLETE, [COMPLETION_CODE.OK]
                )
                client.write(apply_complete_res, to=False)
                print("Apply complete", flush=True)

        except Exception as e:
            logger.error("PLDM Update Command fail - %s", e)
            cur_state = self.get_status(
                client, args
            )  # get status before leaving pldm update flow
            if cur_state != int(FD_STATE.IDLE):
                pldm_cmd.execute(CMD_PLDM.CANCEL_UPDATE, [])
            raise MctpException(e) from e
        else:
            # ACTIVATE_FIRMWARE can't accept CANCEL_UPDATE as valid in next state
            # logger.info("Activating firmware")
            print("Activating firmware", flush=True)
            activation_success = self.activate_firmware(client, args)

        status = pldm_cmd.execute(CMD_PLDM.GET_STATUS, [])[0]
        # logger.info("Get Status: %d", status)
        print(f"Get Status after update flow: {FD_STATE(status)}", flush=True)

        if activation_success and status == int(FD_STATE.IDLE):
            return "PLDM firmware update successful"

        raise RuntimeError("PLDM firmware update failed")

    def _load_fwimg(self, fw_pkg: Path, comp_offset, comp_size) -> list[int]:
        """Load ComponentImagePortion from firmware package file"""
        logger.debug("Loading firmware image from: %s", fw_pkg)

        with open(fw_pkg, "rb") as rf:
            rf.seek(comp_offset)
            fw = rf.read(comp_size)
            return list(fw)

    def activate_firmware(self, client: SocketClient, args) -> bool:
        """
        Provide a standalone function to activate firmware, for debug purpose.
        """
        pldm_cmd = MctpPLDMCmd(client)
        payload = None
        activate_res = ""
        try:
            payload = pldm_cmd.execute(
                CMD_PLDM.ACTIVATE_FIRMWARE,
                [],
                self_contained_activation_request=0,
            )
            activate_res = "Firmware activation successful"
            print(f"Firmware activation payload from response: {payload}")
            return True
        except Exception as e:
            activate_res = f"Firmware activation failed with error: {str(e)}"
            print(f"[Activate Error] {activate_res}")
            print(
                f"[Activate Error] Firmware activation payload from response: {payload}"
            )
            return False

    def get_status(self, client: SocketClient, args) -> int:
        """
        A function to get status and parse payload.
        Note: The payload from response is not supported progress percent.
        """
        pldm_cmd = MctpPLDMCmd(client)
        payload = pldm_cmd.execute(CMD_PLDM.GET_STATUS, [])
        print(f"Get Status payload from response: {payload}")
        print(f"Current Status: {Mappings.GET_STATUS_STATE[payload[0]]}")
        print(f"Previous State: {Mappings.GET_STATUS_STATE[payload[1]]}")
        print(f"AuxState: {Mappings.GET_STATUS_AUX_STATE[payload[2]]}")
        print(f"AuxStateStatus: {Mappings.GET_STATUS_AUX_STATE_STATUS[payload[3]]}")
        print(f"Reason Code: {Mappings.GET_STATUS_REASON_CODE[payload[5]]}")

        return payload[0]

    def get_firmware_parameters(self, client: SocketClient, args) -> str:
        """
        A function to get firmware parameters in order to verify the firmware version.
        """
        pldm_cmd = MctpPLDMCmd(client)
        payload = pldm_cmd.execute(CMD_PLDM.GET_FIRMWARE_PARAMETERS, [])
        print(f"Get Firmware Parameters payload from response: {payload}")

        component_cnt = (payload[5] << 8) | payload[4]
        print(f"ComponentCount: {component_cnt}")

        active_version_string_type = payload[6]
        print(
            f"ActiveComponentImageSetVersionStringType: {Mappings.VERSION_STRING_TYPE[active_version_string_type]}"
        )

        active_version_string_length = payload[7]
        print(
            f"ActiveComponentImageSetVersionStringLength: {active_version_string_length}"
        )

        active_version_bytes = payload[10 : 10 + active_version_string_length]
        if active_version_string_type == 1:  # ASCII
            active_version_string = "".join(chr(b) for b in active_version_bytes)
            print(f"ActiveComponentImageSetVersionString: {active_version_string}")
        else:
            print(
                f"ActiveComponentImageSetVersionString (raw bytes): {active_version_bytes}"
            )

        pending_version_string_type = payload[8]
        print(
            f"PendingComponentImageSetVersionStringType: {Mappings.VERSION_STRING_TYPE[pending_version_string_type]}"
        )

        pending_version_string_length = payload[9]
        print(
            f"PendingComponentImageSetVersionStringLength: {pending_version_string_length}"
        )

        pending_version_bytes = payload[
            10
            + active_version_string_length : 10
            + active_version_string_length
            + pending_version_string_length
        ]
        if pending_version_string_type == 1:  # ASCII
            pending_version_string = "".join(chr(b) for b in pending_version_bytes)
            print(f"PendingComponentImageSetVersionString: {pending_version_string}")
        else:
            print(
                f"PendingComponentImageSetVersionString (raw bytes): {pending_version_bytes}"
            )

        # for each comp
        cur_idx = 10 + active_version_string_length + pending_version_string_length
        for i in range(component_cnt):
            print(f"--------Component {i} Information--------")
            comp_class = (payload[cur_idx + 1] << 8) | payload[cur_idx]
            comp_id = (payload[cur_idx + 3] << 8) | payload[cur_idx + 2]
            comp_idx = payload[cur_idx + 4]
            cur_idx += 5
            print(f"  Component Classification: {comp_class}")
            print(f"  Component Identifier: {comp_id}")
            print(f"  Component Index: {comp_idx}")
            # active info
            active_stamp = (
                (payload[cur_idx + 3] << 24)
                | (payload[cur_idx + 2] << 16)
                | (payload[cur_idx + 1] << 8)
                | payload[cur_idx]
            )
            active_str_type = payload[cur_idx + 4]
            active_str_length = payload[cur_idx + 5]
            active_release_date_len = 8
            cur_idx += 6 + active_release_date_len
            print(f"  Active Component Version Stamp: {hex(active_stamp)}")
            # pending info
            pending_stamp = (
                (payload[cur_idx + 3] << 24)
                | (payload[cur_idx + 2] << 16)
                | (payload[cur_idx + 1] << 8)
                | payload[cur_idx]
            )
            pending_str_type = payload[cur_idx + 4]
            pending_str_length = payload[cur_idx + 5]
            pending_release_date_len = 8
            cur_idx += 6 + pending_release_date_len
            print(f"  Pending Component Version Stamp: {hex(pending_stamp)}")
            # component version string
            pldmfw_activate_method_len = 2
            update_capabilities_len = 4
            cur_idx += pldmfw_activate_method_len + update_capabilities_len
            active_ver_str_bytes = payload[cur_idx : cur_idx + active_str_length]
            if active_str_type == 1:  # ASCII
                active_ver_str = "".join(chr(b) for b in active_ver_str_bytes)
                print(f"  Active Component Version String: {active_ver_str}")
            else:
                print(
                    f"  Active Component Version String (raw bytes): {active_ver_str_bytes}"
                )
            cur_idx += active_str_length
            pending_ver_str_bytes = payload[cur_idx : cur_idx + pending_str_length]
            if pending_str_type == 1:  # ASCII
                pending_ver_str = "".join(chr(b) for b in pending_ver_str_bytes)
                print(f"  Pending Component Version String: {pending_ver_str}")
            else:
                print(
                    f"  Pending Component Version String (raw bytes): {pending_ver_str_bytes}"
                )
            cur_idx += pending_str_length

        return "Get Firmware Parameters successful"

    def cancel_update(self, client: SocketClient, args) -> str:
        """
        PLDM cancel update command.
        """
        pldm_cmd = MctpPLDMCmd(client)
        # try:
        #     pldm_cmd.execute(CMD_PLDM.CANCEL_UPDATE, [])
        # except MctpPLDMCmd.PLDMStateError as e:
        #     return str(e)
        pldm_cmd.execute(CMD_PLDM.CANCEL_UPDATE, [])
        return "Cancel Update successful"


pldm = PLDM_FW_UPDATE()
CMD_HANDLERS = {
    "fw_update": pldm.update_fw,
    "cancel_update": pldm.cancel_update,
    "activate": pldm.activate_firmware,
    "get_status": pldm.get_status,
    "get_fw_para": pldm.get_firmware_parameters,
}


def main():
    # parse argument
    parser = argparse.ArgumentParser(
        description=f"NVIDIA MCTP PLDM CMD Utility v{APP_VERSION}"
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
        "--max_transfer_size",
        type=lambda x: int(x, 0),
        default=0x1000,
        help="maximum transfer size (default: 0x1000)",
    )
    parser.add_argument(
        "--force_update",
        "-f",
        type=lambda x: int(x, 0),
        default=1,
        help="force update flag (default: 1)",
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

    sub_parser = parser.add_subparsers(
        dest="cmd",
        required=True,
        help="PLDM command: fw_update, activate fw, get fw parameters, or get status",
    )
    for cmd, _ in CMD_HANDLERS.items():
        if cmd == "fw_update":
            sub_parser.add_parser(cmd, help=CMD_HANDLERS[cmd].__doc__).add_argument(
                "--fwpkg", "--file", required=True, help="firmware package file"
            )
        else:
            sub_parser.add_parser(cmd, help=CMD_HANDLERS[cmd].__doc__)

    args = parser.parse_args()
    if not args.cmd:
        parser.print_help()
        sys.exit(1)

    # set logger
    log_format = "%(asctime)-15s %(levelname)-10s %(name)-20s %(message)s"
    log_level = logging.WARNING
    if args.verbose == 1:
        log_level = logging.INFO
    elif args.verbose > 1:
        log_level = logging.DEBUG
    # log_level = logging.INFO if not args.verbose else logging.DEBUG
    logging.basicConfig(level=log_level, format=log_format)

    # Set formatter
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
        client = TCPClient(args.src_eid, args.dst_eid)
    elif args.binding == "mq":
        if not args.client:
            MctpTCPServer(
                MctpMQTransportLayer(),
                port=args.tcp_port,
                max_payload_size=args.max_payload,
            ).start(background=True)
        client = TCPClient(args.src_eid, args.dst_eid)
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
        output = CMD_HANDLERS[args.cmd](client, args)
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
