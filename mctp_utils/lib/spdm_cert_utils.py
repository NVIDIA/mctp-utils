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

import hashlib
import logging
import os
from pathlib import Path
from typing import List, Optional

import cryptography
from asn1crypto import pem
from asn1crypto import x509 as asn1x509
from cryptography import x509


def verify_root_hash(
    spdm_cert_chain: List[int], cert_chain_der_list: List[bytes]
) -> bool:
    """Verify if the root hash in spdm_cert_chain matches the hash of the root certificate.

    Args:
        spdm_cert_chain: The SPDM certificate chain
        cert_chain_der_list: List of DER-encoded certificates

    Returns:
        bool: True if root hash matches, False otherwise
    """
    spdm_root_cert_hash = spdm_cert_chain[4 : 4 + 384 // 8]
    h_context = hashlib.new("sha384")
    h_context.update(cert_chain_der_list[0])
    root_hash = h_context.digest()
    root_hash = [int(x, 16) for x in root_hash.hex(" ").split(" ")]
    if root_hash != spdm_root_cert_hash:
        return False
    return True


# this function will verify
# 1. check root cert is expected(optional)
# 2. length of cert chain at the spdm_cert_chain[0:2] is correct
# 3. root hash is correct
# 4. cert chain from root to leaf(both issuer name and signature of cert)
def verify_certificate_chain(
    spdm_cert_chain: List[int], expected_root_cert: Optional[List[int]] = None
) -> bool:
    """Verify the SPDM certificate chain.

    Args:
        spdm_cert_chain: The SPDM certificate chain
        expected_root_cert: Expected root certificate

    Returns:
        bool: True if the certificate chain is valid, False otherwise
    """

    # parse certificate
    cert_chain_der_list: List[bytes] = parse_spdm_cert_chain(spdm_cert_chain)

    # check root cert is expected
    if expected_root_cert:
        if len(cert_chain_der_list[0]) != len(expected_root_cert):
            logging.error("given root cert not match the cert in dut, len")
            return False
        else:
            for x, y in zip(expected_root_cert, cert_chain_der_list[0]):
                if x != y:
                    logging.error("given root cert not match the cert in dut, binary")
                    return False

    # length of cert chain at the spdm_cert_chain[0:2] is correct
    cert_length: int = int.from_bytes(spdm_cert_chain[0:2], "little")
    if cert_length != len(spdm_cert_chain):
        logging.error(
            f"cert chain length not matchs between cert response header and recieve data length{os.linesep}cert response header: {cert_length}, recieve data length: {len(spdm_cert_chain)}"
        )
        return False

    # check root hash
    if not verify_root_hash(spdm_cert_chain, cert_chain_der_list):
        logging.error(f"root hash value not match")
        return False

    # create the certificate instance
    cert_instances: List[x509.Certificate] = [
        x509.load_der_x509_certificate(i) for i in cert_chain_der_list
    ]

    # check root cert self sign is correct
    try:
        cert_instances[0].verify_directly_issued_by(cert_instances[0])
    except Exception as error:
        print(f"verify root cert self sign fail, error is:{os.linesep}", error)
        return False

    # start vaildate on whole chain
    for i in range(len(cert_instances) - 1):
        next_cert = cert_instances[i + 1]
        cur_cert = cert_instances[i]
        try:
            next_cert.verify_directly_issued_by(cur_cert)
        except Exception as error:
            print(f"verify cert chain fail, error is:{os.linesep}", error)
            logging.error(f"cert chain verify match fail between {i+1} and {i+2} cert")
            return False

    return True


def parse_spdm_cert_chain_into_pem(
    spdm_cert_chain: List[int], save_dir: str, prefix: str = ""
):
    """Parse the SPDM certificate chain into PEM format and save to the specified directory.

    Args:
        spdm_cert_chain: The SPDM certificate chain
        save_dir: The directory to save the PEM files(will not check if the directory exists, caller must ensure the directory exists)
        prefix: The prefix to use for certificate filenames (default: "")
    """

    save_path = Path(save_dir)
    cert_chain_der_list = parse_spdm_cert_chain(spdm_cert_chain)

    # Verify root hash before saving
    if not verify_root_hash(spdm_cert_chain, cert_chain_der_list):
        raise Exception("root hash verification failed, certificates may be invalid")

    certificates_in_der: list[bytes] = [bytes(cert) for cert in cert_chain_der_list]
    # cert is an instance of x509.Certificate
    for cert_index, cert_der in enumerate(certificates_in_der):
        with open(save_path.joinpath(f"{prefix}L{1+cert_index}.pem"), "wb") as f:
            pem_bytes = pem.armor("CERTIFICATE", cert_der)
            f.write(pem_bytes)


def parse_spdm_cert_chain(spdm_cert_chain: List[int]) -> List[bytes]:
    cert_chain_der_data: bytes = bytes(spdm_cert_chain[4 + 384 // 8 :])
    cert_chain_der_list: List[bytes] = []
    # parse each cert in the chain
    while len(cert_chain_der_data) > 0:
        try:
            cert = asn1x509.Certificate.load(cert_chain_der_data).dump()
            cert_chain_der_data = cert_chain_der_data[len(cert) :]
            cert_chain_der_list.append(cert)
        except asn1x509.Error:
            print("Error parsing certificate: ", cert_chain_der_data.hex())
            break
    return cert_chain_der_list


def check_digest(input_digest: list[int], cert: List[int]) -> bool:
    h_context = hashlib.new("sha384")
    cert_byte_array = bytearray(cert)
    h_context.update(cert_byte_array)
    cert_digest = h_context.digest()
    cert_digest = [int(x, 16) for x in cert_digest.hex(" ").split(" ")]
    for i, o in zip(input_digest, cert_digest):
        if i != o:
            print("input_cert content is not match")
            print("input cert digest : \n", input_digest)
            print("expected cert digest : \n", cert_digest)
            return False
    return True


def verify_signature(
    input_data: list[int],
    signing_context: Optional[List[int]],
    signature: list[int],
    spdm_cert_chain: List[int],
) -> bool:
    cert_instances: List[x509.Certificate] = [
        x509.load_der_x509_certificate(i)
        for i in parse_spdm_cert_chain(spdm_cert_chain)
    ]
    try:
        signature_in_bytes = (
            cryptography.hazmat.primitives.asymmetric.utils.encode_dss_signature(
                int.from_bytes(signature[0:48], "big"),
                int.from_bytes(signature[48:], "big"),
            )
        )
        need_to_hash_data = input_data
        if signing_context != None:
            h_context = hashlib.new("sha384")
            h_context.update(bytes(input_data))
            hash_message = h_context.digest()
            need_to_hash_data = bytes(signing_context) + hash_message
        cert_instances[-1].public_key().verify(
            signature_in_bytes,
            bytes(need_to_hash_data),
            cert_instances[-1].signature_algorithm_parameters,
        )
    except Exception as error:
        print(f"verify sign fail error is:{os.linesep}", error)
        return False
    return True
