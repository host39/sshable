#!/usr/bin/env python3
"""Checks the tests' software security key against python-fido2, an independent CTAP2 client by
Yubico: PIN protocols one and two, a new credential, its attestation and assertion signatures,
`hmac-secret` and the listing of resident keys. Run it after changing `packages/native/src/fido/software.rs`:

    python3 -m venv /tmp/fido && /tmp/fido/bin/pip install fido2==2.3.0
    /tmp/fido/bin/python scripts/tests/software-key.py
"""

import os
import subprocess
from pathlib import Path

from fido2.attestation import PackedAttestation
from fido2.cose import CoseKey
from fido2.ctap import CtapError
from fido2.ctap2 import CredentialManagement, Ctap2
from fido2.ctap2.pin import ClientPin
from fido2.hid import CtapHidDevice
from fido2.hid.base import CtapHidConnection, HidDescriptor

ROOT = Path(__file__).resolve().parents[2]
RP = "example.localhost"
PIN = "2468"


class Pipe(CtapHidConnection):
    def __init__(self, kind):
        command = ["cargo", "run", "-q", "-p", "sshable-native", "--features", "testing"]
        self.process = subprocess.Popen(
            [*command, "--example", "software-key", "--", kind],
            cwd=ROOT,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )

    def read_packet(self):
        return self.process.stdout.read(64)

    def write_packet(self, data):
        self.process.stdin.write(data)
        self.process.stdin.flush()

    def close(self):
        self.process.stdin.close()
        self.process.wait()


def check(kind, version):
    pipe = Pipe(kind)
    ctap = Ctap2(CtapHidDevice(HidDescriptor("software", 0, 0, 64, 64, None, None), pipe))
    pins = ClientPin(ctap)
    assert pins.protocol.VERSION == version

    try:
        pins.get_pin_token("1111", ClientPin.PERMISSION.MAKE_CREDENTIAL, RP)
        raise AssertionError("a wrong PIN was accepted")
    except CtapError as error:
        assert error.code == CtapError.ERR.PIN_INVALID
    assert pins.get_pin_retries()[0] == 7

    def proof(permission, client_hash, party=RP):
        token = pins.get_pin_token(PIN, permission, party)
        return pins.protocol.authenticate(token, client_hash)

    client_hash = os.urandom(32)
    created = ctap.make_credential(
        client_hash,
        {"id": RP, "name": "Example"},
        {"id": b"user", "name": "user"},
        [{"type": "public-key", "alg": -7}],
        extensions={"hmac-secret": True},
        pin_uv_param=proof(ClientPin.PERMISSION.MAKE_CREDENTIAL, client_hash),
        pin_uv_protocol=version,
    )
    assert created.auth_data.extensions == {"hmac-secret": True}
    credential = created.auth_data.credential_data
    public_key = CoseKey.parse(credential.public_key)
    public_key.verify(created.auth_data + client_hash, created.att_stmt["sig"])
    assert created.fmt == PackedAttestation.FORMAT

    def secret(salt):
        agreement, shared = pins._get_shared_secret()
        encrypted = pins.protocol.encrypt(shared, salt)
        client_hash = os.urandom(32)
        asserted = ctap.get_assertion(
            RP,
            client_hash,
            [{"type": "public-key", "id": credential.credential_id}],
            extensions={
                "hmac-secret": {
                    1: agreement,
                    2: encrypted,
                    3: pins.protocol.authenticate(shared, encrypted),
                    4: version,
                }
            },
            pin_uv_param=proof(ClientPin.PERMISSION.GET_ASSERTION, client_hash),
            pin_uv_protocol=version,
        )
        asserted.verify(client_hash, public_key)
        assert asserted.auth_data.is_user_verified()
        return pins.protocol.decrypt(shared, asserted.auth_data.extensions["hmac-secret"])

    first = secret(b"\1" * 32)
    assert len(first) == 32
    assert first == secret(b"\1" * 32) != secret(b"\2" * 32)
    if version == 2:
        check_resident(ctap, pins, proof)
    pipe.close()
    print(f"{kind}: accepted, PIN protocol {version}")


def check_resident(ctap, pins, proof):
    """A resident Ed25519 key, listed as OpenSSH's `ssh-keygen -K` does."""
    party = {"id": "ssh:", "name": "ssh"}
    client_hash = os.urandom(32)
    created = ctap.make_credential(
        client_hash,
        party,
        {"id": b"resident", "name": "openssh"},
        [{"type": "public-key", "alg": -8}],
        options={"rk": True},
        pin_uv_param=proof(ClientPin.PERMISSION.MAKE_CREDENTIAL, client_hash, "ssh:"),
        pin_uv_protocol=2,
    )
    credential = created.auth_data.credential_data
    CoseKey.parse(credential.public_key).verify(
        created.auth_data + client_hash, created.att_stmt["sig"]
    )
    token = pins.get_pin_token(PIN, ClientPin.PERMISSION.CREDENTIAL_MGMT)
    manager = CredentialManagement(ctap, pins.protocol, token)
    result = CredentialManagement.RESULT
    (listed,) = manager.enumerate_rps()
    assert listed[result.RP]["id"] == "ssh:"
    (key,) = manager.enumerate_creds(listed[result.RP_ID_HASH])
    assert key[result.CREDENTIAL_ID]["id"] == credential.credential_id
    assert key[result.PUBLIC_KEY] == credential.public_key


check("new", 2)
check("older", 1)
