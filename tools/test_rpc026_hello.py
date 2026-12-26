#!/usr/bin/env python3
"""Exercise the real 0.26 RpcSupport hello exchange against a running server."""

import socket
import struct
import sys
import uuid

from cryptography.hazmat.primitives.asymmetric import padding, rsa

HERE = __import__("os").path.dirname(__import__("os").path.abspath(__file__))
sys.path.insert(0, __import__("os").path.join(HERE, "..", "server"))

from proto_gen.v0_26_0 import rpc_compat_0_26_0_pb2 as rpc  # noqa: E402
from proto_gen.v0_26_0 import rpc_support_0_26_0_pb2 as support  # noqa: E402
from so2 import rpc026  # noqa: E402


def recvall(sock, size):
    data = bytearray()
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise EOFError("server closed during 0.26 hello")
        data.extend(part)
    return bytes(data)


def main():
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 2222

    private = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    numbers = private.public_key().public_numbers()
    modulus = numbers.n.to_bytes(128, "big")
    exponent = numbers.e.to_bytes(3, "big")
    client_iv = b"client-iv-026!!!"

    hello = support.FEAACCECCEAAHDC(
        f_1=modulus,
        f_2=exponent,
        f_3=client_iv,
    )
    encrypted_param = rpc.BinaryValue(
        isNull=False,
        one=rpc026.aes_cbc_encrypt(
            rpc026.INITIAL_KEY, rpc026.INITIAL_IV, hello.SerializeToString()
        ),
    )
    request = rpc.RpcRequest(
        id=str(uuid.uuid4()),
        serviceName="HelloRemoteService",
        methodName="hello",
        params=[encrypted_param],
    )
    payload = request.SerializeToString()

    with socket.create_connection((host, port), timeout=5) as sock:
        sock.settimeout(5)
        sock.sendall(struct.pack(">I", len(payload)) + payload)
        (length,) = struct.unpack(">I", recvall(sock, 4))
        response = rpc.ResponseMessage()
        response.ParseFromString(recvall(sock, length))

    if not response.HasField("rpcResponse"):
        raise AssertionError(f"unexpected hello response: {response!r}")
    result = getattr(response.rpcResponse, "return")
    if result.isNull or not result.one:
        raise AssertionError("0.26 hello returned null/empty payload")

    plaintext = rpc026.aes_cbc_decrypt(
        rpc026.INITIAL_KEY, rpc026.INITIAL_IV, result.one
    )
    hello_response = support.BHABCBCCABFHDDF()
    hello_response.ParseFromString(plaintext)
    session_key = private.decrypt(hello_response.f_1, padding.PKCS1v15())
    assert len(session_key) == 16, f"bad session key size: {len(session_key)}"
    assert hello_response.f_2, "server did not provide its hello identity"
    print("0.26 RpcSupport hello exchange ok:", hello_response.f_2)


if __name__ == "__main__":
    main()
