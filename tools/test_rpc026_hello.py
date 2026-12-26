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
from proto_gen.v0_26_0 import bolt_0_26_0_pb2 as bolt  # noqa: E402
from so2 import rpc026  # noqa: E402


def recvall(sock, size):
    data = bytearray()
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise EOFError("server closed during 0.26 hello")
        data.extend(part)
    return bytes(data)


def rpc_call(sock, service, method, param):
    request = rpc.RpcRequest(
        id=str(uuid.uuid4()),
        serviceName=service,
        methodName=method,
        params=[param],
    )
    payload = request.SerializeToString()
    sock.sendall(struct.pack(">I", len(payload)) + payload)
    (length,) = struct.unpack(">I", recvall(sock, 4))
    response = rpc.ResponseMessage()
    response.ParseFromString(recvall(sock, length))
    if not response.HasField("rpcResponse"):
        raise AssertionError(f"unexpected {service}.{method} response: {response!r}")
    return getattr(response.rpcResponse, "return")


def encrypted_param(message, key, iv):
    return rpc.BinaryValue(
        isNull=False,
        one=rpc026.aes_cbc_encrypt(key, iv, message.SerializeToString()),
    )


def decrypt_message(value, key, iv, message_type):
    if value.isNull or not value.one:
        raise AssertionError("server returned null/empty encrypted payload")
    raw = rpc026.aes_cbc_decrypt(key, iv, value.one)
    message = message_type()
    message.ParseFromString(raw)
    return message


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
    initial_encrypted_param = rpc.BinaryValue(
        isNull=False,
        one=rpc026.aes_cbc_encrypt(
            rpc026.INITIAL_KEY, rpc026.INITIAL_IV, hello.SerializeToString()
        ),
    )
    with socket.create_connection((host, port), timeout=5) as sock:
        sock.settimeout(5)
        hello_param = encrypted_param(
            hello, rpc026.INITIAL_KEY, rpc026.INITIAL_IV
        )
        hello_result = rpc_call(sock, "HelloRemoteService", "hello", hello_param)
        hello_response = decrypt_message(
            hello_result, rpc026.INITIAL_KEY, rpc026.INITIAL_IV,
            support.BHABCBCCABFHDDF,
        )
        session_key = private.decrypt(hello_response.f_1, padding.PKCS1v15())
        assert len(session_key) == 16, f"bad session key size: {len(session_key)}"
        assert hello_response.f_2, "server did not provide its hello identity"

        auth_request = bolt.GAEBAEBHCEBAAED()
        auth_request.f_1.f_4 = "ci-test-token"
        auth_request.f_2.f_7 = modulus
        auth_request.f_2.f_8 = exponent
        auth_result = rpc_call(
            sock, "TestAuthRemoteService", "encryptedAuth",
            encrypted_param(auth_request, session_key, client_iv),
        )
        auth_response = decrypt_message(
            auth_result, session_key, client_iv, bolt.BHHECFBABDHGBHC
        )
        ticket = private.decrypt(auth_response.f_2, padding.PKCS1v15()).decode("utf-8")
        assert ticket, "auth returned an empty ticket"

        handshake_request = bolt.GCDGDHAGABEFBHH(f_1=ticket)
        handshake_result = rpc_call(
            sock, "HandshakeRemoteService", "encryptedHandshake",
            encrypted_param(handshake_request, session_key, client_iv),
        )
        handshake_response = decrypt_message(
            handshake_result, session_key, client_iv, bolt.HHGHEGHFHHCHCBC
        )
        assert handshake_response.f_1 == ticket, "handshake ticket mismatch"

    print("0.26 RpcSupport hello/auth/handshake exchange ok:", hello_response.f_2)


if __name__ == "__main__":
    main()
