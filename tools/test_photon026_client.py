#!/usr/bin/env python3
"""Run the PUN 1.96 lobby/room flow using the actual 0.26 client identifiers."""

import sys

from test_photon_client import PhotonClient

APP_ID_026 = "7a5a1759d19a460389a563a7ac7bf297"
APP_VERSION_026 = "0.26.0"


def client(host, port, user):
    return PhotonClient(
        host,
        port,
        user_id=user,
        app_id=APP_ID_026,
        app_version=APP_VERSION_026,
    )


def main():
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 5055

    master = client(host, port, "0.26-alice")
    master.connect()
    master.op(229, {})
    master.expect_response(229)
    master.expect_event(230)
    master.op(227, {255: "0.26-room"})
    created = master.expect_response(227)
    assert created[255] == "0.26-room" and 230 in created
    master.close()

    alice = client(host, port, "0.26-alice")
    alice.connect()
    alice.op(
        227,
        {
            255: "0.26-room",
            248: {
                255: 8,
                253: True,
                254: True,
            },
            249: {255: "Alice026"},
            191: 0x01,
        },
    )
    joined = alice.expect_response(227)
    assert joined[254] == 1 and joined[252] == [1]
    alice.expect_event(255)

    bob_master = client(host, port, "0.26-bob")
    bob_master.connect()
    bob_master.op(229, {})
    bob_master.expect_response(229)
    bob_master.expect_event(230)
    bob_master.op(226, {255: "0.26-room"})
    redirect = bob_master.expect_response(226)
    assert 230 in redirect
    bob_master.close()

    bob = client(host, port, "0.26-bob")
    bob.connect()
    bob.op(226, {255: "0.26-room", 249: {255: "Bob026"}})
    joined = bob.expect_response(226)
    assert joined[254] == 2 and joined[252] == [1, 2]
    bob_event = bob.expect_event(255)
    alice_event = alice.expect_event(255)
    assert bob_event[254] == 2 and alice_event[254] == 2

    # A different game build must not see or join 0.26.0 rooms.
    other = PhotonClient(
        host,
        port,
        user_id="0.25-outsider",
        app_id=APP_ID_026,
        app_version="0.25.0",
    )
    other.connect()
    other.op(229, {})
    other.expect_response(229)
    other_list = other.expect_event(230)
    assert "0.26-room" not in other_list.get(222, {})
    other.op(226, {255: "0.26-room"})
    other.expect_response(226, rc=0x7FFF - 9)
    other.close()

    alice.op(253, {244: 200, 245: {"version": "0.26.0", "method": "Smoke"}, 246: 1})
    alice_rpc = alice.expect_event(200)
    bob_rpc = bob.expect_event(200)
    assert alice_rpc[254] == 1 and bob_rpc[254] == 1
    assert bob_rpc[245]["version"] == "0.26.0"

    bob.close()
    alice.close()
    print("PHOTON 0.26 TEST OK:", APP_ID_026, APP_VERSION_026)


if __name__ == "__main__":
    main()
