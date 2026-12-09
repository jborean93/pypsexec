# Copyright: (c) 2019, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

from pypsexec.pipe import (
    FSCTLPipeWait,
)


class TestFSCTLPipeWait:
    def test_create_message(self):
        message = FSCTLPipeWait(name="pipe")
        expected = b"\x00\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00\x00\x00\x70\x00\x69\x00\x70\x00\x65\x00"
        actual = message.pack()
        assert len(actual) == 22
        assert actual == expected

    def test_create_message_with_timeout(self):
        message = FSCTLPipeWait(name="pipe", timeout=10)
        expected = b"\x0a\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00\x01\x00\x70\x00\x69\x00\x70\x00\x65\x00"
        assert message.pack() == expected

    def test_parse_message(self):
        data = b"\x00\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00\x00\x00\x70\x00\x69\x00\x70\x00\x65\x00"
        actual = FSCTLPipeWait.unpack(data)
        assert actual.timeout == 0
        assert actual.name == "pipe"
