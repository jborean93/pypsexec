# Copyright: (c) 2019, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

from __future__ import annotations

import collections.abc as c
import io
import threading
from unittest import mock

import pytest
from smbprotocol.connection import (
    NtStatus,
)
from smbprotocol.exceptions import (
    SMBResponseException,
)
from smbprotocol.header import (
    SMB2HeaderResponse,
)

from pypsexec import (
    CAPTURE,
)
from pypsexec._pipe import (
    BinaryWriter,
    FSCTLPipeWait,
    InputPipe,
    OutputPipeReader,
)
from pypsexec.pipe import (
    OutputPipe,
    OutputPipeBytes,
)


class TestFSCTLPipeWait:
    def test_create_message(self) -> None:
        message = FSCTLPipeWait(name="pipe")
        expected = b"\x00\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00\x00\x00\x70\x00\x69\x00\x70\x00\x65\x00"
        actual = message.pack()
        assert len(actual) == 22
        assert actual == expected

    def test_create_message_with_timeout(self) -> None:
        message = FSCTLPipeWait(name="pipe", timeout=10)
        expected = b"\x0a\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00\x01\x00\x70\x00\x69\x00\x70\x00\x65\x00"
        assert message.pack() == expected

    def test_parse_message(self) -> None:
        data = b"\x00\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00\x00\x00\x70\x00\x69\x00\x70\x00\x65\x00"
        actual = FSCTLPipeWait.unpack(data)
        assert actual.timeout == 0
        assert actual.name == "pipe"


def _pipe_exception(status: int) -> SMBResponseException:
    header = SMB2HeaderResponse()
    header["status"] = status
    return SMBResponseException(header)


class FakePipe:
    def __init__(self, responses: c.Iterable[bytes | BaseException]) -> None:
        self.responses = list(responses)
        self.closed = False
        self.read_lengths: list[int] = []

    def read(self, _offset: int, length: int, **_kwargs: object) -> tuple[str, c.Callable[[object], bytes]]:
        self.read_lengths.append(length)
        response = self.responses.pop(0)

        def read_resp(_request: object) -> bytes:
            if isinstance(response, BaseException):
                raise response
            return response

        return "msg", read_resp

    def close(self, *_args: object, **_kwargs: object) -> None:
        self.closed = True


FakePipeFactory = c.Callable[..., FakePipe]


@pytest.fixture
def fake_pipe(monkeypatch: pytest.MonkeyPatch) -> FakePipeFactory:
    def setup(*responses: bytes | BaseException) -> FakePipe:
        pipe = FakePipe(responses)

        def open_pipe(*_args: object, **_kwargs: object) -> FakePipe:
            return pipe

        monkeypatch.setattr("pypsexec._pipe.open_pipe", open_pipe)
        return pipe

    return setup


def _tree(max_read_size: int | None = 8388608) -> mock.MagicMock:
    tree = mock.MagicMock()
    tree.session.connection.send.return_value = "request"
    tree.session.connection.max_read_size = max_read_size
    return tree


def _run(
    tree: mock.MagicMock,
    target: BinaryWriter | OutputPipe | None,
    lock: threading.Lock | None = None,
) -> OutputPipeReader:
    first_sent = threading.Event()
    pipe_reader = OutputPipeReader(tree, "name", target, lock or threading.Lock(), first_sent)
    pipe_reader.start()
    first_sent.wait()
    pipe_reader.close()
    assert not pipe_reader.is_alive()
    return pipe_reader


class TestOutputPipeReader:
    @pytest.mark.parametrize(
        ("max_read_size", "expected"),
        [
            (8388608, 65536),
            (65536, 65536),
            (4096, 4096),
            (None, 65536),
        ],
    )
    def test_read_size(
        self,
        fake_pipe: FakePipeFactory,
        max_read_size: int | None,
        expected: int,
    ) -> None:
        pipe = fake_pipe(b"data", _pipe_exception(NtStatus.STATUS_PIPE_BROKEN))

        actual = _run(_tree(max_read_size), io.BytesIO())
        assert actual.exception is None
        assert pipe.read_lengths == [expected, expected]

    def test_writes_to_target(self, fake_pipe: FakePipeFactory) -> None:
        pipe = fake_pipe(b"first", b"second", _pipe_exception(NtStatus.STATUS_PIPE_BROKEN))
        target = io.BytesIO()

        actual = _run(_tree(), target)
        assert actual.exception is None
        assert target.getvalue() == b"firstsecond"
        assert pipe.closed
        assert not target.closed

    @pytest.mark.parametrize(
        "status",
        [
            NtStatus.STATUS_PIPE_BROKEN,
            NtStatus.STATUS_PIPE_CLOSING,
            NtStatus.STATUS_PIPE_EMPTY,
            NtStatus.STATUS_PIPE_DISCONNECTED,
        ],
    )
    def test_pipe_close_status(self, fake_pipe: FakePipeFactory, status: int) -> None:
        fake_pipe(b"data", _pipe_exception(status))
        target = io.BytesIO()

        actual = _run(_tree(), target)
        assert actual.exception is None
        assert target.getvalue() == b"data"

    def test_discard_output(self, fake_pipe: FakePipeFactory) -> None:
        pipe = fake_pipe(b"first", b"second", _pipe_exception(NtStatus.STATUS_PIPE_BROKEN))

        actual = _run(_tree(), None)
        assert actual.exception is None
        assert pipe.responses == []
        assert pipe.closed

    def test_flushes_target(self, fake_pipe: FakePipeFactory) -> None:
        fake_pipe(b"data", _pipe_exception(NtStatus.STATUS_PIPE_BROKEN))
        target = mock.MagicMock()

        actual = _run(_tree(), target)
        assert actual.exception is None
        assert target.mock_calls == [mock.call.write(b"data"), mock.call.flush()]

    def test_target_without_flush(self, fake_pipe: FakePipeFactory) -> None:
        fake_pipe(b"data", _pipe_exception(NtStatus.STATUS_PIPE_BROKEN))
        written: list[bytes] = []

        class Writer:
            def write(self, data: bytes) -> None:
                written.append(data)

        actual = _run(_tree(), Writer())
        assert actual.exception is None
        assert written == [b"data"]

    def test_write_failure_keeps_draining(self, fake_pipe: FakePipeFactory) -> None:
        pipe = fake_pipe(b"first", b"second", b"third", _pipe_exception(NtStatus.STATUS_PIPE_BROKEN))
        target = mock.MagicMock()
        target.write.side_effect = [None, OSError("disk full")]

        actual = _run(_tree(), target)
        assert isinstance(actual.exception, OSError)
        assert str(actual.exception) == "disk full"
        assert target.write.call_count == 2
        target.flush.assert_not_called()
        assert pipe.responses == []
        assert pipe.closed

    def test_unexpected_smb_error(self, fake_pipe: FakePipeFactory) -> None:
        pipe = fake_pipe(b"data", _pipe_exception(NtStatus.STATUS_ACCESS_DENIED))
        target = io.BytesIO()

        actual = _run(_tree(), target)
        assert isinstance(actual.exception, SMBResponseException)
        assert actual.exception.status == NtStatus.STATUS_ACCESS_DENIED
        assert target.getvalue() == b"data"
        assert pipe.closed

    def test_failure_before_first_request(self, fake_pipe: FakePipeFactory) -> None:
        fake_pipe(b"data")
        tree = _tree()
        tree.session.connection.send.side_effect = ConnectionError("lost connection")

        actual = _run(tree, io.BytesIO())
        assert isinstance(actual.exception, ConnectionError)

    def test_shared_lock_serialises_writes(self, fake_pipe: FakePipeFactory) -> None:
        lock = threading.Lock()
        fake_pipe(b"data", _pipe_exception(NtStatus.STATUS_PIPE_BROKEN))

        class Writer:
            locked: bool | None = None

            def write(self, _data: bytes) -> None:
                Writer.locked = lock.locked()

        _run(_tree(), Writer(), lock)
        assert Writer.locked is True


class TestOutputPipeLegacy:
    def test_output_pipe_bytes(self, fake_pipe: FakePipeFactory) -> None:
        fake_pipe(b"first", b"second", _pipe_exception(NtStatus.STATUS_PIPE_BROKEN))
        target = OutputPipeBytes(_tree(), "name")

        actual = _run(_tree(), target)
        assert actual.exception is None
        assert target.name == "name"
        assert target.get_output() == b"firstsecond"

    def test_handle_output_failure(self, fake_pipe: FakePipeFactory) -> None:
        pipe = fake_pipe(b"first", b"second", _pipe_exception(NtStatus.STATUS_PIPE_BROKEN))

        class BadPipe(OutputPipe):
            def handle_output(self, output: bytes) -> None:
                raise ValueError("bad output")

            def get_output(self) -> None:
                return None

        actual = _run(_tree(), BadPipe(_tree(), "name"))
        assert isinstance(actual.exception, ValueError)
        assert pipe.responses == []


class TestInputPipe:
    def _setup(
        self,
        monkeypatch: pytest.MonkeyPatch,
        credits: c.Iterable[int],
        max_write_size: int = 8 * 65536,
        multi_credit: bool = True,
    ) -> tuple[InputPipe, mock.MagicMock, list[bytes]]:
        """Each write sees the next available credits from credits."""
        tree = _tree()
        connection = tree.session.connection
        connection.max_write_size = max_write_size
        connection.supports_multi_credit = multi_credit
        connection.sequence_lock = threading.Lock()
        connection.sequence_window = {"low": 0, "high": 0}
        available = iter(credits)
        written: list[bytes] = []

        def write(data: bytes, *_args: object, **_kwargs: object) -> tuple[bytes, mock.MagicMock]:
            written.append(data)
            return data, mock.MagicMock(return_value=len(data))

        def next_window(*_args: object, **_kwargs: object) -> None:
            connection.sequence_window["high"] = connection.sequence_window["low"] + next(available, 0)

        pipe = mock.MagicMock()
        pipe.write.side_effect = write
        monkeypatch.setattr("pypsexec._pipe.open_pipe", mock.MagicMock(return_value=pipe))
        input_pipe = InputPipe(tree, "name")

        # Set the window for the first write and after each one is sent for the next.
        next_window()
        connection.send.side_effect = next_window
        return input_pipe, connection, written

    def test_write_empty(self, monkeypatch: pytest.MonkeyPatch) -> None:
        input_pipe, connection, written = self._setup(monkeypatch, [])
        input_pipe.write(b"")
        assert written == []
        connection.send.assert_not_called()

    def test_write_fits_in_one_request(self, monkeypatch: pytest.MonkeyPatch) -> None:
        data = b"a" * (3 * 65536)
        input_pipe, connection, written = self._setup(monkeypatch, [10, 10])
        input_pipe.write(data)
        assert written == [data]
        # The credits for a max_write_size write plus the reader reserve are requested.
        assert connection.send.call_args.kwargs["credit_request"] == 8 + 2

    def test_write_split_by_available_credits(self, monkeypatch: pytest.MonkeyPatch) -> None:
        data = bytes(i % 256 for i in range(10 * 65536 + 5))
        # 3 credits leaves 1 for the write, then the window grows.
        input_pipe, _, written = self._setup(monkeypatch, [3, 6, 100, 100])
        input_pipe.write(data)
        assert [len(w) for w in written] == [65536, 4 * 65536, 5 * 65536 + 5]
        assert b"".join(written) == data

    def test_write_capped_by_max_write_size(self, monkeypatch: pytest.MonkeyPatch) -> None:
        data = b"a" * (3 * 65536)
        input_pipe, _, written = self._setup(monkeypatch, [100, 100, 100], max_write_size=65536 + 10)
        input_pipe.write(data)
        assert [len(w) for w in written] == [65546, 65546, 65516]

    def test_write_with_no_spare_credits(self, monkeypatch: pytest.MonkeyPatch) -> None:
        data = b"a" * (65536 + 1)
        input_pipe, _, written = self._setup(monkeypatch, [1, 1])
        input_pipe.write(data)
        assert [len(w) for w in written] == [65536, 1]

    def test_write_without_multi_credit(self, monkeypatch: pytest.MonkeyPatch) -> None:
        data = b"a" * (2 * 65536 + 1)
        input_pipe, connection, written = self._setup(monkeypatch, [100, 100, 100], multi_credit=False)
        input_pipe.write(data)
        assert [len(w) for w in written] == [65536, 65536, 1]
        assert connection.send.call_args.kwargs["credit_request"] is None

    def test_write_from_reader(self, monkeypatch: pytest.MonkeyPatch) -> None:
        data = bytes(i % 256 for i in range(3 * 65536 + 5))
        input_pipe, _, written = self._setup(monkeypatch, [100] * 10, max_write_size=65536)
        input_pipe.write_from(io.BytesIO(data))
        assert [len(w) for w in written] == [65536, 65536, 65536, 5]
        assert b"".join(written) == data

    def test_write_from_empty_reader(self, monkeypatch: pytest.MonkeyPatch) -> None:
        input_pipe, connection, written = self._setup(monkeypatch, [])
        input_pipe.write_from(io.BytesIO())
        assert written == []
        connection.send.assert_not_called()

    def test_write_from_reader_without_read1(self, monkeypatch: pytest.MonkeyPatch) -> None:
        class Reader:
            def __init__(self) -> None:
                self.chunks = [b"chunk1", b"chunk2"]
                self.sizes: list[int] = []

            def read(self, size: int, /) -> bytes:
                self.sizes.append(size)
                return self.chunks.pop(0) if self.chunks else b""

        reader = Reader()
        input_pipe, _, written = self._setup(monkeypatch, [100] * 10, max_write_size=1024)
        input_pipe.write_from(reader)
        assert written == [b"chunk1", b"chunk2"]
        # Reads until EOF is returned.
        assert reader.sizes == [1024, 1024, 1024]

    def test_write_from_prefers_read1(self, monkeypatch: pytest.MonkeyPatch) -> None:
        reader = mock.MagicMock()
        reader.read1.side_effect = [b"partial", b""]
        input_pipe, _, written = self._setup(monkeypatch, [100] * 10)
        input_pipe.write_from(reader)
        assert written == [b"partial"]
        reader.read.assert_not_called()


def test_capture_repr() -> None:
    assert repr(CAPTURE) == "CAPTURE"
