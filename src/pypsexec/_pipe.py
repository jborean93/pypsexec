# Copyright: (c) 2019, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

from __future__ import annotations

import collections.abc as c
import dataclasses
import enum
import logging
import struct
import threading
import typing as t
import warnings

from smbprotocol import (
    MAX_PAYLOAD_SIZE,
)
from smbprotocol.connection import (
    NtStatus,
    Request,
)
from smbprotocol.exceptions import (
    SMBResponseException,
)
from smbprotocol.ioctl import (
    CtlCode,
    IOCTLFlags,
    SMB2IOCTLRequest,
)
from smbprotocol.open import (
    CreateDisposition,
    CreateOptions,
    FileAttributes,
    FilePipePrinterAccessMask,
    ImpersonationLevel,
    Open,
)
from smbprotocol.tree import (
    TreeConnect,
)

from pypsexec.pipe import (
    OutputPipe,
)

log = logging.getLogger(__name__)


class TheadCloseTimeoutWarning(Warning):
    pass


class BinaryWriter(t.Protocol):
    """An object with a write(bytes) method, like io.BytesIO, that pipe output can be written to.

    If the object also has a flush() method it is called once all the output has been written. It is not called if
    reading the pipe or writing to the object failed. flush() is optional so it is not part of the protocol.
    """

    def write(self, data: bytes, /) -> object: ...


class BinaryReader(t.Protocol):
    """An object with a read(size) method, like io.BytesIO or a file opened in binary mode, to read stdin from.

    The object is read until read() returns an empty byte string. If the object also has a read1(size) method it is
    used instead so the data is sent as soon as it is available rather than waiting for size bytes to be buffered.
    read1() is optional so it is not part of the protocol.
    """

    def read(self, size: int, /) -> bytes: ...


def open_pipe(tree: TreeConnect, name: str, access_mask: int, fsctl_wait: bool = False) -> Open:
    """
    Opened the requested pipe with the access mask specified. Will attempt
    to connect 3 times before failing in case the pipe's don't exist at the
    time.

    :param tree: The SMB TreeConnect of IPC$ to connect to
    :param name: The name of the pipe to connect to
    :param access_mask: The access mask to apply to the Open
    :param fsctl_wait: Runs the FSCTL_PIPE_WAIT command over an
        SMB2IOCTLRequest
    :return: A connected Open() object of the pipe
    """
    log.info("Creating SMB Open for pipe: %s" % name)
    pipe = Open(tree, name)

    if fsctl_wait:
        wait_pipe = SMB2IOCTLRequest()
        wait_pipe["ctl_code"] = CtlCode.FSCTL_PIPE_WAIT
        wait_pipe["file_id"] = b"\xff" * 16
        wait_pipe["flags"] = IOCTLFlags.SMB2_0_IOCTL_IS_FSCTL

        fsctl_data = FSCTLPipeWait(name=name)
        wait_pipe["buffer"] = fsctl_data.pack()

        log.info("Sending FSCTL_PIPE_WAIT for pipe %s" % name)
        log.debug(str(fsctl_data))
        request = tree.session.connection.send(wait_pipe, sid=tree.session.session_id, tid=tree.tree_connect_id)

        log.info("Receiving FSCTL_PIPE_WAIT response for pipe: %s" % name)
        tree.session.connection.receive(request)

    pipe.create(
        ImpersonationLevel.Impersonation,
        access_mask,
        FileAttributes.FILE_ATTRIBUTE_NORMAL,
        0,
        CreateDisposition.FILE_OPEN,
        CreateOptions.FILE_NON_DIRECTORY_FILE | CreateOptions.FILE_SYNCHRONOUS_IO_NONALERT,
    )

    return pipe


@dataclasses.dataclass(frozen=True, kw_only=True)
class FSCTLPipeWait:
    """
    [MS-FSCC] 2.3.31 FSCTL_PIPE_WAIT Request

    The FSCTL_PIPE_WAIT Request requests that the server wait until either a
    time-out interval elapses or an instance of the specified named pipe is
    available for connection.

    The name is encoded as UTF-16-LE when packed and timeout_specified is set
    when timeout is greater than 0.
    """

    name: str
    timeout: int = 0

    def pack(self) -> bytes:
        b_name = self.name.encode("utf-16-le")
        return struct.pack("<qI?B", self.timeout, len(b_name), self.timeout > 0, 0) + b_name

    @classmethod
    def unpack(cls, data: bytes | memoryview) -> "FSCTLPipeWait":
        timeout, name_length = struct.unpack_from("<qI", data, 0)
        return cls(
            name=bytes(data[14 : 14 + name_length]).decode("utf-16-le"),
            timeout=timeout,
        )


# The stdout and stderr OutputPipeReader threads each have at most one 1 credit read outstanding.
_RESERVED_READER_CREDITS = 2


class InputPipe:
    def __init__(self, tree: TreeConnect, name: str) -> None:
        """
        Thin wrapper around an input Named Pipe. This isn't run in a thread
        and any data sent to write is written to the Named Pipe.

        :param tree: The SMB tree connected to IPC$
        :param name: The name of the input Named Pipe
        """
        log.info("Initialising Input Named Pipe with the name: %s" % name)
        self.name = name
        self.connection = tree.session.connection
        self.sid = tree.session.session_id
        self.tid = tree.tree_connect_id
        self.pipe = open_pipe(
            tree,
            name,
            FilePipePrinterAccessMask.FILE_WRITE_DATA
            | FilePipePrinterAccessMask.FILE_APPEND_DATA
            | FilePipePrinterAccessMask.FILE_WRITE_EA
            | FilePipePrinterAccessMask.FILE_WRITE_ATTRIBUTES
            | FilePipePrinterAccessMask.FILE_READ_ATTRIBUTES
            | FilePipePrinterAccessMask.READ_CONTROL
            | FilePipePrinterAccessMask.SYNCHRONIZE,
            fsctl_wait=True,
        )

    def write(self, data: bytes) -> None:
        log.info("Sending bytes to Input Named Pipe: %s" % self.name)
        view = memoryview(data)
        offset = 0
        while offset < len(view):
            chunk_size, credit_request = self._next_write_size()
            chunk = view[offset : offset + chunk_size].tobytes()
            write_msg, write_resp_func = self.pipe.write(chunk, 0, send=False)
            request = self.connection.send(write_msg, sid=self.sid, tid=self.tid, credit_request=credit_request)
            write_resp_func(request)
            offset += len(chunk)

    def write_from(self, reader: BinaryReader) -> None:
        """Writes the data read from reader until it returns an empty byte string (EOF)."""
        log.info("Sending reader bytes to Input Named Pipe: %s" % self.name)
        read: c.Callable[[int], bytes] = getattr(reader, "read1", None) or reader.read
        size = self.connection.max_write_size or MAX_PAYLOAD_SIZE
        while data := read(size):
            self.write(data)

    def _next_write_size(self) -> tuple[int, int | None]:
        """Get the size of the next write and the credits to request with it.

        A write costs 1 credit per 64KiB and fails if more credits are needed than are available, so the write size
        is capped by the credits the connection has. The credits a write of max_write_size needs are requested so the
        server can grow the window and later writes can be larger.
        """
        max_write_size = self.connection.max_write_size or MAX_PAYLOAD_SIZE
        if not self.connection.supports_multi_credit:
            # SMB 2.0.2 does not use credit charges, a write is limited to 64KiB.
            return min(max_write_size, MAX_PAYLOAD_SIZE), None

        with self.connection.sequence_lock:
            available = self.connection.sequence_window["high"] - self.connection.sequence_window["low"]

        # The stdout and stderr readers share the connection and each send a 1 credit read whenever their previous
        # one completes, leave enough for them so the write does not race them for the last credits.
        usable = max(1, available - _RESERVED_READER_CREDITS)
        wanted = -(-max_write_size // MAX_PAYLOAD_SIZE) + _RESERVED_READER_CREDITS
        return min(max_write_size, usable * MAX_PAYLOAD_SIZE), wanted

    def close(self) -> None:
        log.info("Closing Input Named Pipe: %s" % self.name)
        self.pipe.close(get_attributes=False)


class Capture(enum.Enum):
    CAPTURE = "capture"

    def __repr__(self) -> str:
        return "CAPTURE"


_PIPE_CLOSE_ERRORS = (
    NtStatus.STATUS_PIPE_BROKEN,
    NtStatus.STATUS_PIPE_CLOSING,
    NtStatus.STATUS_PIPE_EMPTY,
    NtStatus.STATUS_PIPE_DISCONNECTED,
)


class OutputPipeReader(threading.Thread):
    # How long close() waits for the thread to stop after cancelling its read.
    _CANCEL_TIMEOUT: t.ClassVar[float] = 5

    def __init__(
        self,
        tree: TreeConnect,
        name: str,
        target: BinaryWriter | OutputPipe | None,
        lock: threading.Lock,
        first_sent: threading.Event,
    ) -> None:
        """
        Reads the output from a Named Pipe in a separate thread until the pipe
        is closed by the remote end. Each chunk read is written to target.

        Any exception raised while reading or writing is stored in
        self.exception so the caller can re-raise it after close() is called.
        If writing to the target fails the pipe is still drained so the remote
        process isn't blocked.

        Once close() returns nothing more is written to target, see close()
        for how a pipe that is still open is stopped.

        :param tree: The SMB tree connected to IPC$
        :param name: The name of the output Named Pipe
        :param target: An object with a write(bytes) method, an OutputPipe
            instance (deprecated), or None to discard the output.
        :param lock: The lock to hold when writing to the target, shared with
            any other reader writing to the same target.
        :param first_sent: A threading.Event that is set once the first read
            request has been sent, or the thread has failed before it could.
        """
        super().__init__(daemon=True)
        log.info("Initialising Output Named Pipe with the name: %s" % name)
        self.name = name
        self.exception: BaseException | None = None
        self._connection = tree.session.connection
        self._sid = tree.session.session_id
        self._tid = tree.tree_connect_id
        self._output_target = target
        self._output_lock = lock
        self._first_sent = first_sent
        # Set by close() to stop reading, guarded by _request_lock with _request, the outstanding read to cancel, so
        # a read is either sent before the stop is seen by close() or not sent at all.
        self._stop_reading = threading.Event()
        self._request_lock = threading.Lock()
        self._request: Request | None = None
        # Each read is a full SMB round trip and returns whatever is in the pipe up to this size, use the largest
        # read that costs 1 credit, capped by what the server allows, to limit the round trips for large output.
        self._read_size = min(self._connection.max_read_size or MAX_PAYLOAD_SIZE, MAX_PAYLOAD_SIZE)
        self._pipe = open_pipe(
            tree,
            name,
            FilePipePrinterAccessMask.FILE_READ_DATA
            | FilePipePrinterAccessMask.FILE_READ_ATTRIBUTES
            | FilePipePrinterAccessMask.FILE_READ_EA
            | FilePipePrinterAccessMask.READ_CONTROL
            | FilePipePrinterAccessMask.SYNCHRONIZE,
            fsctl_wait=True,
        )

    def run(self) -> None:
        # read from the pipe and close it at the end
        try:
            log.debug("Starting thread of Output Named Pipe: %s" % self.name)
            while True:
                # get the read request and sent it so we can let the parent
                # thread know it can continue before we are blocked by the read
                with self._request_lock:
                    if self._stop_reading.is_set():
                        break
                    read_msg, read_resp_func = self._pipe.read(0, self._read_size, send=False)
                    log.debug("Sending SMB Read request for Output Named Pipe: %s" % self.name)
                    request = self._connection.send(read_msg, sid=self._sid, tid=self._tid)
                    self._request = request
                self._first_sent.set()
                try:
                    log.debug("Reading SMB Read response for Output Named Pipe: %s" % self.name)
                    pipe_out = read_resp_func(request)
                    log.debug("Received SMB Read response for Output Named Pipe: %s" % self.name)
                except SMBResponseException as exc:
                    # if the error was the pipe was broken exit the loop
                    # otherwise the error is serious so throw it
                    if exc.status in _PIPE_CLOSE_ERRORS or (
                        exc.status == NtStatus.STATUS_CANCELLED and self._stop_reading.is_set()
                    ):
                        log.debug(
                            "%s received for Output Named Pipe: %s, ending thread"
                            % (str(exc.header["status"]), self.name)
                        )
                        break
                    raise

                self._write(pipe_out)

            if not self._stop_reading.is_set():
                self._flush()
        except BaseException as exc:
            self.exception = exc
            log.debug("Output Named Pipe %s thread failed", self.name, exc_info=True)
        finally:
            # make sure the parent thread is not blocked forever if we failed
            # before sending the first request
            self._first_sent.set()
            log.debug("Closing Output Named Pipe: %s" % self.name)
            try:
                self._pipe.close(get_attributes=False)
            except Exception as exc:
                if self.exception is None:
                    self.exception = exc
        log.debug("Output Named Pipe %s thread finished" % self.name)

    def _write(self, output: bytes) -> None:
        target = self._output_target
        if target is None:
            return

        try:
            with self._output_lock:
                if self._stop_reading.is_set():
                    # close() has given up on the pipe, the caller no longer expects any output.
                    return
                if isinstance(target, OutputPipe):
                    target.handle_output(output)
                else:
                    target.write(output)
        except Exception as exc:
            # keep draining the pipe so the remote process isn't blocked, the
            # exception is raised once the process has finished
            self.exception = exc
            self._output_target = None
            log.debug("Failed to write output of Named Pipe %s to target", self.name, exc_info=True)

    def _flush(self) -> None:
        flush: c.Callable[[], object] | None = getattr(self._output_target, "flush", None)
        if flush is not None:
            with self._output_lock:
                flush()

    def close(self, cancel: bool = False, timeout: float | None = 5) -> None:
        """
        Waits for the thread to finish reading the pipe. Nothing more is
        written to the target once this returns.

        :param cancel: Stop reading straight away by cancelling the
            outstanding read, any output not yet read is discarded. Used when
            the caller has failed and no longer wants the output. If False the
            remote end has closed, or is about to close, the pipe so the
            thread is given time to read the remaining output. It is only
            cancelled if the pipe is still open after that, like when a child
            process of the executable has inherited it and is still running.
        :param timeout: The seconds to wait for the remote end to close the
            pipe when cancel is False, None waits until it is closed.
        """
        log.info("Closing Output Named Pipe: %s" % self.name)
        if not cancel:
            self.join(timeout=timeout)
            if not self.is_alive():
                return

            warnings.warn(
                f"Timeout while waiting for pipe thread to close: {self.name}. The remote pipe is still open, a "
                + "process started by the executable may still be running with it, any further output is discarded. "
                + "Set output_close_timeout on run_executable() to wait longer",
                TheadCloseTimeoutWarning,
            )

        self._stop_reading.set()
        with self._request_lock:
            request = self._request
        if request is not None:
            try:
                request.cancel()
            except Exception:
                log.debug("Failed to cancel read of Output Named Pipe %s", self.name, exc_info=True)

        self.join(timeout=self._CANCEL_TIMEOUT)
        if self.is_alive():
            # The stop flag stops the thread writing anything else to the target, it is a daemon thread so will not
            # stop the interpreter from exiting.
            log.warning("Output Named Pipe %s thread did not stop after its read was cancelled", self.name)
