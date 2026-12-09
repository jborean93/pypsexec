# Copyright: (c) 2019, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

import dataclasses
import enum
import logging
import struct
import threading
import warnings
from abc import (
    ABCMeta,
    abstractmethod,
)

from smbprotocol.connection import (
    NtStatus,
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

log = logging.getLogger(__name__)


class TheadCloseTimeoutWarning(Warning):
    pass


def open_pipe(tree, name, access_mask, fsctl_wait=False):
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


class InputPipe:
    def __init__(self, tree, name):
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

    def write(self, data):
        log.info("Sending bytes to Input Named Pipe: %s" % self.name)
        self.pipe.write(data, 0)

    def close(self):
        log.info("Closing Input Named Pipe: %s" % self.name)
        self.pipe.close(get_attributes=False)


class _Capture(enum.Enum):
    CAPTURE = "capture"

    def __repr__(self) -> str:
        return "CAPTURE"


_PIPE_CLOSE_ERRORS = (
    NtStatus.STATUS_PIPE_BROKEN,
    NtStatus.STATUS_PIPE_CLOSING,
    NtStatus.STATUS_PIPE_EMPTY,
    NtStatus.STATUS_PIPE_DISCONNECTED,
)


class _OutputPipeReader(threading.Thread):
    def __init__(self, tree, name, target, lock, first_sent):
        """
        Reads the output from a Named Pipe in a separate thread until the pipe
        is closed by the remote end. Each chunk read is written to target.

        Any exception raised while reading or writing is stored in
        self.exception so the caller can re-raise it after close() is called.
        If writing to the target fails the pipe is still drained so the remote
        process isn't blocked.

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
        self.exception = None
        self._connection = tree.session.connection
        self._sid = tree.session.session_id
        self._tid = tree.tree_connect_id
        self._output_target = target
        self._output_lock = lock
        self._first_sent = first_sent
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

    def run(self):
        # read from the pipe and close it at the end
        try:
            log.debug("Starting thread of Output Named Pipe: %s" % self.name)
            while True:
                # get the read request and sent it so we can let the parent
                # thread know it can continue before we are blocked by the read
                read_msg, read_resp_func = self._pipe.read(0, 1024, send=False)
                log.debug("Sending SMB Read request for Output Named Pipe: %s" % self.name)
                request = self._connection.send(read_msg, sid=self._sid, tid=self._tid)
                self._first_sent.set()
                try:
                    log.debug("Reading SMB Read response for Output Named Pipe: %s" % self.name)
                    pipe_out = read_resp_func(request)
                    log.debug("Received SMB Read response for Output Named Pipe: %s" % self.name)
                except SMBResponseException as exc:
                    # if the error was the pipe was broken exit the loop
                    # otherwise the error is serious so throw it
                    if exc.status in _PIPE_CLOSE_ERRORS:
                        log.debug(
                            "%s received for Output Named Pipe: %s, "
                            "ending thread" % (str(exc.header["status"]), self.name)
                        )
                        break
                    raise

                self._write(pipe_out)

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

    def _write(self, output):
        target = self._output_target
        if target is None:
            return

        try:
            with self._output_lock:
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

    def _flush(self):
        flush = getattr(self._output_target, "flush", None)
        if flush is not None:
            with self._output_lock:
                flush()

    def close(self):
        log.info("Closing Output Named Pipe: %s" % self.name)
        self.join(timeout=5)
        if self.is_alive():
            warnings.warn("Timeout while waiting for pipe thread to close: %s" % self.name, TheadCloseTimeoutWarning)


class OutputPipe(metaclass=ABCMeta):
    def __init__(self, tree, name):
        """
        Deprecated: pass an object with a write(bytes) method, like
        io.BytesIO, as stdout/stderr to Client.run_executable instead.

        Base class used to process the output of a Named Pipe. The pipe is
        read in a separate thread and each chunk is passed to handle_output.
        The value returned by get_output is returned by
        Client.run_executable.

        :param tree: The SMB tree connected to IPC$
        :param name: The name of the output Named Pipe
        """
        self.name = name

    @abstractmethod
    def handle_output(self, output):
        """
        The method called in the reading thread whenever any data was read
        from the Named Pipe.

        :param output: a byte string of the output that was received from the
            Named Pipe
        """
        pass  # pragma: no cover

    @abstractmethod
    def get_output(self):
        """
        Returns the stdout/stderr return value used in client.run_executable.

        :return: The return object to return as part of the stdout/stderr
            variable for client.run_executable
        """
        pass  # pragma: no cover


class OutputPipeBytes(OutputPipe):
    def __init__(self, tree, name):
        """
        Deprecated: use io.BytesIO or another binary writer, like
        io.BufferedWriter, instead for the stdout/stderr argument.
        """
        self.pipe_buffer = b""
        super().__init__(tree, name)

    def handle_output(self, output):
        self.pipe_buffer += output

    def get_output(self):
        return self.pipe_buffer
