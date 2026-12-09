# Copyright: (c) 2019, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

# Deprecated: this module only exists for the OutputPipe classes and will be
# removed along with them in a future version.

from __future__ import annotations

import typing as t
from abc import (
    ABCMeta,
    abstractmethod,
)

if t.TYPE_CHECKING:
    from smbprotocol.tree import TreeConnect


class OutputPipe(metaclass=ABCMeta):
    def __init__(self, tree: TreeConnect, name: str) -> None:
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
    def handle_output(self, output: bytes) -> None:
        """
        The method called in the reading thread whenever any data was read
        from the Named Pipe.

        :param output: a byte string of the output that was received from the
            Named Pipe
        """
        pass  # pragma: no cover

    @abstractmethod
    def get_output(self) -> t.Any:
        """
        Returns the stdout/stderr return value used in client.run_executable.

        :return: The return object to return as part of the stdout/stderr
            variable for client.run_executable
        """
        pass  # pragma: no cover


class OutputPipeBytes(OutputPipe):
    def __init__(self, tree: TreeConnect, name: str) -> None:
        """
        Deprecated: use io.BytesIO or another binary writer, like
        io.BufferedWriter, instead for the stdout/stderr argument.
        """
        self.pipe_buffer: bytes = b""
        super().__init__(tree, name)

    def handle_output(self, output: bytes) -> None:
        self.pipe_buffer += output

    def get_output(self) -> bytes:
        return self.pipe_buffer
