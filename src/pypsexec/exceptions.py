# Copyright: (c) 2019, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

from __future__ import annotations

import struct


class PypsexecException(Exception):
    pass


class PAExecException(PypsexecException):
    @property
    def msg_id(self) -> int:
        return self.args[0]

    @property
    def buffer(self) -> bytes:
        return self.args[1]

    @property
    def message(self) -> str:
        error_length = struct.unpack("<L", self.buffer[:4])[0] * 2
        error_msg = self.buffer[4 : error_length + 4]
        return "Received exception from remote PAExec service: %s" % (error_msg.decode("utf-16-le"))

    def __str__(self) -> str:
        return self.message


class SCMRException(PypsexecException):
    @property
    def function(self) -> str:
        return self.args[0]

    @property
    def return_code(self) -> int:
        return self.args[1]

    @property
    def error_msg(self) -> str:
        return self.args[2]

    @property
    def message(self) -> str:
        return "Exception calling %s. Code: %d, Msg: %s" % (self.function, self.return_code, self.error_msg)

    def __str__(self) -> str:
        return self.message


class PDUException(PypsexecException):
    pass
