# Copyright: (c) 2019, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

from __future__ import annotations

import collections.abc as c
import inspect
import io
import os
import threading
import time
import typing as t
import uuid
from queue import Queue
from unittest import mock

import pytest
from smbprotocol.connection import (
    Connection,
    NtStatus,
)
from smbprotocol.exceptions import (
    SMBResponseException,
)
from smbprotocol.header import (
    SMB2HeaderResponse,
)
from smbprotocol.open import (
    CreateDisposition,
    CreateOptions,
    DirectoryAccessMask,
    FileAttributes,
    FileInformationClass,
    ImpersonationLevel,
    Open,
    ShareAccess,
)
from smbprotocol.session import (
    Session,
)
from smbprotocol.tree import (
    TreeConnect,
)

from pypsexec import (
    CAPTURE,
)
from pypsexec._paexec import (
    PAExecMsg,
    PAExecMsgId,
    PAExecReturnBuffer,
    ProcessPriority,
    get_unique_id,
)
from pypsexec._pipe import (
    InputPipe,
    OutputPipeReader,
)
from pypsexec._scmr import (
    EnumServiceState,
    SCManager,
    Service,
    ServiceType,
)
from pypsexec.client import (
    Client,
)
from pypsexec.exceptions import (
    PAExecException,
    PypsexecException,
)
from pypsexec.pipe import (
    OutputPipe,
    OutputPipeBytes,
)


def _magic_mock(*_args: object, **_kwargs: object) -> mock.MagicMock:
    return mock.MagicMock()


class _CancellableRequest:
    """A sent SMB request, cancel() is what OutputPipeReader calls to stop a pending read."""

    def __init__(self) -> None:
        self.cancelled = threading.Event()

    def cancel(self) -> None:
        self.cancelled.set()


def _send_request(*_args: object, **_kwargs: object) -> _CancellableRequest:
    return _CancellableRequest()


def _pipe_exception(status: int) -> SMBResponseException:
    header = SMB2HeaderResponse()
    header["status"] = status
    return SMBResponseException(header)


class TestClient:
    def test_client_loads(self) -> None:
        # a very basic test that ensure the file still loads
        client = Client("server", "username", "password")
        assert client.server == "server"
        assert client.port == 445
        assert isinstance(client.pid, int)
        assert isinstance(client.current_host, str)

    def test_default_service_id(self) -> None:
        clients = [Client("server"), Client("server")]
        assert clients[0].pid == clients[1].pid
        assert clients[0].service_name != clients[1].service_name

        for client in clients:
            assert uuid.UUID(hex=client.service_id).version == 4
            assert client.service_name == f"PAExec-{client.service_id}"
            assert client._exe_file == f"{client.service_name}.exe"
            assert client._service.name == client.service_name
            assert client._stdout_pipe_name == f"PaExecOut{client.service_name}{client.pid}"
            assert client._stderr_pipe_name == f"PaExecErr{client.service_name}{client.pid}"
            assert client._stdin_pipe_name == f"PaExecIn{client.service_name}{client.pid}"
            assert client._unique_id == get_unique_id(client.pid, client.service_name)

    @pytest.mark.parametrize("service_id", ["build-42", "a", "A.b_C-1", "x" * 128])
    def test_custom_service_id(self, service_id: str) -> None:
        client = Client("server", service_id=service_id)
        assert client.service_id == service_id
        assert client.service_name == f"PAExec-{service_id}"
        assert client._exe_file == f"PAExec-{service_id}.exe"
        assert client._stdout_pipe_name == f"PaExecOutPAExec-{service_id}{client.pid}"

    @pytest.mark.parametrize("service_id", ["", "x" * 129, "has space", "back\\slash", "fwd/slash", "colon:", "star*"])
    def test_invalid_service_id(self, service_id: str) -> None:
        with pytest.raises(ValueError, match="service_id must only contain"):
            Client("server", service_id=service_id)

    def test_port_override(self) -> None:
        client = Client("server", "username", "password", port=123)
        assert client.server == "server"
        assert client.port == 123
        assert isinstance(client.pid, int)
        assert isinstance(client.current_host, str)

    def _mock_lifecycle(self, monkeypatch: pytest.MonkeyPatch, client: Client, fail: str | None = None) -> list[str]:
        calls: list[str] = []

        def record(name: str) -> c.Callable[..., None]:
            def func(*_args: object, **_kwargs: object) -> None:
                calls.append(name)
                if name == fail:
                    raise ValueError(f"{name} failure")

            return func

        monkeypatch.setattr(client, "connect", record("connect"))
        monkeypatch.setattr(client, "disconnect", record("disconnect"))
        monkeypatch.setattr(client._service, "delete", record("service_delete"))
        monkeypatch.setattr(client, "_delete_file", record("delete_file"))
        monkeypatch.setattr("pypsexec.client.TreeConnect", _magic_mock)
        return calls

    def _mock_cleanup(
        self,
        monkeypatch: pytest.MonkeyPatch,
        client: Client,
        fail: c.Container[str] = (),
    ) -> list[str]:
        """Mocks the SCMR and SMB layers of cleanup(), returns the calls made, those in fail raise an error."""
        calls: list[str] = []

        def record(name: str) -> None:
            calls.append(name)
            if name in fail:
                raise OSError(f"{name} failure")

        def enum_services(*_args: object) -> list[dict[str, str]]:
            record("enum services")
            return [
                {"service_name": "PAExec-a"},
                {"service_name": "Spooler"},
                {"service_name": "paexec-b"},
            ]

        monkeypatch.setattr(client._scm, "enum_services", enum_services)

        class FakeService:
            def __init__(self, name: str, scm: SCManager) -> None:
                assert scm is client._scm
                self.name = name

            def delete(self) -> None:
                record(f"delete {self.name}")

            def close(self) -> None:
                record(f"close {self.name}")

        def tree_connect(*_args: object, **_kwargs: object) -> mock.MagicMock:
            tree = mock.MagicMock()
            tree.connect.side_effect = lambda: record("tree connect")
            tree.disconnect.side_effect = lambda: record("tree disconnect")
            return tree

        monkeypatch.setattr("pypsexec.client.Service", FakeService)
        monkeypatch.setattr("pypsexec.client.TreeConnect", tree_connect)

        def delete_paexec_files(_tree: object) -> None:
            record("delete files")

        monkeypatch.setattr(client, "_delete_paexec_files", delete_paexec_files)
        return calls

    def test_cleanup_closes_handles(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        calls = self._mock_cleanup(monkeypatch, client)

        client.cleanup()
        # One SCManager is used for every service, they each only open and close their own service handle.
        assert calls == [
            "enum services",
            "delete PAExec-a",
            "close PAExec-a",
            "delete paexec-b",
            "close paexec-b",
            "tree connect",
            "delete files",
            "tree disconnect",
        ]

    def test_cleanup_service_failure_closes_handle(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        # The close failure is logged so the original error is raised.
        calls = self._mock_cleanup(monkeypatch, client, fail=["delete PAExec-a", "close PAExec-a"])

        with pytest.raises(OSError, match="delete PAExec-a failure"):
            client.cleanup()
        assert calls[-1] == "close PAExec-a"

    def test_cleanup_close_failure_raised(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        calls = self._mock_cleanup(monkeypatch, client, fail=["close PAExec-a"])

        with pytest.raises(OSError, match="close PAExec-a failure"):
            client.cleanup()
        assert calls == ["enum services", "delete PAExec-a", "close PAExec-a"]

    def test_cleanup_file_failure_disconnects_tree(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        calls = self._mock_cleanup(monkeypatch, client, fail=["delete files", "tree disconnect"])

        with pytest.raises(OSError, match="delete files failure"):
            client.cleanup()
        assert calls[-3:] == ["tree connect", "delete files", "tree disconnect"]

    def test_context_manager(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        calls = self._mock_lifecycle(monkeypatch, client)

        with client as actual:
            assert actual is client
            assert calls == ["connect"]

        assert calls == ["connect", "disconnect"]

    def test_context_manager_disconnects_on_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        calls = self._mock_lifecycle(monkeypatch, client)

        with pytest.raises(ValueError, match="body failure"):
            with client:
                raise ValueError("body failure")

        assert calls == ["connect", "disconnect"]

    def test_context_manager_removes_created_service(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        calls = self._mock_lifecycle(monkeypatch, client)

        with pytest.raises(ValueError, match="body failure"):
            with client:
                client._service_created = True
                raise ValueError("body failure")

        assert calls == ["connect", "service_delete", "delete_file", "disconnect"]
        assert not client._service_created

    def test_context_manager_explicit_remove_service(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        calls = self._mock_lifecycle(monkeypatch, client)

        with client:
            client._service_created = True
            client.remove_service()

        assert calls == ["connect", "service_delete", "delete_file", "disconnect"]

    def test_context_manager_remove_service_failure(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        calls = self._mock_lifecycle(monkeypatch, client, fail="service_delete")

        with pytest.raises(ValueError, match="service_delete failure") as exc:
            with client:
                client._service_created = True
                raise RuntimeError("body failure")

        assert calls == ["connect", "service_delete", "disconnect"]
        assert isinstance(exc.value.__context__, RuntimeError)
        assert str(exc.value.__context__) == "body failure"

    def test_context_manager_connect_failure(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        calls = self._mock_lifecycle(monkeypatch, client, fail="connect")

        with pytest.raises(ValueError, match="connect failure"):
            with client:
                pytest.fail("with body should not run")  # pragma: no cover

        assert calls == ["connect", "disconnect"]

    def test_context_manager_connect_and_disconnect_failure(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        calls = self._mock_lifecycle(monkeypatch, client, fail="connect")
        disconnect = mock.MagicMock(side_effect=RuntimeError("disconnect failure"))
        monkeypatch.setattr(client, "disconnect", disconnect)

        with pytest.raises(ValueError, match="connect failure"):
            with client:
                pytest.fail("with body should not run")  # pragma: no cover

        assert calls == ["connect"]
        disconnect.assert_called_once_with()

    def test_disconnect_without_connect(self) -> None:
        client = Client("server", "username", "password")
        client.disconnect()
        client.disconnect()

    def test_disconnect_closes_connection_on_service_close_failure(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        monkeypatch.setattr(client._session.connection, "transport", mock.MagicMock())
        connection_disconnect = mock.MagicMock()
        monkeypatch.setattr(client._service, "close", mock.MagicMock(side_effect=ValueError("close failure")))
        monkeypatch.setattr(client._session.connection, "disconnect", connection_disconnect)

        with pytest.raises(ValueError, match="close failure"):
            client.disconnect()

        connection_disconnect.assert_called_once_with(close=False)

    def test_reconnect_uses_new_smb_objects(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def connection_connect(self: Connection, **_kwargs: object) -> None:
            self.transport = mock.MagicMock()

        monkeypatch.setattr(Connection, "connect", connection_connect)
        monkeypatch.setattr(Connection, "disconnect", mock.MagicMock())
        monkeypatch.setattr(Session, "connect", mock.MagicMock())
        scm_open = mock.MagicMock()
        monkeypatch.setattr(SCManager, "open", scm_open)
        monkeypatch.setattr(SCManager, "close", mock.MagicMock())
        monkeypatch.setattr(Service, "close", mock.MagicMock())

        client = Client("server", "username", "password", port=1234, encrypt=False)
        initial = (client._session.connection, client._session, client._scm, client._service)

        # The first connect uses the objects created in __init__.
        client.connect()
        assert (client._session.connection, client._session, client._scm, client._service) == initial

        client.disconnect()
        client.connect()

        assert client._session.connection is not initial[0]
        assert client._session is not initial[1]
        assert client._scm is not initial[2]
        assert client._service is not initial[3]
        assert scm_open.call_count == 2
        assert client._session.connection.server_name == "server"
        assert client._session.connection.port == 1234
        assert client._session.username == "username"
        assert client._session.password == "password"
        assert client._session.require_encryption is False
        assert client._scm.smb_session is client._session
        assert client._service.scm is client._scm
        assert client._service.name == client.service_name

    def test_connection_deprecated(self) -> None:
        client = Client("server", "username", "password")

        with pytest.warns(DeprecationWarning, match="Client.connection is deprecated") as record:
            actual = client.connection

        assert actual is client._session.connection
        assert record[0].filename == __file__

    def test_session_deprecated(self) -> None:
        client = Client("server", "username", "password")

        with pytest.warns(DeprecationWarning, match="Client.session is deprecated") as record:
            actual = client.session

        assert actual is client._session
        assert record[0].filename == __file__

    @pytest.mark.parametrize("name", ["connection", "session"])
    def test_connection_and_session_read_only(self, name: str) -> None:
        client = Client("server", "username", "password")

        with pytest.raises(AttributeError):
            setattr(client, name, None)

    def test_client_exported(self) -> None:
        import pypsexec

        assert pypsexec.Client is Client
        assert pypsexec.ProcessPriority is ProcessPriority

    def test_empty_blank_queue(self) -> None:
        client = Client("server", "username", "password")
        queue: Queue[bytes] = Queue()
        expected = b""
        actual = client._empty_queue(queue)
        assert actual == expected

    def test_empty_filled_queue(self) -> None:
        client = Client("server", "username", "password")
        queue: Queue[bytes] = Queue()
        queue.put(b"Hello")
        queue.put(b"\n")
        queue.put(b"World")
        expected = b"Hello\nWorld"
        actual = client._empty_queue(queue)
        assert actual == expected

    def test_proc_both_elevated_and_limited_error(self) -> None:
        client = Client("username", "password", "server")
        with pytest.raises(PypsexecException) as exc:
            client.run_executable("whoami", run_elevated=True, run_limited=True)
        assert str(exc.value) == "Both run_elevated and run_limited are set, only 1 of these can be true"

    def test_proc_stdin_and_async(self) -> None:
        client = Client("username", "password", "server")
        with pytest.raises(PypsexecException) as exc:
            client.run_executable("whoami", asynchronous=True, stdin=b"")  # pyright: ignore[reportArgumentType, reportCallIssue]
        assert str(exc.value) == "Cannot send stdin data on an interactive or asynchronous process"

    def test_proc_stdin_and_interactive(self) -> None:
        client = Client("username", "password", "server")
        with pytest.raises(PypsexecException) as exc:
            client.run_executable("whoami", interactive=True, stdin=b"")  # pyright: ignore[reportArgumentType, reportCallIssue]
        assert str(exc.value) == "Cannot send stdin data on an interactive or asynchronous process"

    @pytest.mark.parametrize("value", [b"bytes", "string", 1, object(), io.BytesIO])
    def test_proc_invalid_output_target(self, value: object) -> None:
        client = Client("server", "username", "password")
        with pytest.raises(TypeError, match="stdout must be CAPTURE, None, or an object with a write"):
            client.run_executable("whoami", stdout=value)  # pyright: ignore[reportArgumentType, reportCallIssue]

    def test_proc_invalid_stderr_target(self) -> None:
        client = Client("server", "username", "password")
        with pytest.raises(TypeError, match="stderr must be CAPTURE, None, or an object with a write"):
            client.run_executable("whoami", stderr=io.StringIO)  # pyright: ignore[reportArgumentType, reportCallIssue]

    def _mock_run(
        self,
        monkeypatch: pytest.MonkeyPatch,
        client: Client,
        stdout: c.Iterable[bytes] = (),
        stderr: c.Iterable[bytes] = (),
        rc: int = 0,
        result_msg_id: PAExecMsgId = PAExecMsgId.MSGID_OK,
        process_running: bool = False,
        trees: list[mock.MagicMock] | None = None,
        output_pipes: list[mock.MagicMock] | None = None,
    ) -> mock.MagicMock:
        """
        Mocks the SMB layer of run_executable, stdout/stderr are the chunks returned by each pipe.

        If process_running is set the output pipes are not closed by the remote end after the chunks, a read then
        blocks until it is cancelled like a pipe of a process that is still running. The IPC$ trees and output pipes
        created are added to trees and output_pipes if set.
        """
        end: list[bytes | SMBResponseException] = (
            [] if process_running else [_pipe_exception(NtStatus.STATUS_PIPE_BROKEN)]
        )
        pipes: dict[str, list[bytes | SMBResponseException]] = {
            client._stdout_pipe_name: list(stdout) + end,
            client._stderr_pipe_name: list(stderr) + end,
        }

        def open_output_pipe(_tree: object, name: str, *_args: object, **_kwargs: object) -> mock.MagicMock:
            responses = pipes[name]
            output_pipe = mock.MagicMock()

            def read(*_args: object, **_kwargs: object) -> tuple[str, c.Callable[[_CancellableRequest], bytes]]:
                response = responses.pop(0) if responses else None

                def read_resp(request: _CancellableRequest) -> bytes:
                    if response is None:
                        assert request.cancelled.wait(5), "pending read was not cancelled"
                        raise _pipe_exception(NtStatus.STATUS_CANCELLED)
                    if isinstance(response, BaseException):
                        raise response
                    return response

                return "msg", read_resp

            output_pipe.read.side_effect = read
            if output_pipes is not None:
                output_pipes.append(output_pipe)
            return output_pipe

        main_pipe = mock.MagicMock()
        main_pipe.read.side_effect = [
            PAExecMsg(msg_id=PAExecMsgId.MSGID_OK, unique_id=client._unique_id).pack(),
            PAExecMsg(
                msg_id=result_msg_id,
                unique_id=client._unique_id,
                buffer=PAExecReturnBuffer(return_code=rc).pack(),
            ).pack(),
        ]

        monkeypatch.setattr(client._service, "start", lambda: None)

        def open_main_pipe(*_args: object, **_kwargs: object) -> mock.MagicMock:
            return main_pipe

        def tree_connect(*_args: object, **_kwargs: object) -> mock.MagicMock:
            tree = mock.MagicMock()
            tree.session.connection.max_read_size = 8388608
            tree.session.connection.send.side_effect = _send_request
            if trees is not None:
                trees.append(tree)
            return tree

        monkeypatch.setattr("pypsexec.client.TreeConnect", tree_connect)
        monkeypatch.setattr("pypsexec.client.open_pipe", open_main_pipe)
        monkeypatch.setattr("pypsexec.client.InputPipe", mock.MagicMock())
        monkeypatch.setattr("pypsexec._pipe.open_pipe", open_output_pipe)
        return main_pipe

    @pytest.mark.parametrize("stdin", [None, b"input", io.BytesIO(b"input"), lambda: iter([b"input1", b"input2"])])
    def test_proc_stdin_closed_before_waiting_for_process(
        self,
        monkeypatch: pytest.MonkeyPatch,
        stdin: bytes | io.BytesIO | c.Callable[[], c.Iterable[bytes]] | None,
    ) -> None:
        client = Client("server", "username", "password")
        main_pipe = self._mock_run(monkeypatch, client)
        input_pipe = mock.MagicMock()
        monkeypatch.setattr("pypsexec.client.InputPipe", mock.MagicMock(return_value=input_pipe))

        manager = mock.MagicMock()
        manager.attach_mock(input_pipe.write, "stdin_write")
        manager.attach_mock(input_pipe.write_from, "stdin_write")
        manager.attach_mock(input_pipe.close, "stdin_close")
        manager.attach_mock(main_pipe.read, "main_read")

        actual = client.run_executable("whoami", stdin=stdin)
        assert actual == (b"", b"", 0)

        calls = [name for name, _args, _kwargs in manager.mock_calls]
        # The first main_read is the PAExec settings ack, the second waits for the process to exit.
        assert calls.count("stdin_close") == 1
        assert calls[-2:] == ["stdin_close", "main_read"]

    @pytest.mark.parametrize(
        ("stdin", "expected"),
        [
            (b"input", [b"input"]),
            (io.BytesIO(b"input"), [b"input"]),
            (lambda: iter([b"input1", b"input2"]), [b"input1", b"input2"]),
        ],
    )
    def test_proc_stdin_sent(
        self,
        monkeypatch: pytest.MonkeyPatch,
        stdin: bytes | io.BytesIO | c.Callable[[], c.Iterable[bytes]],
        expected: list[bytes],
    ) -> None:
        client = Client("server", "username", "password")
        self._mock_run(monkeypatch, client)
        written: list[bytes] = []
        input_pipe = mock.MagicMock()
        input_pipe.write.side_effect = written.append

        def write_from(reader: io.BytesIO) -> None:
            InputPipe.write_from(input_pipe, reader)

        input_pipe.write_from.side_effect = write_from
        monkeypatch.setattr("pypsexec.client.InputPipe", mock.MagicMock(return_value=input_pipe))
        input_pipe.connection.max_write_size = 1024

        client.run_executable("whoami", stdin=stdin)
        assert written == expected
        input_pipe.close.assert_called_once_with()

    @pytest.mark.parametrize("value", ["string", 1, object()])
    def test_proc_stdin_invalid(self, value: object) -> None:
        client = Client("server", "username", "password")
        with pytest.raises(TypeError, match="stdin must be None, bytes, an object with a read\\(size\\) method"):
            client.run_executable("whoami", stdin=value)  # pyright: ignore[reportArgumentType, reportCallIssue]

    def test_proc_stdin_closed_on_write_failure(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        self._mock_run(monkeypatch, client)
        input_pipe = mock.MagicMock()
        input_pipe.write.side_effect = _pipe_exception(NtStatus.STATUS_ACCESS_DENIED)
        monkeypatch.setattr("pypsexec.client.InputPipe", mock.MagicMock(return_value=input_pipe))

        with pytest.raises(SMBResponseException):
            client.run_executable("whoami", stdin=b"input")
        input_pipe.close.assert_called_once_with()

    def _failing_stdin(self) -> c.Iterator[bytes]:
        yield b"input"
        raise ValueError("stdin failure")

    def test_proc_failure_stops_output_readers(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        trees: list[mock.MagicMock] = []
        output_pipes: list[mock.MagicMock] = []
        main_pipe = self._mock_run(
            monkeypatch, client, stdout=[b"out"], process_running=True, trees=trees, output_pipes=output_pipes
        )
        stdout = io.BytesIO()

        with pytest.raises(ValueError, match="stdin failure"):
            client.run_executable("whoami", stdout=stdout, stdin=self._failing_stdin)

        # The process is still running, its output pipes are left open by the remote end so the readers are
        # cancelled rather than waited on, the result is never read.
        assert len(output_pipes) == 2
        for output_pipe in output_pipes:
            output_pipe.close.assert_called_once_with(get_attributes=False)
        assert not [t for t in threading.enumerate() if isinstance(t, OutputPipeReader)]
        assert main_pipe.read.call_count == 1
        main_pipe.close.assert_called_once_with()
        assert len(trees) == 1
        trees[0].disconnect.assert_called_once_with()
        assert stdout.getvalue() == b"out"

    def test_proc_result_read_failure_stops_output_readers(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        trees: list[mock.MagicMock] = []
        output_pipes: list[mock.MagicMock] = []
        main_pipe = self._mock_run(monkeypatch, client, process_running=True, trees=trees, output_pipes=output_pipes)
        main_pipe.read.side_effect = [
            PAExecMsg(msg_id=PAExecMsgId.MSGID_OK, unique_id=client._unique_id).pack(),
            KeyboardInterrupt(),
        ]

        with pytest.raises(KeyboardInterrupt):
            client.run_executable("whoami")

        for output_pipe in output_pipes:
            output_pipe.close.assert_called_once_with(get_attributes=False)
        assert not [t for t in threading.enumerate() if isinstance(t, OutputPipeReader)]
        main_pipe.close.assert_called_once_with()
        trees[0].disconnect.assert_called_once_with()

    def test_proc_settings_failure_closes_main_pipe(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        trees: list[mock.MagicMock] = []
        output_pipes: list[mock.MagicMock] = []
        main_pipe = self._mock_run(monkeypatch, client, trees=trees, output_pipes=output_pipes)
        main_pipe.read.side_effect = [
            PAExecMsg(msg_id=PAExecMsgId.MSGID_FAILED, unique_id=client._unique_id, buffer=b"").pack(),
        ]

        with pytest.raises(PAExecException):
            client.run_executable("whoami")

        assert output_pipes == []
        main_pipe.close.assert_called_once_with()
        trees[0].disconnect.assert_called_once_with()

    def test_proc_main_pipe_open_failure_disconnects_tree(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        trees: list[mock.MagicMock] = []
        self._mock_run(monkeypatch, client, trees=trees)

        def open_main_pipe(*_args: object, **_kwargs: object) -> mock.MagicMock:
            raise _pipe_exception(NtStatus.STATUS_ACCESS_DENIED)

        monkeypatch.setattr("pypsexec.client.open_pipe", open_main_pipe)

        with pytest.raises(SMBResponseException):
            client.run_executable("whoami")
        trees[0].disconnect.assert_called_once_with()

    def test_proc_cleanup_failure_keeps_original_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        trees: list[mock.MagicMock] = []
        main_pipe = self._mock_run(monkeypatch, client, process_running=True, trees=trees)
        main_pipe.close.side_effect = OSError("main pipe close failure")
        input_pipe = mock.MagicMock()
        input_pipe.close.side_effect = OSError("stdin close failure")
        monkeypatch.setattr("pypsexec.client.InputPipe", mock.MagicMock(return_value=input_pipe))
        tree_disconnect_failure = OSError("tree disconnect failure")

        def tree_connect(*_args: object, **_kwargs: object) -> mock.MagicMock:
            tree = mock.MagicMock()
            tree.session.connection.max_read_size = 8388608
            tree.session.connection.send.side_effect = _send_request
            tree.disconnect.side_effect = tree_disconnect_failure
            trees.append(tree)
            return tree

        monkeypatch.setattr("pypsexec.client.TreeConnect", tree_connect)

        with pytest.raises(ValueError, match="stdin failure"):
            client.run_executable("whoami", stdin=self._failing_stdin)

        input_pipe.close.assert_called_once_with()
        main_pipe.close.assert_called_once_with()
        trees[0].disconnect.assert_called_once_with()

    def test_proc_close_failure_raised_on_success(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        trees: list[mock.MagicMock] = []
        main_pipe = self._mock_run(monkeypatch, client, trees=trees)
        main_pipe.close.side_effect = OSError("main pipe close failure")

        with pytest.raises(OSError, match="main pipe close failure"):
            client.run_executable("whoami")
        trees[0].disconnect.assert_called_once_with()

    @pytest.mark.parametrize("value", [-2, -0.5])
    def test_proc_invalid_output_close_timeout(self, value: float) -> None:
        client = Client("server", "username", "password")
        with pytest.raises(ValueError, match="output_close_timeout must be -1 or 0 or greater"):
            client.run_executable("whoami", output_close_timeout=value)

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            (None, 5),
            (30, 30),
            (0, 0),
            (-1, None),
        ],
    )
    def test_proc_output_close_timeout(
        self,
        monkeypatch: pytest.MonkeyPatch,
        value: float | None,
        expected: float | None,
    ) -> None:
        client = Client("server", "username", "password")
        self._mock_run(monkeypatch, client, stdout=[b"out"])
        monkeypatch.setattr("pypsexec.client.time.monotonic", lambda: 100.0)
        timeouts: list[float | None] = []
        original_close = OutputPipeReader.close

        def close(reader: OutputPipeReader, cancel: bool = False, timeout: float | None = 5) -> None:
            timeouts.append(timeout)
            original_close(reader, cancel=cancel, timeout=timeout)

        monkeypatch.setattr(OutputPipeReader, "close", close)

        if value is None:
            actual = client.run_executable("whoami")
        else:
            actual = client.run_executable("whoami", output_close_timeout=value)
        assert actual == (b"out", b"", 0)
        assert timeouts == [expected, expected]

    def test_proc_output_close_timeout_shared(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        self._mock_run(monkeypatch, client)
        timeouts: list[float | None] = []
        now = [100.0]
        monkeypatch.setattr("pypsexec.client.time.monotonic", lambda: now[0])

        def close(_reader: OutputPipeReader, _cancel: bool = False, timeout: float | None = 5) -> None:
            timeouts.append(timeout)
            # stdout takes 3 seconds to close, stderr only gets what is left of the 5 seconds.
            now[0] += 3

        monkeypatch.setattr(OutputPipeReader, "close", close)

        client.run_executable("whoami", output_close_timeout=5)
        assert timeouts == [5, 2]

    def test_proc_capture_default(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        self._mock_run(monkeypatch, client, stdout=[b"out1", b"out2"], stderr=[b"err"], rc=5)

        actual = client.run_executable("whoami")
        assert actual == (b"out1out2", b"err", 5)

    def test_proc_capture_explicit(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        self._mock_run(monkeypatch, client, stdout=[b"out"], stderr=[b"err"])

        actual = client.run_executable("whoami", stdout=CAPTURE, stderr=CAPTURE)
        assert actual == (b"out", b"err", 0)

    def test_proc_discard_output(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        self._mock_run(monkeypatch, client, stdout=[b"out"], stderr=[b"err"])

        actual = client.run_executable("whoami", stdout=None, stderr=None)
        assert actual == (None, None, 0)

    def test_proc_output_writer(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        self._mock_run(monkeypatch, client, stdout=[b"out1", b"out2"], stderr=[b"err"])

        stdout = io.BytesIO()
        actual = client.run_executable("whoami", stdout=stdout)
        assert actual == (None, b"err", 0)
        assert stdout.getvalue() == b"out1out2"
        assert not stdout.closed

    def test_proc_output_shared_writer(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        self._mock_run(monkeypatch, client, stdout=[b"out1", b"out2"], stderr=[b"err1", b"err2"])

        output = io.BytesIO()
        actual = client.run_executable("whoami", stdout=output, stderr=output)
        assert actual == (None, None, 0)
        assert sorted([output.getvalue().count(b"out"), output.getvalue().count(b"err")]) == [2, 2]
        assert len(output.getvalue()) == 16

    def test_proc_output_writer_failure(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        main_pipe = self._mock_run(monkeypatch, client, stdout=[b"out1", b"out2"])

        stdout = mock.MagicMock()
        stdout.write.side_effect = OSError("disk full")
        with pytest.raises(OSError, match="disk full"):
            client.run_executable("whoami", stdout=stdout)

        # the process result was still read and the pipe cleaned up
        assert main_pipe.read.call_count == 2
        main_pipe.close.assert_called_once()

    def test_proc_legacy_output_pipe(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        self._mock_run(monkeypatch, client, stdout=[b"out1", b"out2"], stderr=[b"err"])

        class OutputPipeList(OutputPipe):
            def __init__(self, tree: TreeConnect, name: str) -> None:
                self.pipe_buffer: list[bytes] = []
                super().__init__(tree, name)

            def handle_output(self, output: bytes) -> None:
                self.pipe_buffer.append(output)

            def get_output(self) -> list[bytes]:
                return self.pipe_buffer

        with pytest.warns(
            DeprecationWarning, match="Passing a pipe.OutputPipe class to std(out|err) is deprecated"
        ) as w:
            actual = client.run_executable("whoami", stdout=OutputPipeList, stderr=OutputPipeBytes)

        assert len(w) == 2
        assert w[0].filename == __file__
        assert actual == ([b"out1", b"out2"], b"err", 0)

    def test_proc_async_ignores_output(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        self._mock_run(monkeypatch, client, rc=1234)

        actual = client.run_executable("whoami", asynchronous=True, stderr=None)
        assert actual == (None, None, 1234)

    def test_proc_async_ignores_deprecated_output_pipe(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        self._mock_run(monkeypatch, client, rc=1234)

        with pytest.warns(DeprecationWarning, match="Passing a pipe.OutputPipe class to stdout is deprecated"):
            actual = client.run_executable("whoami", asynchronous=True, stdout=OutputPipeBytes)
        assert actual == (None, None, 1234)

    @pytest.mark.parametrize("mode", ["asynchronous", "interactive"])
    @pytest.mark.parametrize("name", ["stdout", "stderr"])
    def test_proc_writer_and_no_output(self, mode: str, name: str) -> None:
        client = Client("server", "username", "password")
        kwargs: dict[str, t.Any] = {mode: True, name: io.BytesIO()}
        with pytest.raises(PypsexecException) as exc:
            client.run_executable("whoami", **kwargs)
        assert str(exc.value) == (
            f"Cannot write {name} to an object on an interactive or asynchronous process, the output is not available"
        )

    def test_delete_file_retries_cannot_delete(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        sleeps: list[float] = []
        monkeypatch.setattr("pypsexec.client.time.sleep", sleeps.append)
        delete_once = mock.Mock(side_effect=[_pipe_exception(NtStatus.STATUS_CANNOT_DELETE), None])
        monkeypatch.setattr(client, "_delete_file_once", delete_once)
        tree = mock.MagicMock()

        client._delete_file(tree, "PAExec.exe")

        assert sleeps == [0.2]
        assert delete_once.call_args_list == [mock.call(tree, "PAExec.exe")] * 2

    def test_delete_file_cannot_delete_timeout(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        now = iter([0.0, 5.0, 10.0])
        monkeypatch.setattr("pypsexec.client.time.monotonic", lambda: next(now))
        monkeypatch.setattr("pypsexec.client.time.sleep", mock.Mock())
        error = _pipe_exception(NtStatus.STATUS_CANNOT_DELETE)
        delete_once = mock.Mock(side_effect=error)
        monkeypatch.setattr(client, "_delete_file_once", delete_once)

        with pytest.raises(SMBResponseException) as exc:
            client._delete_file(mock.MagicMock(), "PAExec.exe", timeout=10)

        assert exc.value is error
        assert delete_once.call_count == 2

    def test_delete_file_other_error_not_retried(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        error = _pipe_exception(NtStatus.STATUS_ACCESS_DENIED)
        delete_once = mock.Mock(side_effect=error)
        monkeypatch.setattr(client, "_delete_file_once", delete_once)

        with pytest.raises(SMBResponseException) as exc:
            client._delete_file(mock.MagicMock(), "PAExec.exe")

        assert exc.value is error
        delete_once.assert_called_once()

    def test_delete_file_create_failure_receives_close(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = Client("server", "username", "password")
        client._session = mock.MagicMock()
        client._session.connection.send_compound.return_value = ("create-req", "close-req")
        error = _pipe_exception(NtStatus.STATUS_CANNOT_DELETE)
        create_recv = mock.Mock(side_effect=error)
        close_recv = mock.Mock(side_effect=_pipe_exception(NtStatus.STATUS_CANNOT_DELETE))
        file_open = mock.MagicMock()
        file_open.create.return_value = ("create-msg", create_recv)
        file_open.close.return_value = ("close-msg", close_recv)
        monkeypatch.setattr("pypsexec.client.Open", mock.Mock(return_value=file_open))

        with pytest.raises(SMBResponseException) as exc:
            client._delete_file_once(mock.MagicMock(), "PAExec.exe")

        assert exc.value is error
        create_recv.assert_called_once_with("create-req")
        close_recv.assert_called_once_with("close-req")


# these are the functional, they only run in the presence of env vars
class TestClientFunctional:
    @pytest.fixture(scope="class")
    @classmethod
    def client(cls) -> c.Iterator[Client]:
        server = os.environ.get("PYPSEXEC_SERVER", None)
        username = os.environ.get("PYPSEXEC_USERNAME", None)
        password = os.environ.get("PYPSEXEC_PASSWORD", None)

        if server:
            client = Client(server, username=username, password=password)
            client.connect()
            try:
                client.create_service()
                yield client
            finally:
                client.disconnect()
        else:
            pytest.skip(
                "PYPSEXEC_SERVER, PYPSEXEC_USERNAME, PYPSEXEC_PASSWORD environment variables were not set. "
                + "Integration tests will be skipped"
            )

    def test_create_service_that_already_exists(self, client: Client) -> None:
        actual = client.run_executable("whoami.exe")
        assert actual[0]
        assert actual[1] == b""
        assert actual[2] == 0

    def test_proc_with_executable(self, client: Client) -> None:
        actual = client.run_executable("whoami.exe")
        assert actual[0]
        assert actual[1] == b""
        assert actual[2] == 0

    def test_proc_with_args(self, client: Client) -> None:
        actual = client.run_executable("cmd.exe", arguments="/c echo hello world")
        assert actual[0] == b"hello world\r\n"
        assert actual[1] == b""
        assert actual[2] == 0

    def test_proc_long_running(self, client: Client) -> None:
        arguments = "Write-Host first; Start-Sleep -Seconds 15; Write-Host second"
        actual = client.run_executable("powershell.exe", arguments=arguments)
        assert actual[0] == b"first\nsecond\n"
        assert actual[1] == b""
        assert actual[2] == 0

    def test_proc_with_stderr(self, client: Client) -> None:
        arguments = "/c echo first && echo second 1>&2 && echo third"
        actual = client.run_executable("cmd.exe", arguments=arguments)
        assert actual[0] == b"first \r\nthird\r\n"
        assert actual[1] == b"second  \r\n"
        assert actual[2] == 0

    def test_proc_custom_stdout_stderr(self, client: Client) -> None:
        class OutputPipeList(OutputPipe):
            def __init__(self, tree: TreeConnect, name: str) -> None:
                self.pipe_buffer: list[bytes] = []
                super().__init__(tree, name)

            def handle_output(self, output: bytes) -> None:
                self.pipe_buffer.append(output)

            def get_output(self) -> list[bytes]:
                return self.pipe_buffer

        arguments = "/c echo first && echo second 1>&2 && echo third"
        with pytest.warns(DeprecationWarning, match="Passing a pipe.OutputPipe class"):
            actual = client.run_executable("cmd.exe", arguments=arguments, stdout=OutputPipeList, stderr=OutputPipeList)
        assert actual[0] == [b"first \r\n", b"third\r\n"]
        assert actual[1] == [b"second  \r\n"]
        assert actual[2] == 0

    def test_proc_stdout_stderr_writer(self, client: Client) -> None:
        stdout = io.BytesIO()
        stderr = io.BytesIO()
        arguments = "/c echo first && echo second 1>&2 && echo third"
        actual = client.run_executable("cmd.exe", arguments=arguments, stdout=stdout, stderr=stderr)
        assert actual == (None, None, 0)
        assert stdout.getvalue() == b"first \r\nthird\r\n"
        assert stderr.getvalue() == b"second  \r\n"

    def test_proc_discard_output(self, client: Client) -> None:
        arguments = "/c echo first && echo second 1>&2"
        actual = client.run_executable("cmd.exe", arguments=arguments, stdout=None, stderr=None)
        assert actual == (None, None, 0)

    def test_proc_with_exit_code(self, client: Client) -> None:
        actual = client.run_executable("cmd.exe", arguments="/c exit 10")
        assert actual[0] == b""
        assert actual[1] == b""
        assert actual[2] == 10

    def test_proc_limit_processor(self, client: Client) -> None:
        actual = client.run_executable("powershell.exe", arguments="Write-Host hello", processors=[1])
        assert actual[0] == b"hello\n"
        assert actual[1] == b""
        assert actual[2] == 0

    def test_proc_dont_load_profile(self, client: Client) -> None:
        actual = client.run_executable("powershell.exe", arguments="Write-Host done", load_profile=False)
        assert actual[0] == b"done\n"
        assert actual[1] == b""
        assert actual[2] == 0

    def test_proc_interactive(self, client: Client) -> None:
        actual = client.run_executable("powershell.exe", arguments="Write-Host done", interactive=True)
        assert actual[0] is None
        assert actual[1] is None
        assert actual[2] == 0

    def test_proc_run_as_system(self, client: Client) -> None:
        actual = client.run_executable("whoami.exe", use_system_account=True)
        assert actual[0] == b"nt authority\\system\r\n"
        assert actual[1] == b""
        assert actual[2] == 0

    def test_run_specific_user(self, client: Client) -> None:
        username = os.environ["PYPSEXEC_ALT_USERNAME"]
        password = os.environ["PYPSEXEC_ALT_PASSWORD"]
        actual = client.run_executable("whoami.exe", arguments="/groups", username=username, password=password)
        # TODO: This requires admin approval mode to be on (UAC), be more flexible in the future.
        assert b"Medium Mandatory Level" in actual[0]
        assert actual[1] == b""
        assert actual[2] == 0

    def test_run_invalid_user(self, client: Client) -> None:
        with pytest.raises(PAExecException) as exc:
            client.run_executable("whoami.exe", username="fakeuser", password="fakepassword")
        assert (
            str(exc.value)
            == "Received exception from remote PAExec service: Error logging in as fakeuser. "
            + "The user name or password is incorrect. [Err=0x52E, 1326]\r\n"
        )

    def test_proc_run_elevated(self, client: Client) -> None:
        username = os.environ["PYPSEXEC_ALT_USERNAME"]
        password = os.environ["PYPSEXEC_ALT_PASSWORD"]
        actual = client.run_executable(
            "whoami.exe", arguments="/groups", username=username, password=password, run_elevated=True
        )
        assert b"High Mandatory Level" in actual[0]
        assert actual[1] == b""
        assert actual[2] == 0

    def test_proc_run_limited(self, client: Client) -> None:
        username = os.environ["PYPSEXEC_ALT_USERNAME"]
        password = os.environ["PYPSEXEC_ALT_PASSWORD"]
        actual = client.run_executable(
            "whoami.exe", arguments="/groups", username=username, password=password, run_limited=True
        )
        # TODO: This requires admin approval mode to be on (UAC), be more flexible in the future.
        assert b"Medium Mandatory Level" in actual[0]
        assert actual[1] == b""
        assert actual[2] == 0

    def test_proc_with_working_dir(self, client: Client) -> None:
        actual = client.run_executable("cmd.exe", arguments="/c cd", working_dir="C:\\Windows")
        assert actual[0] == b"C:\\Windows\r\n"
        assert actual[1] == b""
        assert actual[2] == 0

    def test_proc_with_higher_priority(self, client: Client) -> None:
        actual = client.run_executable(
            "powershell.exe", arguments="Write-Host hi", priority=ProcessPriority.HIGH_PRIORITY_CLASS
        )
        assert actual[0] == b"hi\n"
        assert actual[1] == b""
        assert actual[2] == 0

    def test_proc_with_timeout(self, client: Client) -> None:
        start_time = time.time()
        actual = client.run_executable("powershell.exe", arguments="Start-Sleep -Seconds 20", timeout_seconds=5)
        actual_time = time.time() - start_time
        # give it some leeway due to starting the service and sending the input
        assert int(actual_time) < 10
        assert actual[0] == b""
        assert actual[1] == b""
        assert actual[2] == 4294967286  # -10 PAExec error (timeout expired)

    def test_proc_with_stdin(self, client: Client) -> None:
        actual = client.run_executable("powershell.exe", arguments="-", stdin=b"Write-Host input\r\nexit 0\r\n")
        assert actual[0] == b"input\n"
        assert actual[1] == b""
        assert actual[2] == 0

    def test_proc_with_stdin_generator(self, client: Client) -> None:
        def stdin_generator():
            yield b"Write-Host input1\r\n"
            yield b"Write-Host input2\r\n"
            yield b"exit 0\r\n"

        actual = client.run_executable("powershell.exe", arguments="-", stdin=stdin_generator)
        assert actual[0] == b"input1\ninput2\n"
        assert actual[1] == b""
        assert actual[2] == 0

    def test_proc_with_stdin_reader(self, client: Client) -> None:
        stdin = io.BytesIO(b"Write-Host input1\r\nWrite-Host input2\r\nexit 0\r\n")
        actual = client.run_executable("powershell.exe", arguments="-", stdin=stdin)
        assert actual[0] == b"input1\ninput2\n"
        assert actual[1] == b""
        assert actual[2] == 0
        assert not stdin.closed

    def test_proc_reading_stdin_without_input(self, client: Client) -> None:
        # Would block until the timeout if stdin was not closed, the timeout is so the test fails instead of hanging.
        actual = client.run_executable(
            "powershell.exe",
            arguments='-Command "@($input).Count"',
            timeout_seconds=30,
        )
        assert actual[0] == b"0\r\n"
        assert actual[1] == b""
        assert actual[2] == 0

    def test_proc_reading_stdin_after_input(self, client: Client) -> None:
        actual = client.run_executable(
            "powershell.exe",
            arguments="-Command \"$input | ForEach-Object { 'got ' + $_ }\"",
            stdin=b"line1\r\nline2\r\n",
            timeout_seconds=30,
        )
        assert actual[0] == b"got line1\r\ngot line2\r\n"
        assert actual[1] == b""
        assert actual[2] == 0

    def test_proc_large_stdin_read_after_close(self, client: Client) -> None:
        # More than the named pipe buffer, data still buffered when our end is closed must still reach the process.
        data = b"a" * 1023 + b"\n"
        actual = client.run_executable(
            "cmd.exe",
            arguments='/c find /c /v ""',
            stdin=data * 4096,
            timeout_seconds=60,
        )
        assert actual[0] == b"4096\r\n"
        assert actual[2] == 0

    def test_proc_with_async(self, client: Client) -> None:
        start_time = time.time()
        actual = client.run_executable("powershell.exe", arguments="Start-Sleep -Seconds 10", asynchronous=True)
        actual_time = time.time() - start_time
        assert int(actual_time) < 5
        assert actual[0] is None
        assert actual[1] is None
        # this is the pid of the async process so don't know in advance so just
        # make sure it isn't 0
        assert actual[2] != 0

    @pytest.mark.parametrize("wow, expected", [(None, 8), (False, 8), (True, 4)])
    def test_process_architecture(self, wow: bool | None, expected: int, client: Client) -> None:
        if wow is None:
            actual = client.run_executable("powershell.exe", arguments="[System.IntPtr]::Size")
        else:
            actual = client.run_executable("powershell.exe", arguments="[System.IntPtr]::Size", wow64=wow)

        assert int(actual[0].rstrip(b"\r\n")) == expected

    def test_consecutive_clients(self, client: Client) -> None:
        # Each client gets a new random id so a following client doesn't try
        # to reuse a service name that Windows may still be deleting.
        for expected_output in (b"first", b"second"):
            new_client = Client(
                client.server,
                username=os.environ.get("PYPSEXEC_USERNAME", None),
                password=os.environ.get("PYPSEXEC_PASSWORD", None),
            )
            with new_client as active:
                active.create_service()
                actual = active.run_executable(
                    "powershell.exe",
                    arguments="-",
                    stdin=b"Write-Host " + expected_output + b"\r\n[Console]::Error.WriteLine('error')\r\nexit 7\r\n",
                )
                assert actual[0].strip() == expected_output
                assert actual[1].strip() == b"error"
                assert actual[2] == 7

    def test_context_manager_lifecycle(self, client: Client) -> None:
        new_client = self._get_new_generic_client(client, service_id="context-1")

        with new_client as active:
            active.create_service()
            actual = active.run_executable("whoami.exe")
            assert actual[0]
            assert actual[2] == 0

            services, files = self._get_paexec_names(client)
            assert new_client.service_name in services
            assert new_client._exe_file in files

        services, files = self._get_paexec_names(client)
        assert new_client.service_name not in services
        assert new_client._exe_file not in files

    def test_context_manager_lifecycle_with_exception(self, client: Client) -> None:
        new_client = self._get_new_generic_client(client, service_id="context-2")

        with pytest.raises(ValueError, match="body failure"):
            with new_client as active:
                active.create_service()

                services, files = self._get_paexec_names(client)
                assert new_client.service_name in services
                assert new_client._exe_file in files

                raise ValueError("body failure")

        services, files = self._get_paexec_names(client)
        assert new_client.service_name not in services
        assert new_client._exe_file not in files

    def test_reconnect(self, client: Client) -> None:
        new_client = self._get_new_generic_client(client)
        new_client.connect()
        try:
            new_client.create_service()
            new_client.remove_service()
        finally:
            new_client.disconnect()

        new_client.connect()
        try:
            new_client.create_service()
            try:
                actual = new_client.run_executable("whoami.exe")
                assert actual[2] == 0
            finally:
                new_client.remove_service()
        finally:
            new_client.disconnect()

    def test_cleanup_with_older_processes(self, client: Client) -> None:
        # create a new service with a different service id
        new_client = self._get_new_generic_client(client)
        new_client.connect()
        new_client.create_service()

        # ensure a single call to remove_service deletes the service and files
        new_client.remove_service()
        new_client.disconnect()

        client, services, files = self._get_paexec_files_and_services(client)
        assert len(services) >= 1
        assert len(files) >= 1

        # now create a client but don't cleanup afterwards
        new_client = self._get_new_generic_client(client)
        new_client.connect()
        new_client.create_service()
        new_client.disconnect()

        client, services, files = self._get_paexec_files_and_services(client)
        assert len(services) >= 2
        assert len(files) >= 2

        client.cleanup()

        client, services, files = self._get_paexec_files_and_services(client)
        assert len(services) == 0
        assert len(files) == 0

        # make sure it works on multiple runs
        client.cleanup()

        client, services, files = self._get_paexec_files_and_services(client)
        assert len(services) == 0
        assert len(files) == 0

    def _get_paexec_files_and_services(self, client: Client) -> tuple[Client, list[str], list[t.Any]]:
        server = os.environ["PYPSEXEC_SERVER"]
        username = os.environ.get("PYPSEXEC_USERNAME", None)
        password = os.environ.get("PYPSEXEC_PASSWORD", None)
        paexec_services: list[str] = []

        # need to close and reopen the connection to ensure deletes are
        # processed
        client.disconnect()
        client = Client(server, username=username, password=password)
        client.connect()
        services = client._scm.enum_services(ServiceType.SERVICE_WIN32_OWN_PROCESS, EnumServiceState.SERVICE_STATE_ALL)
        for service in services:
            if service["service_name"].lower().startswith("paexec"):
                paexec_services.append(service["service_name"])

        smb_tree = TreeConnect(client._session, r"\\%s\ADMIN$" % client.server)
        smb_tree.connect()

        share = Open(smb_tree, "")
        share.create(
            ImpersonationLevel.Impersonation,
            DirectoryAccessMask.FILE_READ_ATTRIBUTES
            | DirectoryAccessMask.SYNCHRONIZE
            | DirectoryAccessMask.FILE_LIST_DIRECTORY,
            FileAttributes.FILE_ATTRIBUTE_DIRECTORY,
            ShareAccess.FILE_SHARE_READ | ShareAccess.FILE_SHARE_WRITE | ShareAccess.FILE_SHARE_DELETE,
            CreateDisposition.FILE_OPEN,
            CreateOptions.FILE_DIRECTORY_FILE,
        )
        try:
            paexec_files = t.cast(
                list[t.Any], share.query_directory("PAExec-*.exe", FileInformationClass.FILE_NAMES_INFORMATION)
            )
        except SMBResponseException as exc:
            if exc.status != NtStatus.STATUS_NO_SUCH_FILE:
                raise exc
            paexec_files = []

        return client, paexec_services, paexec_files

    def _get_paexec_names(self, client: Client) -> tuple[list[str], list[str]]:
        # Uses a separate client as _get_paexec_files_and_services disconnects
        # the client passed in, the shared fixture client must stay connected.
        check_client = self._get_new_generic_client(client, service_id="check")
        check_client, services, files = self._get_paexec_files_and_services(check_client)
        check_client.disconnect()

        file_names = [f["file_name"].get_value().decode("utf-16-le") for f in files]
        return services, file_names

    def _get_new_generic_client(self, client: Client, service_id: str = "other-host") -> Client:
        username = os.environ.get("PYPSEXEC_USERNAME", None)
        password = os.environ.get("PYPSEXEC_PASSWORD", None)
        return Client(client.server, username, password, service_id=service_id)


def test_run_executable_overloads_have_all_params() -> None:
    # basedpyright checks the overload types against run_executable but not that an overload has every parameter.
    expected = list(inspect.signature(Client.run_executable).parameters)
    overloads = t.get_overloads(Client.run_executable)
    assert len(overloads) == 8
    for overload in overloads:
        assert list(inspect.signature(overload).parameters) == expected


def typecheck_run_executable_overloads(client: Client, flag: bool) -> None:
    """Not run, basedpyright checks the run_executable overloads return the expected types."""
    t.assert_type(client.run_executable("whoami"), tuple[bytes, bytes, int])
    t.assert_type(client.run_executable("whoami", "/all", wow64=True), tuple[bytes, bytes, int])
    t.assert_type(client.run_executable("whoami", stdout=None), tuple[None, bytes, int])
    t.assert_type(client.run_executable("whoami", stderr=io.BytesIO()), tuple[bytes, None, int])
    t.assert_type(client.run_executable("whoami", stdout=None, stderr=None), tuple[None, None, int])
    t.assert_type(client.run_executable("whoami", asynchronous=True), tuple[None, None, int])
    t.assert_type(client.run_executable("whoami", interactive=True, stdout=None), tuple[None, None, int])
    t.assert_type(client.run_executable("whoami", asynchronous=flag), tuple[bytes | None, bytes | None, int])
    t.assert_type(client.run_executable("whoami", stdout=OutputPipeBytes), tuple[bytes | None, bytes | None, int])
    t.assert_type(client.run_executable("whoami", asynchronous=True, stdout=OutputPipeBytes), tuple[None, None, int])

    # No output is written and stdin cannot be sent for a process that is, or may be, asynchronous or interactive.
    # The ignores are required, basedpyright reports any that are not needed.
    writer = io.BytesIO()
    client.run_executable("whoami", asynchronous=True, stdout=writer)  # pyright: ignore[reportArgumentType, reportCallIssue]
    client.run_executable("whoami", interactive=True, stderr=writer)  # pyright: ignore[reportArgumentType, reportCallIssue]
    client.run_executable("whoami", asynchronous=True, stdin=b"")  # pyright: ignore[reportArgumentType, reportCallIssue]
    client.run_executable("whoami", asynchronous=flag, stdout=writer)  # pyright: ignore[reportArgumentType, reportCallIssue]
    client.run_executable("whoami", interactive=flag, stdin=b"")  # pyright: ignore[reportArgumentType, reportCallIssue]
    t.assert_type(client.run_executable("whoami", asynchronous=False, stdout=writer), tuple[None, bytes, int])
    t.assert_type(client.run_executable("whoami", None, None, False, stdin=b""), tuple[bytes | None, bytes | None, int])
