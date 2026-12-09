# Copyright: (c) 2019, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

import io
import os
import time
import uuid
from queue import Queue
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
from pypsexec._scmr import (
    EnumServiceState,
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


def _pipe_exception(status):
    header = SMB2HeaderResponse()
    header["status"] = status
    return SMBResponseException(header)


class TestClient:
    def test_client_loads(self):
        # a very basic test that ensure the file still loads
        client = Client("server", "username", "password")
        assert client.server == "server"
        assert client.port == 445
        assert isinstance(client.pid, int)
        assert isinstance(client.current_host, str)

    def test_default_service_id(self):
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
    def test_custom_service_id(self, service_id):
        client = Client("server", service_id=service_id)
        assert client.service_id == service_id
        assert client.service_name == f"PAExec-{service_id}"
        assert client._exe_file == f"PAExec-{service_id}.exe"
        assert client._stdout_pipe_name == f"PaExecOutPAExec-{service_id}{client.pid}"

    @pytest.mark.parametrize("service_id", ["", "x" * 129, "has space", "back\\slash", "fwd/slash", "colon:", "star*"])
    def test_invalid_service_id(self, service_id):
        with pytest.raises(ValueError, match="service_id must only contain"):
            Client("server", service_id=service_id)

    def test_port_override(self):
        client = Client("server", "username", "password", port=123)
        assert client.server == "server"
        assert client.port == 123
        assert isinstance(client.pid, int)
        assert isinstance(client.current_host, str)

    def _mock_lifecycle(self, monkeypatch, client, fail=None):
        calls = []

        def record(name):
            def func(*args, **kwargs):
                calls.append(name)
                if name == fail:
                    raise ValueError(f"{name} failure")

            return func

        monkeypatch.setattr(client, "connect", record("connect"))
        monkeypatch.setattr(client, "disconnect", record("disconnect"))
        monkeypatch.setattr(client._service, "delete", record("service_delete"))
        monkeypatch.setattr(client, "_delete_file", record("delete_file"))
        monkeypatch.setattr("pypsexec.client.TreeConnect", lambda *args, **kwargs: mock.MagicMock())
        return calls

    def test_context_manager(self, monkeypatch):
        client = Client("server", "username", "password")
        calls = self._mock_lifecycle(monkeypatch, client)

        with client as actual:
            assert actual is client
            assert calls == ["connect"]

        assert calls == ["connect", "disconnect"]

    def test_context_manager_disconnects_on_error(self, monkeypatch):
        client = Client("server", "username", "password")
        calls = self._mock_lifecycle(monkeypatch, client)

        with pytest.raises(ValueError, match="body failure"):
            with client:
                raise ValueError("body failure")

        assert calls == ["connect", "disconnect"]

    def test_context_manager_removes_created_service(self, monkeypatch):
        client = Client("server", "username", "password")
        calls = self._mock_lifecycle(monkeypatch, client)

        with pytest.raises(ValueError, match="body failure"):
            with client:
                client._service_created = True
                raise ValueError("body failure")

        assert calls == ["connect", "service_delete", "delete_file", "disconnect"]
        assert not client._service_created

    def test_context_manager_explicit_remove_service(self, monkeypatch):
        client = Client("server", "username", "password")
        calls = self._mock_lifecycle(monkeypatch, client)

        with client:
            client._service_created = True
            client.remove_service()

        assert calls == ["connect", "service_delete", "delete_file", "disconnect"]

    def test_context_manager_remove_service_failure(self, monkeypatch):
        client = Client("server", "username", "password")
        calls = self._mock_lifecycle(monkeypatch, client, fail="service_delete")

        with pytest.raises(ValueError, match="service_delete failure") as exc:
            with client:
                client._service_created = True
                raise RuntimeError("body failure")

        assert calls == ["connect", "service_delete", "disconnect"]
        assert isinstance(exc.value.__context__, RuntimeError)
        assert str(exc.value.__context__) == "body failure"

    def test_context_manager_connect_failure(self, monkeypatch):
        client = Client("server", "username", "password")
        calls = self._mock_lifecycle(monkeypatch, client, fail="connect")

        with pytest.raises(ValueError, match="connect failure"):
            with client:
                pytest.fail("with body should not run")  # pragma: no cover

        assert calls == ["connect", "disconnect"]

    def test_context_manager_connect_and_disconnect_failure(self, monkeypatch):
        client = Client("server", "username", "password")
        calls = self._mock_lifecycle(monkeypatch, client, fail="connect")
        monkeypatch.setattr(client, "disconnect", mock.MagicMock(side_effect=RuntimeError("disconnect failure")))

        with pytest.raises(ValueError, match="connect failure"):
            with client:
                pytest.fail("with body should not run")  # pragma: no cover

        assert calls == ["connect"]
        client.disconnect.assert_called_once_with()

    def test_disconnect_without_connect(self):
        client = Client("server", "username", "password")
        client.disconnect()
        client.disconnect()

    def test_disconnect_closes_connection_on_service_close_failure(self, monkeypatch):
        client = Client("server", "username", "password")
        monkeypatch.setattr(client.connection, "transport", mock.MagicMock())
        connection_disconnect = mock.MagicMock()
        monkeypatch.setattr(client._service, "close", mock.MagicMock(side_effect=ValueError("close failure")))
        monkeypatch.setattr(client.connection, "disconnect", connection_disconnect)

        with pytest.raises(ValueError, match="close failure"):
            client.disconnect()

        connection_disconnect.assert_called_once_with(close=False)

    def test_client_exported(self):
        import pypsexec

        assert pypsexec.Client is Client
        assert pypsexec.ProcessPriority is ProcessPriority

    def test_empty_blank_queue(self):
        client = Client("server", "username", "password")
        queue = Queue()
        expected = b""
        actual = client._empty_queue(queue)
        assert actual == expected

    def test_empty_filled_queue(self):
        client = Client("server", "username", "password")
        queue = Queue()
        queue.put(b"Hello")
        queue.put(b"\n")
        queue.put(b"World")
        expected = b"Hello\nWorld"
        actual = client._empty_queue(queue)
        assert actual == expected

    def test_proc_both_elevated_and_limited_error(self):
        client = Client("username", "password", "server")
        with pytest.raises(PypsexecException) as exc:
            client.run_executable("whoami", run_elevated=True, run_limited=True)
        assert str(exc.value) == "Both run_elevated and run_limited are set, only 1 of these can be true"

    def test_proc_stdin_and_async(self):
        client = Client("username", "password", "server")
        with pytest.raises(PypsexecException) as exc:
            client.run_executable("whoami", asynchronous=True, stdin=b"")
        assert str(exc.value) == "Cannot send stdin data on an interactive or asynchronous process"

    def test_proc_stdin_and_interactive(self):
        client = Client("username", "password", "server")
        with pytest.raises(PypsexecException) as exc:
            client.run_executable("whoami", interactive=True, stdin=b"")
        assert str(exc.value) == "Cannot send stdin data on an interactive or asynchronous process"

    @pytest.mark.parametrize("value", [b"bytes", "string", 1, object(), io.BytesIO])
    def test_proc_invalid_output_target(self, value):
        client = Client("server", "username", "password")
        with pytest.raises(TypeError, match="stdout must be CAPTURE, None, or an object with a write"):
            client.run_executable("whoami", stdout=value)

    def test_proc_invalid_stderr_target(self):
        client = Client("server", "username", "password")
        with pytest.raises(TypeError, match="stderr must be CAPTURE, None, or an object with a write"):
            client.run_executable("whoami", stderr=io.StringIO)

    def _mock_run(self, monkeypatch, client, stdout=(), stderr=(), rc=0, result_msg_id=PAExecMsgId.MSGID_OK):
        """Mocks the SMB layer of run_executable, stdout/stderr are the chunks returned by each pipe."""
        pipes = {
            client._stdout_pipe_name: list(stdout) + [_pipe_exception(NtStatus.STATUS_PIPE_BROKEN)],
            client._stderr_pipe_name: list(stderr) + [_pipe_exception(NtStatus.STATUS_PIPE_BROKEN)],
        }

        def open_output_pipe(tree, name, access_mask, fsctl_wait=False):
            responses = pipes[name]
            output_pipe = mock.MagicMock()

            def read(offset, length, send=True):
                response = responses.pop(0)

                def read_resp(request):
                    if isinstance(response, BaseException):
                        raise response
                    return response

                return "msg", read_resp

            output_pipe.read.side_effect = read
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
        monkeypatch.setattr("pypsexec.client.TreeConnect", lambda *args, **kwargs: mock.MagicMock())
        monkeypatch.setattr("pypsexec.client.open_pipe", lambda *args, **kwargs: main_pipe)
        monkeypatch.setattr("pypsexec.client.InputPipe", mock.MagicMock())
        monkeypatch.setattr("pypsexec._pipe.open_pipe", open_output_pipe)
        return main_pipe

    def test_proc_capture_default(self, monkeypatch):
        client = Client("server", "username", "password")
        self._mock_run(monkeypatch, client, stdout=[b"out1", b"out2"], stderr=[b"err"], rc=5)

        actual = client.run_executable("whoami")
        assert actual == (b"out1out2", b"err", 5)

    def test_proc_capture_explicit(self, monkeypatch):
        client = Client("server", "username", "password")
        self._mock_run(monkeypatch, client, stdout=[b"out"], stderr=[b"err"])

        actual = client.run_executable("whoami", stdout=CAPTURE, stderr=CAPTURE)
        assert actual == (b"out", b"err", 0)

    def test_proc_discard_output(self, monkeypatch):
        client = Client("server", "username", "password")
        self._mock_run(monkeypatch, client, stdout=[b"out"], stderr=[b"err"])

        actual = client.run_executable("whoami", stdout=None, stderr=None)
        assert actual == (None, None, 0)

    def test_proc_output_writer(self, monkeypatch):
        client = Client("server", "username", "password")
        self._mock_run(monkeypatch, client, stdout=[b"out1", b"out2"], stderr=[b"err"])

        stdout = io.BytesIO()
        actual = client.run_executable("whoami", stdout=stdout)
        assert actual == (None, b"err", 0)
        assert stdout.getvalue() == b"out1out2"
        assert not stdout.closed

    def test_proc_output_shared_writer(self, monkeypatch):
        client = Client("server", "username", "password")
        self._mock_run(monkeypatch, client, stdout=[b"out1", b"out2"], stderr=[b"err1", b"err2"])

        output = io.BytesIO()
        actual = client.run_executable("whoami", stdout=output, stderr=output)
        assert actual == (None, None, 0)
        assert sorted([output.getvalue().count(b"out"), output.getvalue().count(b"err")]) == [2, 2]
        assert len(output.getvalue()) == 16

    def test_proc_output_writer_failure(self, monkeypatch):
        client = Client("server", "username", "password")
        main_pipe = self._mock_run(monkeypatch, client, stdout=[b"out1", b"out2"])

        stdout = mock.MagicMock()
        stdout.write.side_effect = OSError("disk full")
        with pytest.raises(OSError, match="disk full"):
            client.run_executable("whoami", stdout=stdout)

        # the process result was still read and the pipe cleaned up
        assert main_pipe.read.call_count == 2
        main_pipe.close.assert_called_once()

    def test_proc_legacy_output_pipe(self, monkeypatch):
        client = Client("server", "username", "password")
        self._mock_run(monkeypatch, client, stdout=[b"out1", b"out2"], stderr=[b"err"])

        class OutputPipeList(OutputPipe):
            def __init__(self, tree, name):
                self.pipe_buffer = []
                super().__init__(tree, name)

            def handle_output(self, output):
                self.pipe_buffer.append(output)

            def get_output(self):
                return self.pipe_buffer

        with pytest.warns(
            DeprecationWarning, match="Passing a pipe.OutputPipe class to std(out|err) is deprecated"
        ) as w:
            actual = client.run_executable("whoami", stdout=OutputPipeList, stderr=OutputPipeBytes)

        assert len(w) == 2
        assert w[0].filename == __file__
        assert actual == ([b"out1", b"out2"], b"err", 0)

    def test_proc_async_ignores_output(self, monkeypatch):
        client = Client("server", "username", "password")
        self._mock_run(monkeypatch, client, rc=1234)

        stdout = io.BytesIO()
        actual = client.run_executable("whoami", asynchronous=True, stdout=stdout, stderr=None)
        assert actual == (None, None, 1234)
        assert stdout.getvalue() == b""


# these are the functional, they only run in the presence of env vars
class TestClientFunctional:
    @pytest.fixture(scope="class")
    @classmethod
    def client(cls):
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
                "PYPSEXEC_SERVER, PYPSEXEC_USERNAME, PYPSEXEC_PASSWORD"
                " environment variables were not set. Integration "
                "tests will be skipped"
            )

    def test_create_service_that_already_exists(self, client):
        actual = client.run_executable("whoami.exe")
        assert len(actual[0]) > 0
        assert actual[1] == b""
        assert actual[2] == 0
        time.sleep(1)

    def test_proc_with_executable(self, client):
        actual = client.run_executable("whoami.exe")
        assert len(actual[0]) > 0
        assert actual[1] == b""
        assert actual[2] == 0
        time.sleep(1)

    def test_proc_with_args(self, client):
        actual = client.run_executable("cmd.exe", arguments="/c echo hello world")
        assert actual[0] == b"hello world\r\n"
        assert actual[1] == b""
        assert actual[2] == 0
        time.sleep(1)

    def test_proc_long_running(self, client):
        arguments = "Write-Host first; Start-Sleep -Seconds 15; Write-Host second"
        actual = client.run_executable("powershell.exe", arguments=arguments)
        assert actual[0] == b"first\nsecond\n"
        assert actual[1] == b""
        assert actual[2] == 0
        time.sleep(1)

    def test_proc_with_stderr(self, client):
        arguments = "/c echo first && echo second 1>&2 && echo third"
        actual = client.run_executable("cmd.exe", arguments=arguments)
        assert actual[0] == b"first \r\nthird\r\n"
        assert actual[1] == b"second  \r\n"
        assert actual[2] == 0
        time.sleep(1)

    def test_proc_custom_stdout_stderr(self, client):
        class OutputPipeList(OutputPipe):
            def __init__(self, tree, name):
                self.pipe_buffer = []
                super().__init__(tree, name)

            def handle_output(self, output):
                self.pipe_buffer.append(output)

            def get_output(self):
                return self.pipe_buffer

        arguments = "/c echo first && echo second 1>&2 && echo third"
        with pytest.warns(DeprecationWarning, match="Passing a pipe.OutputPipe class"):
            actual = client.run_executable("cmd.exe", arguments=arguments, stdout=OutputPipeList, stderr=OutputPipeList)
        assert actual[0] == [b"first \r\n", b"third\r\n"]
        assert actual[1] == [b"second  \r\n"]
        assert actual[2] == 0
        time.sleep(1)

    def test_proc_stdout_stderr_writer(self, client):
        stdout = io.BytesIO()
        stderr = io.BytesIO()
        arguments = "/c echo first && echo second 1>&2 && echo third"
        actual = client.run_executable("cmd.exe", arguments=arguments, stdout=stdout, stderr=stderr)
        assert actual == (None, None, 0)
        assert stdout.getvalue() == b"first \r\nthird\r\n"
        assert stderr.getvalue() == b"second  \r\n"
        time.sleep(1)

    def test_proc_discard_output(self, client):
        arguments = "/c echo first && echo second 1>&2"
        actual = client.run_executable("cmd.exe", arguments=arguments, stdout=None, stderr=None)
        assert actual == (None, None, 0)
        time.sleep(1)

    def test_proc_with_exit_code(self, client):
        actual = client.run_executable("cmd.exe", arguments="/c exit 10")
        assert actual[0] == b""
        assert actual[1] == b""
        assert actual[2] == 10
        time.sleep(1)

    def test_proc_limit_processor(self, client):
        actual = client.run_executable("powershell.exe", arguments="Write-Host hello", processors=[1])
        assert actual[0] == b"hello\n"
        assert actual[1] == b""
        assert actual[2] == 0
        time.sleep(1)

    def test_proc_dont_load_profile(self, client):
        actual = client.run_executable("powershell.exe", arguments="Write-Host done", load_profile=False)
        assert actual[0] == b"done\n"
        assert actual[1] == b""
        assert actual[2] == 0
        time.sleep(1)

    def test_proc_interactive(self, client):
        actual = client.run_executable("powershell.exe", arguments="Write-Host done", interactive=True)
        assert actual[0] is None
        assert actual[1] is None
        assert actual[2] == 0
        time.sleep(1)

    def test_proc_run_as_system(self, client):
        actual = client.run_executable("whoami.exe", use_system_account=True)
        assert actual[0] == b"nt authority\\system\r\n"
        assert actual[1] == b""
        assert actual[2] == 0
        time.sleep(1)

    def test_run_specific_user(self, client):
        username = os.environ["PYPSEXEC_ALT_USERNAME"]
        password = os.environ["PYPSEXEC_ALT_PASSWORD"]
        actual = client.run_executable("whoami.exe", arguments="/groups", username=username, password=password)
        # TODO: This requires admin approval mode to be on (UAC), be more flexible in the future.
        assert b"Medium Mandatory Level" in actual[0]
        assert actual[1] == b""
        assert actual[2] == 0
        time.sleep(1)

    def test_run_invalid_user(self, client):
        with pytest.raises(PAExecException) as exc:
            client.run_executable("whoami.exe", username="fakeuser", password="fakepassword")
        assert (
            str(exc.value) == "Received exception from remote PAExec "
            "service: Error logging in as fakeuser. The "
            "user name or password is incorrect. "
            "[Err=0x52E, 1326]\r\n"
        )

    def test_proc_run_elevated(self, client):
        username = os.environ["PYPSEXEC_ALT_USERNAME"]
        password = os.environ["PYPSEXEC_ALT_PASSWORD"]
        actual = client.run_executable(
            "whoami.exe", arguments="/groups", username=username, password=password, run_elevated=True
        )
        assert b"High Mandatory Level" in actual[0]
        assert actual[1] == b""
        assert actual[2] == 0
        time.sleep(1)

    def test_proc_run_limited(self, client):
        username = os.environ["PYPSEXEC_ALT_USERNAME"]
        password = os.environ["PYPSEXEC_ALT_PASSWORD"]
        actual = client.run_executable(
            "whoami.exe", arguments="/groups", username=username, password=password, run_limited=True
        )
        # TODO: This requires admin approval mode to be on (UAC), be more flexible in the future.
        assert b"Medium Mandatory Level" in actual[0]
        assert actual[1] == b""
        assert actual[2] == 0
        time.sleep(1)

    def test_proc_with_working_dir(self, client):
        actual = client.run_executable("cmd.exe", arguments="/c cd", working_dir="C:\\Windows")
        assert actual[0] == b"C:\\Windows\r\n"
        assert actual[1] == b""
        assert actual[2] == 0
        time.sleep(1)

    def test_proc_with_higher_priority(self, client):
        actual = client.run_executable(
            "powershell.exe", arguments="Write-Host hi", priority=ProcessPriority.HIGH_PRIORITY_CLASS
        )
        assert actual[0] == b"hi\n"
        assert actual[1] == b""
        assert actual[2] == 0
        time.sleep(1)

    def test_proc_with_timeout(self, client):
        start_time = time.time()
        actual = client.run_executable("powershell.exe", arguments="Start-Sleep -Seconds 20", timeout_seconds=5)
        actual_time = time.time() - start_time
        # give it some leeway due to starting the service and sending the input
        assert int(actual_time) < 10
        assert actual[0] == b""
        assert actual[1] == b""
        assert actual[2] == 4294967286  # -10 PAExec error (timeout expired)
        time.sleep(1)

    def test_proc_with_stdin(self, client):
        actual = client.run_executable("powershell.exe", arguments="-", stdin=b"Write-Host input\r\nexit 0\r\n")
        assert actual[0] == b"input\n"
        assert actual[1] == b""
        assert actual[2] == 0
        time.sleep(1)

    def test_proc_with_stdin_generator(self, client):
        def stdin_generator():
            yield b"Write-Host input1\r\n"
            yield b"Write-Host input2\r\n"
            yield b"exit 0\r\n"

        actual = client.run_executable("powershell.exe", arguments="-", stdin=stdin_generator)
        assert actual[0] == b"input1\ninput2\n"
        assert actual[1] == b""
        assert actual[2] == 0
        time.sleep(1)

    def test_proc_with_async(self, client):
        start_time = time.time()
        actual = client.run_executable("powershell.exe", arguments="Start-Sleep -Seconds 10", asynchronous=True)
        actual_time = time.time() - start_time
        assert int(actual_time) < 5
        assert actual[0] is None
        assert actual[1] is None
        # this is the pid of the async process so don't know in advance so just
        # make sure it isn't 0
        assert actual[2] != 0
        time.sleep(1)

    @pytest.mark.parametrize("wow, expected", [(None, 8), (False, 8), (True, 4)])
    def test_process_architecture(self, wow, expected, client):
        kwargs = {
            "arguments": "[System.IntPtr]::Size",
        }
        if wow is not None:
            kwargs["wow64"] = wow

        actual = client.run_executable("powershell.exe", **kwargs)

        assert int(actual[0].rstrip(b"\r\n")) == expected

    def test_consecutive_clients(self, client):
        # Each client gets a new random id so a following client doesn't try
        # to reuse a service name that Windows may still be deleting.
        for expected_output in (b"first", b"second"):
            new_client = Client(
                client.server,
                username=os.environ.get("PYPSEXEC_USERNAME", None),
                password=os.environ.get("PYPSEXEC_PASSWORD", None),
            )
            with new_client as c:
                c.create_service()
                actual = c.run_executable(
                    "powershell.exe",
                    arguments="-",
                    stdin=b"Write-Host " + expected_output + b"\r\n[Console]::Error.WriteLine('error')\r\nexit 7\r\n",
                )
                assert actual[0].strip() == expected_output
                assert actual[1].strip() == b"error"
                assert actual[2] == 7

    def test_context_manager_lifecycle(self, client):
        new_client = self._get_new_generic_client(client, service_id="context-1")

        with new_client as c:
            c.create_service()
            actual = c.run_executable("whoami.exe")
            assert len(actual[0]) > 0
            assert actual[2] == 0

            services, files = self._get_paexec_names(client)
            assert new_client.service_name in services
            assert new_client._exe_file in files

        services, files = self._get_paexec_names(client)
        assert new_client.service_name not in services
        assert new_client._exe_file not in files

    def test_context_manager_lifecycle_with_exception(self, client):
        new_client = self._get_new_generic_client(client, service_id="context-2")

        with pytest.raises(ValueError, match="body failure"):
            with new_client as c:
                c.create_service()

                services, files = self._get_paexec_names(client)
                assert new_client.service_name in services
                assert new_client._exe_file in files

                raise ValueError("body failure")

        services, files = self._get_paexec_names(client)
        assert new_client.service_name not in services
        assert new_client._exe_file not in files

    def test_cleanup_with_older_processes(self, client):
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

    def _get_paexec_files_and_services(self, client):
        server = os.environ["PYPSEXEC_SERVER"]
        username = os.environ.get("PYPSEXEC_USERNAME", None)
        password = os.environ.get("PYPSEXEC_PASSWORD", None)
        paexec_services = []

        # need to close and reopen the connection to ensure deletes are
        # processed
        client.disconnect()
        client = Client(server, username=username, password=password)
        client.connect()
        scmr = client._service._scmr
        scmr_handle = client._service._scmr_handle

        services = scmr.enum_services_status_w(
            scmr_handle, ServiceType.SERVICE_WIN32_OWN_PROCESS, EnumServiceState.SERVICE_STATE_ALL
        )
        for service in services:
            if service["service_name"].lower().startswith("paexec"):
                paexec_services.append(service["service_name"])

        smb_tree = TreeConnect(client.session, r"\\%s\ADMIN$" % client.connection.server_name)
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
            paexec_files = share.query_directory("PAExec-*.exe", FileInformationClass.FILE_NAMES_INFORMATION)
        except SMBResponseException as exc:
            if exc.status != NtStatus.STATUS_NO_SUCH_FILE:
                raise exc
            paexec_files = []

        return client, paexec_services, paexec_files

    def _get_paexec_names(self, client):
        # Uses a separate client as _get_paexec_files_and_services disconnects
        # the client passed in, the shared fixture client must stay connected.
        check_client = self._get_new_generic_client(client, service_id="check")
        check_client, services, files = self._get_paexec_files_and_services(check_client)
        check_client.disconnect()

        file_names = [f["file_name"].get_value().decode("utf-16-le") for f in files]
        return services, file_names

    def _get_new_generic_client(self, client, service_id="other-host"):
        username = os.environ.get("PYPSEXEC_USERNAME", None)
        password = os.environ.get("PYPSEXEC_PASSWORD", None)
        return Client(client.server, username, password, service_id=service_id)
