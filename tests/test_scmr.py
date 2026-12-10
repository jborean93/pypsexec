# Copyright: (c) 2019, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

from __future__ import annotations

import collections.abc as c
import os
import pkgutil
import uuid
from unittest.mock import Mock, call

import pytest
from smbprotocol.connection import (
    Connection,
)
from smbprotocol.open import (
    CreateDisposition,
    CreateOptions,
    FileAttributes,
    FilePipePrinterAccessMask,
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

from pypsexec._rpc import (
    FaultPDU,
    ResponsePDU,
)
from pypsexec._scmr import (
    ControlsAccepted,
    CurrentState,
    DesiredAccess,
    EnumServiceState,
    SCManager,
    SCMRApi,
    ScmrReturnValues,
    Service,
    ServiceStatus,
    ServiceType,
)
from pypsexec.exceptions import (
    PDUException,
    PypsexecException,
    SCMRException,
)

SERVICE_STATUS = (
    b"\x10\x00\x00\x00\x04\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00"
)


def _session() -> Mock:
    session = Mock()
    session.connection.server_name = "server"
    return session


class TestService:
    @pytest.fixture
    def scmr(self) -> Mock:
        return Mock(spec=SCMRApi)

    @pytest.fixture
    def scm(self, scmr: Mock) -> SCManager:
        scm = SCManager(_session())
        scm._api = scmr
        scm._handle = b"manager-handle"
        return scm

    @pytest.fixture
    def service(self, scm: SCManager) -> Service:
        service = Service("pypsexectest", scm)
        service._handle = b"old-service-handle"
        return service

    def test_delete_then_create_uses_new_handle(self, service: Service, scmr: Mock) -> None:
        old_handle = service._handle
        new_handle = b"new-service-handle"
        scmr.create_service_w.return_value = (0, new_handle)

        service.delete()

        assert service._handle is None
        scmr.close_service_handle_w.assert_called_once_with(old_handle)

        service.create("C:\\Windows\\PAExec.exe -service")
        service.start()

        assert service._handle == new_handle
        scmr.start_service_w.assert_called_once_with(new_handle)
        assert [entry[0] for entry in scmr.mock_calls] == [
            "control_service",
            "delete_service",
            "close_service_handle_w",
            "create_service_w",
            "start_service_w",
        ]

    def test_delete_preserves_manager_connection(self, service: Service, scm: SCManager, scmr: Mock) -> None:
        old_handle = service._handle

        service.delete()

        assert service._handle is None
        assert scm.get() == (scmr, b"manager-handle")
        scmr.close.assert_not_called()

        # The service handle was closed by delete(), closing the service leaves the manager open.
        service.close()
        assert scmr.close_service_handle_w.call_args_list == [call(old_handle)]
        assert scm.is_open

        scm.close()
        scm.close()

        assert scmr.close_service_handle_w.call_args_list == [call(old_handle), call(b"manager-handle")]
        scmr.close.assert_called_once_with()
        assert not scm.is_open

    def test_close_service_handle(self, service: Service, scm: SCManager, scmr: Mock) -> None:
        service.close()
        service.close()

        scmr.close_service_handle_w.assert_called_once_with(b"old-service-handle")
        assert service._handle is None
        assert scm.is_open
        scmr.close.assert_not_called()

    def test_close_service_after_manager_closed(self, service: Service, scm: SCManager, scmr: Mock) -> None:
        scm.close()
        service.close()

        # Closing the manager handle closed the service handle, it isn't closed again.
        scmr.close_service_handle_w.assert_called_once_with(b"manager-handle")
        assert service._handle is None

    def test_manager_close_failure_closes_bindings(self, scm: SCManager, scmr: Mock) -> None:
        scmr.close_service_handle_w.side_effect = SCMRException(
            "RCloseServiceHandleW", ScmrReturnValues.ERROR_INVALID_HANDLE, "ERROR_INVALID_HANDLE"
        )

        with pytest.raises(SCMRException):
            scm.close()

        scmr.close.assert_called_once_with()
        assert not scm.is_open

    def test_service_requires_open_manager(self) -> None:
        service = Service("pypsexectest", SCManager(_session()))

        with pytest.raises(PypsexecException, match="The SCMR handle for server is not open, call open\\(\\) first"):
            service.start()

    def test_manager_open_once(self, monkeypatch: pytest.MonkeyPatch) -> None:
        api = Mock(spec=SCMRApi)
        api.open_sc_manager_w.return_value = b"manager-handle"
        api_factory = Mock(return_value=api)
        monkeypatch.setattr("pypsexec._scmr.SCMRApi", api_factory)
        scm = SCManager(_session())

        scm.open()
        scm.open()

        api_factory.assert_called_once()
        api.open.assert_called_once_with()
        assert scm.get() == (api, b"manager-handle")

    def test_manager_open_failure_closes_bindings(self, monkeypatch: pytest.MonkeyPatch) -> None:
        api = Mock(spec=SCMRApi)
        api.open_sc_manager_w.side_effect = SCMRException(
            "ROpenSCManagerW", ScmrReturnValues.ERROR_ACCESS_DENIED, "ERROR_ACCESS_DENIED"
        )
        api.close.side_effect = OSError("close failure")
        monkeypatch.setattr("pypsexec._scmr.SCMRApi", Mock(return_value=api))
        scm = SCManager(_session())

        # The close failure is logged so the open error is raised.
        with pytest.raises(SCMRException, match="ROpenSCManagerW"):
            scm.open()

        api.close.assert_called_once_with()
        assert not scm.is_open

    def test_delete_missing_service(self, service: Service, scmr: Mock) -> None:
        service._handle = None
        scmr.open_service_w.side_effect = SCMRException(
            "ROpenServiceW", ScmrReturnValues.ERROR_SERVICE_DOES_NOT_EXIST, "ERROR_SERVICE_DOES_NOT_EXIST"
        )

        service.delete()

        assert service._handle is None
        scmr.control_service.assert_not_called()
        scmr.delete_service.assert_not_called()
        scmr.close_service_handle_w.assert_not_called()

    def test_delete_stopped_service(self, service: Service, scmr: Mock) -> None:
        old_handle = service._handle
        scmr.control_service.side_effect = SCMRException(
            "RControlService", ScmrReturnValues.ERROR_SERVICE_NOT_ACTIVE, "ERROR_SERVICE_NOT_ACTIVE"
        )

        service.delete()

        assert service._handle is None
        scmr.delete_service.assert_called_once_with(old_handle)
        scmr.close_service_handle_w.assert_called_once_with(old_handle)

    def test_delete_already_marked_for_delete(self, service: Service, scmr: Mock) -> None:
        old_handle = service._handle
        scmr.delete_service.side_effect = SCMRException(
            "RDeleteService", ScmrReturnValues.ERROR_SERVICE_MARKED_FOR_DELETE, "ERROR_SERVICE_MARKED_FOR_DELETE"
        )

        service.delete()

        assert service._handle is None
        scmr.close_service_handle_w.assert_called_once_with(old_handle)
        scmr.open_service_w.assert_not_called()

    def test_create_existing_service(self, service: Service, scmr: Mock) -> None:
        service._handle = None
        scmr.create_service_w.side_effect = SCMRException(
            "RCreateServiceW", ScmrReturnValues.ERROR_SERVICE_EXISTS, "ERROR_SERVICE_EXISTS"
        )
        scmr.open_service_w.return_value = b"existing-handle"

        service.create("C:\\Windows\\PAExec.exe -service")

        assert service._handle == b"existing-handle"
        scmr.create_service_w.assert_called_once()

    def test_create_with_open_handle(self, service: Service, scmr: Mock) -> None:
        service.create("C:\\Windows\\PAExec.exe -service")

        assert service._handle == b"old-service-handle"
        scmr.create_service_w.assert_not_called()

    def test_create_waits_for_marked_for_delete(
        self, service: Service, scmr: Mock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        service._handle = None
        sleeps: list[float] = []
        monkeypatch.setattr("pypsexec._scmr.time.sleep", sleeps.append)
        marked = SCMRException(
            "RCreateServiceW", ScmrReturnValues.ERROR_SERVICE_MARKED_FOR_DELETE, "ERROR_SERVICE_MARKED_FOR_DELETE"
        )
        scmr.create_service_w.side_effect = [marked, marked, (0, b"new-service-handle")]

        service.create("C:\\Windows\\PAExec.exe -service")

        assert service._handle == b"new-service-handle"
        assert sleeps == [0.5, 0.5]
        assert scmr.create_service_w.call_count == 3
        scmr.open_service_w.assert_not_called()

    def test_create_marked_for_delete_timeout(
        self, service: Service, scmr: Mock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        service._handle = None
        now = iter([0.0, 5.0, 10.0])
        monkeypatch.setattr("pypsexec._scmr.time.monotonic", lambda: next(now))
        monkeypatch.setattr("pypsexec._scmr.time.sleep", Mock())
        scmr.create_service_w.side_effect = SCMRException(
            "RCreateServiceW", ScmrReturnValues.ERROR_SERVICE_MARKED_FOR_DELETE, "ERROR_SERVICE_MARKED_FOR_DELETE"
        )

        with pytest.raises(PypsexecException, match="Timed out after 10 seconds waiting for service pypsexectest"):
            service.create("C:\\Windows\\PAExec.exe -service", timeout=10)

        assert service._handle is None
        assert scmr.create_service_w.call_count == 2

    def test_create_failure(self, service: Service, scmr: Mock) -> None:
        service._handle = None
        error = SCMRException("RCreateServiceW", ScmrReturnValues.ERROR_ACCESS_DENIED, "ERROR_ACCESS_DENIED")
        scmr.create_service_w.side_effect = error

        with pytest.raises(SCMRException) as exc:
            service.create("C:\\Windows\\PAExec.exe -service")

        assert exc.value is error
        assert service._handle is None

    @pytest.mark.parametrize(
        "operation, function, return_code",
        [
            ("control_service", "RControlService", ScmrReturnValues.ERROR_SERVICE_CANNOT_ACCEPT_CTRL),
            ("delete_service", "RDeleteService", ScmrReturnValues.ERROR_ACCESS_DENIED),
        ],
    )
    def test_delete_failure_keeps_handle_for_close(
        self, service: Service, scmr: Mock, operation: str, function: str, return_code: int
    ) -> None:
        old_handle = service._handle
        error = SCMRException(function, return_code, "ERROR_TEST")
        getattr(scmr, operation).side_effect = error

        with pytest.raises(SCMRException) as exc:
            service.delete()

        assert exc.value is error
        assert service._handle == old_handle
        scmr.close_service_handle_w.assert_not_called()

        service.close()

        assert service._handle is None
        assert call(old_handle) in scmr.close_service_handle_w.call_args_list


class TestServiceStatus:
    def test_create_message(self) -> None:
        message = ServiceStatus(
            service_type=ServiceType.SERVICE_WIN32_OWN_PROCESS,
            current_state=CurrentState.SERVICE_RUNNING,
            controls_accepted=ControlsAccepted.SERVICE_ACCEPT_STOP,
            win32_exit_code=0,
            service_specified_exit_code=1,
            check_point=2,
            wait_hint=3,
        )
        actual = message.pack()
        assert len(actual) == 28
        assert actual == SERVICE_STATUS

    def test_unpack_status(self) -> None:
        actual = ServiceStatus.unpack(SERVICE_STATUS)
        assert actual.service_type == ServiceType.SERVICE_WIN32_OWN_PROCESS
        assert actual.current_state == CurrentState.SERVICE_RUNNING
        assert actual.controls_accepted == ControlsAccepted.SERVICE_ACCEPT_STOP
        assert actual.win32_exit_code == 0
        assert actual.service_specified_exit_code == 1
        assert actual.check_point == 2
        assert actual.wait_hint == 3

    def test_unpack_unknown_flags(self) -> None:
        # Unknown flag bits are preserved rather than raising an error.
        data = b"\x10\x10\x00\x00" + SERVICE_STATUS[4:8] + b"\x01\x80\x00\x00" + SERVICE_STATUS[12:]
        actual = ServiceStatus.unpack(data)
        assert actual.service_type == 0x1010
        assert actual.controls_accepted == 0x8001
        assert actual.pack() == data


class TestSCMRApi:
    def test_parse_pdu_fine(self) -> None:
        connection = Connection(uuid.uuid4(), "server", 445)
        session = Session(connection, "user", "password")
        api = SCMRApi(session)
        response_pdu = ResponsePDU(stub_data=b"\x01\x02\x03\x04")
        expected = b"\x01\x02\x03\x04"
        actual = api._parse_pdu(response_pdu.pack(), 10)
        assert actual == expected

    def test_parse_pdu_failure(self) -> None:
        connection = Connection(uuid.uuid4(), "server", 445)
        session = Session(connection, "user", "password")
        api = SCMRApi(session)
        fault_pdu = FaultPDU()
        with pytest.raises(PDUException) as exc:
            api._parse_pdu(fault_pdu.pack(), 10)
        assert "Expecting ResponsePDU for opnum 10 response but got: FaultPDU" in str(exc.value)

    def test_parse_error(self) -> None:
        connection = Connection(uuid.uuid4(), "server", 445)
        session = Session(connection, "user", "password")
        api = SCMRApi(session)
        with pytest.raises(SCMRException) as exc:
            api._parse_error(5, "function_name")
        assert str(exc.value) == "Exception calling function_name. Code: 5, Msg: ERROR_ACCESS_DENIED"

    def test_parse_error_unknown(self) -> None:
        connection = Connection(uuid.uuid4(), "server", 445)
        session = Session(connection, "user", "password")
        api = SCMRApi(session)
        with pytest.raises(SCMRException) as exc:
            api._parse_error(999, "function_name")
        assert str(exc.value) == "Exception calling function_name. Code: 999, Msg: ERROR_UNKNOWN"

    def test_marshal_string_none(self) -> None:
        connection = Connection(uuid.uuid4(), "server", 445)
        session = Session(connection, "user", "password")
        api = SCMRApi(session)

        expected = b"\x00\x00\x00\x00"
        actual = api._marshal_string(None)
        assert actual == expected

    def test_marshal_string(self) -> None:
        connection = Connection(uuid.uuid4(), "server", 445)
        session = Session(connection, "user", "password")
        api = SCMRApi(session)

        expected = b"\x03\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x68\x00\x69\x00\x00\x00\x00\x00"
        actual = api._marshal_string("hi")
        assert actual == expected

    def test_marshal_string_no_padding(self) -> None:
        connection = Connection(uuid.uuid4(), "server", 445)
        session = Session(connection, "user", "password")
        api = SCMRApi(session)

        expected = b"\x02\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x68\x00\x00\x00"
        actual = api._marshal_string("h")
        assert actual == expected

    def test_marshal_string_as_referent(self) -> None:
        connection = Connection(uuid.uuid4(), "server", 445)
        session = Session(connection, "user", "password")
        api = SCMRApi(session)

        expected = b"\x00\x00\x00\x01\x03\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x68\x00\x69\x00\x00\x00\x00\x00"
        actual = api._marshal_string("hi", unique=True)
        assert actual == expected


class TestServiceFunctional:
    @pytest.fixture(scope="class")
    @classmethod
    def session(cls) -> c.Iterator[Session]:
        server = os.environ.get("PYPSEXEC_SERVER", None)
        username = os.environ.get("PYPSEXEC_USERNAME", None)
        password = os.environ.get("PYPSEXEC_PASSWORD", None)

        if server:
            connection = Connection(uuid.uuid4(), server, 445)
            session = Session(connection, username, password)
            tree = TreeConnect(session, r"\\%s\ADMIN$" % server)
            paexec_file = Open(tree, "PAExec.exe")

            connection.connect()
            try:
                session.connect()
                tree.connect()

                paexec_file.create(
                    ImpersonationLevel.Impersonation,
                    FilePipePrinterAccessMask.FILE_WRITE_DATA,
                    FileAttributes.FILE_ATTRIBUTE_NORMAL,
                    ShareAccess.FILE_SHARE_READ,
                    CreateDisposition.FILE_OVERWRITE_IF,
                    CreateOptions.FILE_NON_DIRECTORY_FILE,
                )
                paexec_data = pkgutil.get_data("pypsexec", "paexec.exe")
                assert paexec_data is not None
                paexec_file.write(paexec_data, 0)
                paexec_file.close(get_attributes=False)

                yield session
            finally:
                paexec_file.create(
                    ImpersonationLevel.Impersonation,
                    FilePipePrinterAccessMask.DELETE,
                    FileAttributes.FILE_ATTRIBUTE_NORMAL,
                    ShareAccess.FILE_SHARE_DELETE,
                    CreateDisposition.FILE_OVERWRITE_IF,
                    CreateOptions.FILE_DELETE_ON_CLOSE,
                )
                paexec_file.close(get_attributes=False)
                connection.disconnect(True)

        else:
            pytest.skip(
                "PYPSEXEC_SERVER, PYPSEXEC_USERNAME, PYPSEXEC_PASSWORD environment variables were not set. "
                + "Integration tests will be skipped"
            )

    @pytest.fixture
    def scm(self, session: Session) -> c.Iterator[SCManager]:
        scm = SCManager(session)
        scm.open()
        try:
            yield scm
        finally:
            scm.close()

    def _create_dummy_stopped_service(self, scm: SCManager) -> Service:
        service = Service("pypsexectest", scm)
        service.create("C:\\Windows\\PAExec.exe -service")
        service.close()
        return service

    def test_open_service_missing(self, scm: SCManager) -> None:
        service = Service("missing-service", scm)
        assert service._open_service() is None

        with pytest.raises(PypsexecException) as exc:
            service.start()
        assert str(exc.value) == "Cannot start service missing-service as it does not exist"

        with pytest.raises(PypsexecException) as exc:
            service.stop()
        assert str(exc.value) == "Cannot stop service missing-service as it does not exist"
        service.close()

    def test_open_service_existing(self, scm: SCManager) -> None:
        service = self._create_dummy_stopped_service(scm)
        try:
            service._open_service()
            assert service._handle is not None
        finally:
            service.delete()
            service.close()

    def test_delete_then_recreate_service(self, scm: SCManager) -> None:
        service = self._create_dummy_stopped_service(scm)
        try:
            service.delete()
            assert service._handle is None

            service.create("C:\\Windows\\PAExec.exe -service")
            assert service._handle is not None
            service.start()
            scmr = scm.get()[0]
            actual = scmr.query_service_status(service._handle)
            assert actual.current_state == CurrentState.SERVICE_RUNNING
        finally:
            try:
                service.delete()
            finally:
                service.close()

    def test_create_existing_service(self, scm: SCManager) -> None:
        self._create_dummy_stopped_service(scm)
        service = Service("pypsexectest", scm)
        try:
            # RCreateServiceW fails with ERROR_SERVICE_EXISTS, create() opens
            # the existing service instead.
            service.create("C:\\Windows\\PAExec.exe -service")
            assert service._handle is not None

            scmr = scm.get()[0]
            actual = scmr.query_service_status(service._handle)
            assert actual.current_state == CurrentState.SERVICE_STOPPED
        finally:
            try:
                service.delete()
            finally:
                service.close()

    def test_create_service_marked_for_delete(self, scm: SCManager) -> None:
        self._create_dummy_stopped_service(scm)
        holder = Service("pypsexectest", scm)
        deleter = Service("pypsexectest", scm)
        try:
            # holder keeps a handle open so the service stays marked for
            # deletion after deleter has deleted it.
            holder._open_service()
            deleter.delete()

            with pytest.raises(PypsexecException, match="Timed out after 1 seconds"):
                deleter.create("C:\\Windows\\PAExec.exe -service", timeout=1)

            # Deleting a service already marked for deletion is not an error,
            # closing the last handle lets the SCM remove it so it can be
            # created again.
            holder.delete()
            deleter.create("C:\\Windows\\PAExec.exe -service")
            assert deleter._handle is not None
        finally:
            try:
                deleter.delete()
            finally:
                holder.close()
                deleter.close()

    def test_open_service_with_invalid_name(self, scm: SCManager) -> None:
        service = Service(b"\x00 a service".decode("utf-8"), scm)
        with pytest.raises(SCMRException) as exc:
            service.stop()
        service.close()
        assert str(exc.value) == "Exception calling ROpenServiceW. Code: 123, Msg: ERROR_INVALID_NAME"

    def test_start_an_already_started_service(self, scm: SCManager) -> None:
        service = self._create_dummy_stopped_service(scm)

        try:
            service.start()
            service.start()
        finally:
            service.delete()
            service.close()

    def test_manage_dummy_service(self, scm: SCManager) -> None:
        service = self._create_dummy_stopped_service(scm)
        scmr = scm.get()[0]

        try:
            # test multiple calls to open
            expected = scm.get()
            scm.open()
            actual = scm.get()
            assert actual == expected

            # start the test baseline as a stopped service
            service.stop()
            assert service._handle is not None
            actual = scmr.query_service_status(service._handle)
            assert actual.current_state == CurrentState.SERVICE_STOPPED

            # stop a stopped service
            service.stop()
            actual = scmr.query_service_status(service._handle)
            assert actual.current_state == CurrentState.SERVICE_STOPPED

            # start a stopped service
            service.start()
            actual = scmr.query_service_status(service._handle)
            assert actual.current_state == CurrentState.SERVICE_RUNNING

            # start a started service
            service.start()
            actual = scmr.query_service_status(service._handle)
            assert actual.current_state == CurrentState.SERVICE_RUNNING

            # stop a started service
            service.stop()
            actual = scmr.query_service_status(service._handle)
            assert actual.current_state == CurrentState.SERVICE_STOPPED
        finally:
            service.delete()
            service.close()

    def test_enumerate_services(self, session: Session) -> None:
        scmr = SCMRApi(session)
        scmr.open()
        scmr_handle = scmr.open_sc_manager_w(
            session.connection.server_name,
            None,
            DesiredAccess.SC_MANAGER_CONNECT
            | DesiredAccess.SC_MANAGER_CREATE_SERVICE
            | DesiredAccess.SC_MANAGER_ENUMERATE_SERVICE,
        )
        try:
            types = (
                ServiceType.SERVICE_INTERACTIVE_PROCESS
                | ServiceType.SERVICE_KERNEL_DRIVER
                | ServiceType.SERVICE_WIN32_SHARE_PROCESS
                | ServiceType.SERVICE_WIN32_OWN_PROCESS
                | ServiceType.SERVICE_FILE_SYSTEM_DRIVER
            )
            actual = scmr.enum_services_status_w(scmr_handle, types, EnumServiceState.SERVICE_STATE_ALL)

            assert len(actual) > 0
            assert isinstance(actual[0]["display_name"], str)
            assert isinstance(actual[0]["service_name"], str)
            assert isinstance(actual[0]["service_status"], ServiceStatus)
        finally:
            scmr.close_service_handle_w(scmr_handle)
            scmr.close()

    def test_enumerate_services_small_buffer(self, session: Session) -> None:
        scmr = SCMRApi(session)
        scmr.open()
        scmr_handle = scmr.open_sc_manager_w(
            session.connection.server_name,
            None,
            DesiredAccess.SC_MANAGER_CONNECT
            | DesiredAccess.SC_MANAGER_CREATE_SERVICE
            | DesiredAccess.SC_MANAGER_ENUMERATE_SERVICE,
        )
        try:
            actual = scmr.enum_services_status_w(
                scmr_handle, ServiceType.SERVICE_INTERACTIVE_PROCESS, EnumServiceState.SERVICE_STATE_ALL
            )
            assert len(actual) > 0
            assert isinstance(actual[0]["display_name"], str)
            assert isinstance(actual[0]["service_name"], str)
            assert isinstance(actual[0]["service_status"], ServiceStatus)
        finally:
            scmr.close_service_handle_w(scmr_handle)
            scmr.close()
