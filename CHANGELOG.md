# Changelog

## 0.4.0 - TBD

* Dropped old Python versions, new minimum is 3.11
* Added support for Python 3.15
* Updated the `PAExec` executable to `1.31`
* Exposed `Client` and `ProcessPriority` directly from the `pypsexec` package, e.g. `from pypsexec import Client`
* Added context manager support to `Client`, e.g. `with Client(...) as c:`
    * The connection is opened on entry and closed on exit
    * If `create_service()` was called and the service was not explicitly removed, `remove_service()` is called on exit
* Added the `service_id` keyword argument to `Client` to control the remote service name `PAExec-<service_id>`
* The default service name is now `PAExec-<random UUID>` instead of `PAExec-<pid>-<hostname>` so multiple clients in the same process do not conflict
* Fixed `create_service()` failing to recreate a service that was deleted earlier on the same connection

## 0.3.0 - 2021-10-22

* Dropped Python 2.7 and 3.5, new minimum is 3.6
* Updated the `PAExec` executable to `1.29`


## 0.2.0 - 2020-12-14

* Breaking change where processes are run as the native architecture bitness, e.g. 64-bit on 64-bit OS' and 32-bit on 32-bit OS'
    * This changes the old behaviour of always running as a 32-bit process.
    * Any application relying on running with 32-bit paths will need to set `wow64=True` on `run_executable()` to restore the older behaviour.
* Dropped support for Python 2.6 and Python 3.4.
* Updated the `PAExec` executable to `1.27`.
* Handle non-ASCII characters when enumerating the services on the remote host.


## 0.1.0 2018-03-07

Initial release of pypsexec.
