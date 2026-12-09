#!/bin/bash


lib::setup::windows_requirements() {
    echo "Installing Windows pre-requisites"

    export PYPSEXEC_SERVER=localhost
    export PYPSEXEC_ALT_USERNAME=PSExecTest
    export PYPSEXEC_ALT_PASSWORD=Password123

    powershell.exe -NoLogo -NoProfile \
        -File ./build_helpers/win-setup.ps1 \
        -UserName "${PYPSEXEC_ALT_USERNAME}" \
        -Password "${PYPSEXEC_ALT_PASSWORD}" \
        -InformationAction Continue
}

lib::setup::system_requirements() {
    if [ x"${GITHUB_ACTIONS}" = "xtrue" ]; then
        echo "::group::Installing System Requirements"
    fi

    if [ -f /etc/debian_version ]; then
        echo "No requirements required for Linux"

    elif [ "$(expr substr $(uname -s) 1 5)" == "MINGW" ]; then
        lib::setup::windows_requirements

    else
        echo "Distro not found!"
        false
    fi

    if [ x"${GITHUB_ACTIONS}" = "xtrue" ]; then
        echo "::endgroup::"
    fi
}

lib::setup::python_requirements() {
    if [ x"${GITHUB_ACTIONS}" = "xtrue" ]; then
        echo "::group::Installing Python Requirements"
    fi

    # The test tools at the versions uv.lock pins, then the wheel built in
    # dist on its own so the tests run against what is published.
    # UV_PYTHON selects the interpreter, UV_PROJECT_ENVIRONMENT the venv path.
    echo "Installing dev dependencies"
    uv sync --locked --no-install-project

    echo "Installing pypsexec"
    uv pip install \
        --python "${UV_PROJECT_ENVIRONMENT:-.venv}" \
        --no-deps \
        dist/pypsexec-*.whl

    if [ x"${GITHUB_ACTIONS}" = "xtrue" ]; then
        echo "::endgroup::"
    fi
}

lib::sanity::run() {
    if [ x"${GITHUB_ACTIONS}" = "xtrue" ]; then
        echo "::group::Running Sanity Checks"
    fi

    uv run --no-sync ruff check .
    uv run --no-sync ruff format . --check
    uv run --no-sync basedpyright --warnings

    if [ x"${GITHUB_ACTIONS}" = "xtrue" ]; then
        echo "::endgroup::"
    fi
}

lib::tests::run() {
    if [ x"${GITHUB_ACTIONS}" = "xtrue" ]; then
        echo "::group::Running Tests"
    fi

    uv run --no-sync python -m pytest \
        --verbose \
        --junitxml junit/test-results.xml \
        --cov pypsexec \
        --cov-report xml \
        --cov-report term-missing

    if [ x"${GITHUB_ACTIONS}" = "xtrue" ]; then
        echo "::endgroup::"
    fi
}
