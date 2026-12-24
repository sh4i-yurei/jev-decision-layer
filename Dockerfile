ARG BASE=docker.io/library/python:3.12-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76

FROM ${BASE} AS build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1 PIP_ROOT_USER_ACTION=ignore
WORKDIR /build
COPY requirements.lock build-requirements.lock ./
RUN python -m venv --without-pip /opt/jev \
 && python -m pip --python /opt/jev/bin/python install --only-binary=:all: --require-hashes -r requirements.lock \
 && python -m pip install --only-binary=:all: --require-hashes -r build-requirements.lock
COPY pyproject.toml ./
COPY src src
# `pip check` fails the build when requirements.lock no longer fits pyproject.toml.
RUN python -m pip wheel --no-deps --no-build-isolation --wheel-dir /wheel . \
 && python -m pip --python /opt/jev/bin/python install --no-deps --no-index /wheel/*.whl \
 && python -m pip --python /opt/jev/bin/python check
# The tests' installer reads the scanner's address and hashes from pin.py. The modes are set
# here because `COPY --chmod` also applies the file's mode to a folder BuildKit creates.
COPY tests/pinned_archive.py tests/scanner_archive.py tests/
RUN PYTHONPATH=src:tests python -c "import scanner_archive, shutil; p = scanner_archive.binary(cache_root='/scanner'); shutil.copytree(p.parent, '/betterleaks')" \
 && install -D -o 0 -g 0 -m 0755 /betterleaks/betterleaks /out/bin/betterleaks \
 && install -d -o 0 -g 0 -m 0755 /out/doc \
 && install -o 0 -g 0 -m 0644 /betterleaks/LICENSE /out/doc/LICENSE

FROM ${BASE}
LABEL org.opencontainers.image.source=https://github.com/sh4i-yurei/jev-decision-layer
ENV PATH=/opt/jev/bin:$PATH
COPY --from=build /opt/jev /opt/jev
COPY --from=build /out/bin/betterleaks /usr/local/bin/betterleaks
COPY --from=build /out/doc /usr/share/doc/betterleaks
USER 10001:10001
ENTRYPOINT ["jev"]
CMD ["serve"]
