FROM ubuntu:24.04 AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential cmake pkg-config wget ca-certificates \
        libssl-dev libpqxx-dev \
    && rm -rf /var/lib/apt/lists/*

RUN wget -qO /usr/include/httplib.h \
    https://raw.githubusercontent.com/yhirose/cpp-httplib/v0.18.3/httplib.h

WORKDIR /app
COPY CMakeLists.txt ./
COPY include/ include/
COPY src/ src/
COPY tests/ tests/

RUN cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
    && cmake --build build -j"$(nproc)"

RUN ./build/rcr_tests

FROM ubuntu:24.04 AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
        libpqxx-dev \
    && rm -rf /var/lib/apt/lists/*

RUN useradd --system --no-create-home --shell /usr/sbin/nologin appuser

WORKDIR /app
COPY --from=builder /app/build/rcr_web /app/rcr_web

USER appuser
EXPOSE 8080
ENTRYPOINT ["/app/rcr_web"]
