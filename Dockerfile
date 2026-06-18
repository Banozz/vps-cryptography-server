# =============================================================================
# Dockerfile — TLS Server Container (Single-Stage)
# Base  : Fedora 41 (OpenSSL 3.x, lib64)
# Builds: liboqs 0.11.0 + oqs-provider 0.7.0
# Tools : openssl, socat (health check), procps-ng, iproute
# =============================================================================

FROM fedora:41

LABEL maintainer="thesis-research"
LABEL description="TLS Hybrid Signature Server — OQS OpenSSL s_server"

RUN dnf install -y \
        cmake ninja-build gcc gcc-c++ make \
        openssl-devel openssl \
        socat \
        procps-ng \
        iproute \
        git \
        pkg-config \
    && dnf clean all

ARG LIBOQS_VERSION=0.11.0
ARG OQS_PROVIDER_VERSION=0.7.0

WORKDIR /tmp

# Build dan install liboqs
RUN git clone --depth 1 --branch ${LIBOQS_VERSION} \
        https://github.com/open-quantum-safe/liboqs.git liboqs \
    && cmake -S liboqs -B liboqs/build \
        -GNinja \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX=/usr/local \
        -DBUILD_SHARED_LIBS=ON \
        -DOQS_USE_OPENSSL=ON \
        -DOQS_DIST_BUILD=ON \
    && ninja -C liboqs/build \
    && ninja -C liboqs/build install \
    && echo '/usr/local/lib64' > /etc/ld.so.conf.d/liboqs.conf \
    && ldconfig

# Build dan install oqs-provider
# -DOPENSSL_ROOT_DIR=/usr memastikan .so terinstall ke /usr/lib64/ossl-modules/
RUN git clone --depth 1 --branch ${OQS_PROVIDER_VERSION} \
        https://github.com/open-quantum-safe/oqs-provider.git oqs-provider \
    && cmake -S oqs-provider -B oqs-provider/build \
        -GNinja \
        -DCMAKE_BUILD_TYPE=Release \
        -DOPENSSL_ROOT_DIR=/usr \
        -DCMAKE_PREFIX_PATH=/usr/local \
    && ninja -C oqs-provider/build \
    && ninja -C oqs-provider/build install \
    && mkdir -p /usr/lib64/ossl-modules \
    && find /usr -name "oqsprovider.so" -exec cp {} /usr/lib64/ossl-modules/ \;

# Bersihkan source build
RUN rm -rf /tmp/liboqs /tmp/oqs-provider

# OpenSSL config
COPY server/config/openssl-oqs.cnf /etc/ssl/openssl-oqs.cnf
ENV OPENSSL_CONF=/etc/ssl/openssl-oqs.cnf

# Validasi
RUN openssl list -providers | grep -q "oqsprovider" \
    && echo "oqs-provider loaded" \
    || (echo "oqs-provider NOT found" && exit 1)

RUN openssl list -signature-algorithms -provider oqsprovider -provider default \
    | grep -q "p256_dilithium2" \
    && echo "p256_dilithium2 available" \
    || (echo "p256_dilithium2 NOT found" && exit 1)

WORKDIR /server

EXPOSE 4433 4434 4435

CMD ["bash", "/server/scripts/start_servers.sh"]
