FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONUNBUFFERED=1
# Requerimientos para el sistema operativo
RUN apt-get update && apt-get install -y \
    build-essential \
    git \
    python3 \
    python3-pip \
    python3-venv \
    python3-dev \
    libgmp-dev \
    libssl-dev \
    bison \
    flex \
    wget \
    cmake \
    && rm -rf /var/lib/apt/lists/*
# Librería Stanford PBC (Pairing-Based Cryptography)
WORKDIR /usr/src
RUN wget -qO- https://crypto.stanford.edu/pbc/files/pbc-0.5.14.tar.gz | tar xvz
WORKDIR /usr/src/pbc-0.5.14
RUN CFLAGS="-O3 -march=native" ./configure && make && make install
RUN ldconfig
# Entorno virtual para Python y Charm-Crypto
WORKDIR /abe
RUN python3 -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
RUN git clone https://github.com/JHUISI/charm.git
WORKDIR /abe/charm
RUN ./configure.sh && \
    sed -i 's/CFLAGS=-O2 -g/CFLAGS=-O3 -march=native/' config.mk && \
    sed -i 's/-DNDEBUG -g -O2 -Wall/-DNDEBUG -O3 -march=native -Wall/' config.mk && \
    make && pip install .
# Criptography
WORKDIR /abe/crypto_suite
RUN pip install cryptography
# Ficheros
COPY main.py system.py system_iterative.py database.py test.py ./
# Crear el directorio para datos
RUN mkdir -p /abe/crypto_suite/data
VOLUME ["/abe/crypto_suite/data"]
# Comando por defecto (Interactivo). Para el benchmark: docker run <imagen> test.py
ENTRYPOINT ["python3"]
CMD ["main.py"]