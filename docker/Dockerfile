# PC203 — container leve que acorda a camera IPC360, decripta o stream,
# separa as lentes por cadeia de frame_num e publica 3 feeds RTSP pro Frigate.
#
# Build (a partir da RAIZ do projeto):
#   docker build -f docker/Dockerfile -t pc203-3cams .
# Os tokens (pw_templates/) NAO entram na imagem: sao montados em runtime (ver compose).

# ---------- stage 1: baixa binarios estaticos (ffmpeg + mediamtx) ----------
FROM debian:12-slim AS fetch
RUN apt-get update && apt-get install -y --no-install-recommends \
        curl xz-utils ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /dl
# ffmpeg estatico (BtbN, hospedado no GitHub)
RUN curl -fsSL -o ff.tar.xz \
      https://github.com/BtbN/FFmpeg-Builds/releases/download/latest/ffmpeg-master-latest-linux64-gpl.tar.xz \
 && tar xf ff.tar.xz && cp ffmpeg-*/bin/ffmpeg /usr/local/bin/ffmpeg && chmod +x /usr/local/bin/ffmpeg
# mediamtx (servidor RTSP, binario Go estatico)
ARG MTX_VER=v1.9.3
RUN curl -fsSL -o mtx.tar.gz \
      https://github.com/bluenviron/mediamtx/releases/download/${MTX_VER}/mediamtx_${MTX_VER}_linux_amd64.tar.gz \
 && tar xzf mtx.tar.gz && cp mediamtx /usr/local/bin/mediamtx && chmod +x /usr/local/bin/mediamtx

# ---------- stage 2: runtime ----------
FROM python:3.12-slim
# deps do decriptador: unicorn (emula ARM64) + pyelftools (le a .so)
RUN pip install --no-cache-dir unicorn==2.1.1 pyelftools==0.31
COPY --from=fetch /usr/local/bin/ffmpeg   /usr/local/bin/ffmpeg
COPY --from=fetch /usr/local/bin/mediamtx /usr/local/bin/mediamtx

WORKDIR /app
COPY emu_home/pw_config.py emu_home/pw_standalone.py emu_home/pw_decrypt.py emu_home/pw_3cams.py /app/
COPY lib_so/libpwsdknative.so /app/lib/libpwsdknative.so
COPY docker/mediamtx.yml  /app/mediamtx.yml
COPY docker/entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh

ENV PWSDK_LIB=/app/lib/libpwsdknative.so \
    RTSP_BASE=rtsp://127.0.0.1:8554/pc203 \
    FPS=15 \
    PC203_CAM_IP=192.168.1.240
EXPOSE 8554
ENTRYPOINT ["/app/entrypoint.sh"]
