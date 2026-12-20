"""PC203 — acesso local (sem nuvem) a camera IPC360 Home de 3 lentes.

Modulos:
  config      le credentials.json (chaves/tokens) e resolve pw_templates/
  decrypt     decryptor PDS_DESECU::DeSecurity (libpwsdknative.so via Unicorn)
  standalone  acorda a camera pela nuvem, decripta, publica 1 feed RTSP
  cams3       separa as 3 lentes (demux por frame_num) -> 3 feeds RTSP
"""
