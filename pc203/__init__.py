"""PC203 — local (cloud-free) access to a triple-lens IPC360 Home camera.

Modules:
  config      reads credentials.json (keys/tokens) and resolves pw_templates/
  decrypt     decryptor PDS_DESECU::DeSecurity (libpwsdknative.so via Unicorn)
  standalone  wakes the camera through the cloud, decrypts, publishes 1 RTSP feed
  cams3       splits the 3 lenses (frame_num demux) -> 3 RTSP feeds
"""
