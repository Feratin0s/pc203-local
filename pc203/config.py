"""
pc203.config — loads your camera's data from `credentials.json` (gitignored) and
resolves the path to the token folder `pw_templates/`.

Holds NO secrets: it only reads files. Paths searched (in this order):
  credentials.json : env PC203_CREDENTIALS  ->  <root>/credentials.json
  pw_templates/    : env PC203_TEMPLATES    ->  <root>/pw_templates

<root> = the folder that contains the `pc203/` package (the project root in local use;
/app in the container). To run, copy the template in the project ROOT and fill it in:

    cp credentials.example.json credentials.json   # then edit it

Optional fields: rtsp_user / rtsp_password (password-protect the RTSP feeds).
"""
import json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))   # .../pc203
ROOT = os.path.abspath(os.path.join(HERE, '..'))     # project root

def _first(paths):
    return next((p for p in paths if p and os.path.exists(p)), None)

_CRED = _first([os.environ.get('PC203_CREDENTIALS'),
                os.path.join(ROOT, 'credentials.json')])
if _CRED is None:
    sys.exit('Missing credentials.json in the project root — copy it from '
             'credentials.example.json and fill it in (see README). Or set PC203_CREDENTIALS.')

with open(_CRED, encoding='utf-8') as _f:
    _c = json.load(_f)

def _req(k):
    v = _c.get(k)
    if not v:
        sys.exit(f'credentials.json: required field "{k}" is empty or missing.')
    return v

DECRYPT_KEY     = _req('decrypt_key')
DECRYPT_KEY_OLD = _c.get('decrypt_key_old', '')
SESS1           = _req('sess1')
SESS2           = _req('sess2')
DTOK            = _req('dtok')
CAM_IP          = _c.get('cam_ip') or os.environ.get('PC203_CAM_IP', '192.168.1.240')

# RTSP login for the mediamtx feeds (rtsp://user:password@host:8600/pc203_1). Empty password =
# anonymous access (the old behaviour). Used by pc203/mtxconf.py to write the mediamtx config.
RTSP_USER       = _c.get('rtsp_user') or 'admin'
RTSP_PASSWORD   = _c.get('rtsp_password', '')

TEMPLATES_DIR = (os.environ.get('PC203_TEMPLATES')
                 or os.path.join(ROOT, 'pw_templates'))
