"""
pc203.config — carrega os dados da SUA camera de `credentials.json` (gitignored) e
resolve o caminho da pasta de tokens `pw_templates/`.

NAO guarda segredo: so le arquivos. Caminhos procurados (nesta ordem):
  credentials.json : env PC203_CREDENTIALS  ->  <raiz>/credentials.json
  pw_templates/    : env PC203_TEMPLATES    ->  <raiz>/pw_templates

<raiz> = a pasta que contem o pacote `pc203/` (a raiz do projeto, no uso local; /app
no container). Para rodar, copie o template na RAIZ do projeto e preencha:

    cp credentials.example.json credentials.json   # e edite
"""
import json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))   # .../pc203
ROOT = os.path.abspath(os.path.join(HERE, '..'))     # raiz do projeto

def _first(paths):
    return next((p for p in paths if p and os.path.exists(p)), None)

_CRED = _first([os.environ.get('PC203_CREDENTIALS'),
                os.path.join(ROOT, 'credentials.json')])
if _CRED is None:
    sys.exit('Falta credentials.json na raiz do projeto — copie de '
             'credentials.example.json e preencha (ver README). Ou use PC203_CREDENTIALS.')

with open(_CRED, encoding='utf-8') as _f:
    _c = json.load(_f)

def _req(k):
    v = _c.get(k)
    if not v:
        sys.exit(f'credentials.json: campo obrigatorio "{k}" vazio ou faltando.')
    return v

DECRYPT_KEY     = _req('decrypt_key')
DECRYPT_KEY_OLD = _c.get('decrypt_key_old', '')
SESS1           = _req('sess1')
SESS2           = _req('sess2')
DTOK            = _req('dtok')
CAM_IP          = _c.get('cam_ip') or os.environ.get('PC203_CAM_IP', '192.168.1.240')

TEMPLATES_DIR = (os.environ.get('PC203_TEMPLATES')
                 or os.path.join(ROOT, 'pw_templates'))
