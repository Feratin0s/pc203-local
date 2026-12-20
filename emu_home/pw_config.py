"""
pw_config.py — carrega os dados da SUA camera de `credentials.json` (gitignored).

NAO guarda segredo nenhum: so le o `credentials.json` que fica ao lado deste arquivo.
Para rodar, copie o template e preencha:

    cd emu_home
    cp credentials.example.json credentials.json
    # edite credentials.json com os dados da sua camera (ver README)

Os scripts fazem `import pw_config as CFG` e usam CFG.DECRYPT_KEY, CFG.SESS1, etc.
"""
import json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
_PATH = os.path.join(HERE, 'credentials.json')

if not os.path.exists(_PATH):
    sys.exit('Falta emu_home/credentials.json — copie de credentials.example.json e '
             'preencha com os dados da SUA camera (ver README).')

with open(_PATH, encoding='utf-8') as _f:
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
