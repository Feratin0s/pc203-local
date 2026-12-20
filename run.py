#!/usr/bin/env python3
"""
PC203 — ponto de entrada unico.

Uso:
  python run.py cams3      [--rtsp-base URL] [--fps N] [--lib .so]   # 3 lentes -> 3 feeds RTSP
  python run.py standalone [--rtsp URL]      [--fps N] [--lib .so]   # 1 feed RTSP

A lib do fornecedor vem de PWSDK_LIB (env) ou --lib. As credenciais da camera ficam
em credentials.json na raiz do projeto (copie de credentials.example.json). Ver README.
"""
import sys


def main():
    if len(sys.argv) < 2 or sys.argv[1] in ('-h', '--help'):
        print(__doc__)
        sys.exit(0 if len(sys.argv) > 1 else 2)
    cmd, rest = sys.argv[1], sys.argv[2:]
    if cmd == 'cams3':
        from pc203.cams3 import main as run
    elif cmd == 'standalone':
        from pc203.standalone import main as run
    else:
        print(f'subcomando desconhecido: {cmd!r}\n')
        print(__doc__)
        sys.exit(2)
    run(rest)


if __name__ == '__main__':
    main()
