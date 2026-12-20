#!/usr/bin/env python3
"""
PC203 — single entry point.

Usage:
  python run.py cams3      [--rtsp-base URL] [--fps N] [--lib .so]   # 3 lenses -> 3 RTSP feeds
  python run.py standalone [--rtsp URL]      [--fps N] [--lib .so]   # 1 RTSP feed

The vendor lib comes from PWSDK_LIB (env) or --lib. The camera credentials live in
credentials.json in the project root (copy it from credentials.example.json). See README.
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
        print(f'unknown subcommand: {cmd!r}\n')
        print(__doc__)
        sys.exit(2)
    run(rest)


if __name__ == '__main__':
    main()
