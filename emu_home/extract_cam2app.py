#!/usr/bin/env python3
import argparse
import struct
import subprocess


MAGIC = b"\xcc\xdd\xee\xff"


def tshark_fields(pcap, display_filter):
    cmd = [
        "tshark",
        "-n",
        "-r",
        pcap,
        "-Y",
        display_filter,
        "-T",
        "fields",
        "-E",
        "separator=\t",
        "-e",
        "tcp.stream",
        "-e",
        "ip.src",
        "-e",
        "tcp.seq_raw",
        "-e",
        "tcp.payload",
    ]
    result = subprocess.run(cmd, check=True, capture_output=True, text=True)
    return result.stdout


def reassemble_segments(output):
    segments = {}
    for line in output.splitlines():
        fields = line.split("\t")
        if len(fields) < 4 or not fields[3]:
            continue
        stream = fields[0]
        source = fields[1]
        seq = int(fields[2])
        payload = bytes.fromhex(fields[3])
        segments.setdefault((stream, source), {})[seq] = payload

    reassembled = {}
    for key, seq_map in segments.items():
        base = min(seq_map)
        stream = bytearray()
        for seq in sorted(seq_map):
            payload = seq_map[seq]
            pos = seq - base
            if pos < 0:
                continue
            needed = pos + len(payload)
            if needed > len(stream):
                stream.extend(b"\x00" * (needed - len(stream)))
            stream[pos:needed] = payload
        reassembled[key] = bytes(stream)
    return reassembled


def parse_messages(data):
    messages = []
    pos = 0
    while pos + 20 <= len(data):
        magic_pos = data.find(MAGIC, pos)
        if magic_pos < 0:
            break
        if magic_pos + 20 > len(data):
            break
        total = struct.unpack_from("<I", data, magic_pos + 12)[0]
        if total < 20 or magic_pos + total > len(data):
            pos = magic_pos + 1
            continue
        messages.append(data[magic_pos:magic_pos + total])
        pos = magic_pos + total
    return messages


def main():
    parser = argparse.ArgumentParser(
        description="Extrai mensagens 0x9c45 de um PCAP para cam2app.bin"
    )
    parser.add_argument("pcap")
    parser.add_argument("-o", "--output", default="cam2app.bin")
    parser.add_argument("--stream", type=int)
    args = parser.parse_args()

    stream_filter = f" && tcp.stream=={args.stream}" if args.stream is not None else ""
    output = tshark_fields(
        args.pcap,
        f"tcp.payload && tcp.len>0{stream_filter}",
    )
    reassembled = reassemble_segments(output)

    candidates = []
    for key, data in reassembled.items():
        messages = parse_messages(data)
        video_count = sum(
            1 for message in messages
            if struct.unpack_from("<H", message, 4)[0] == 0x9C45
        )
        if video_count:
            candidates.append((video_count, key, data, messages))

    if not candidates:
        raise SystemExit("Nenhuma mensagem 0x9c45 encontrada.")

    candidates.sort(reverse=True, key=lambda item: item[0])
    video_count, (stream, source), data, messages = candidates[0]
    video_messages = [
        message for message in messages
        if struct.unpack_from("<H", message, 4)[0] == 0x9C45
    ]
    with open(args.output, "wb") as file:
        file.write(b"".join(video_messages))

    print("PCAP:", args.pcap)
    print("TCP stream:", stream)
    print("Origem:", source)
    print("Mensagens 0x9c45:", len(video_messages))
    print("Arquivo:", args.output)
    print("Tamanho:", sum(len(message) for message in video_messages), "bytes")


if __name__ == "__main__":
    main()
