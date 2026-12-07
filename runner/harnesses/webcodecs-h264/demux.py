#!/usr/bin/env python3
"""Demux MP4/H.264 into WebCodecs EncodedVideoChunk manifest + config.

Usage: demux.py <input.mp4> <output_dir> [--codec CODEC] [--avc-format avc|annexb]
"""
import argparse
import json
import pathlib
import subprocess
import sys


def parse_args(argv):
    p = argparse.ArgumentParser(description="Demux MP4/H.264 for WebCodecs probe")
    p.add_argument("input", type=pathlib.Path, help="input MP4/MOV file")
    p.add_argument("output", type=pathlib.Path, help="output directory")
    p.add_argument(
        "--codec",
        default=None,
        help="override codec string (default: derived from avcC)",
    )
    p.add_argument(
        "--avc-format",
        choices=["avc", "annexb"],
        default="avc",
        help="WebCodecs avc format (default: avc)",
    )
    p.add_argument(
        "--max-chunks",
        type=int,
        default=None,
        help="only emit first N chunks",
    )
    return p.parse_args(argv)


def ffprobe_json(args, source):
    proc = subprocess.run(args, check=True, capture_output=True, text=True)
    return json.loads(proc.stdout).get("streams", [])


def main(argv=None):
    opts = parse_args(argv)
    source = opts.input
    output = opts.output
    output.mkdir(parents=True, exist_ok=True)
    packet_dir = output / "chunks"
    packet_dir.mkdir(exist_ok=True)

    stream_probe = subprocess.run(
        [
            "ffprobe", "-v", "error", "-select_streams", "v:0",
            "-show_entries", "stream=width,height,pix_fmt",
            "-of", "json", str(source),
        ],
        check=True, capture_output=True, text=True,
    )
    streams = json.loads(stream_probe.stdout).get("streams", [])
    if not streams:
        raise SystemExit("no video streams")
    stream_info = streams[0]
    width = int(stream_info["width"])
    height = int(stream_info["height"])

    packet_probe = subprocess.run(
        [
            "ffprobe", "-v", "error", "-select_streams", "v:0",
            "-show_entries", "packet=pts_time,duration_time,pos,size,flags",
            "-of", "json", str(source),
        ],
        check=True, capture_output=True, text=True,
    )
    packets = json.loads(packet_probe.stdout).get("packets", [])

    movie = source.read_bytes()
    avcc_offset = movie.find(b"avcC")
    if avcc_offset < 4:
        raise SystemExit("avcC not found")
    box_size = int.from_bytes(movie[avcc_offset - 4:avcc_offset], "big")
    if box_size < 9 or avcc_offset - 4 + box_size > len(movie):
        raise SystemExit("invalid avcC box")
    config = movie[avcc_offset + 4:avcc_offset - 4 + box_size]
    (output / "config.bin").write_bytes(config)

    if opts.codec:
        codec_string = opts.codec
    else:
        profile = config[1]
        compat = config[2]
        level = config[3]
        codec_string = f"avc1.{profile:02x}{compat:02x}{level:02x}"

    manifest = []
    for index, packet in enumerate(packets):
        if opts.max_chunks is not None and index >= opts.max_chunks:
            break
        position = int(packet["pos"])
        size = int(packet["size"])
        name = f"{index:04d}.bin"
        sample = movie[position:position + size]
        is_key = "K" in packet.get("flags", "")
        (packet_dir / name).write_bytes(sample)
        manifest.append({
            "file": f"{output.name}/chunks/{name}",
            "timestamp": round(float(packet["pts_time"]) * 1_000_000),
            "duration": round(float(packet.get("duration_time", "0.04")) * 1_000_000),
            "type": "key" if is_key else "delta",
        })

    if manifest and manifest[0]["type"] != "key":
        print("WARN: first packet is not a keyframe; decoder may fail", file=sys.stderr)

    meta = {
        "codec": codec_string,
        "codedWidth": width,
        "codedHeight": height,
        "chunkCount": len(manifest),
        "firstKey": manifest[0]["type"] == "key" if manifest else False,
        "avcFormat": opts.avc_format,
    }
    (output / "manifest.json").write_text(
        json.dumps({"meta": meta, "chunks": manifest}), encoding="utf-8"
    )
    print(
        f"CODEC={codec_string} WIDTH={width} HEIGHT={height} "
        f"PACKETS={len(manifest)} CONFIG_LEN={len(config)} AVC={opts.avc_format}"
    )


if __name__ == "__main__":
    main()
