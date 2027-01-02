#!/usr/bin/env python3 / GRTC Voice Bot.
import asyncio
from collections import deque
import threading
import time
import os
import json
import random
import shutil
import tempfile
import socket
import struct
import subprocess
import opuslib
import edge_tts
from typing import Dict, Optional, Tuple, List

from urllib.parse import urlparse
from flask import Flask, request, jsonify
from ReQAPI import (
    AES_CBC128, pb_encode, FreeFireAPI, ProtoBuf,
    OB56_KEY, OB56_IV, OB_VERSION, UNITY_VERSION, UNITY_USER_AGENT,
)
from GPackGEN import GPackGEN

# Nova packet/API helpers (ported from the supplied TCP1 source).
import DIABLO_NovaCore as Nova
from DIABLO_CosmicCodec import Emote_k

import requests
from datetime import datetime

CLIENT_SECRET = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"

#Guest Token
def get_guest_token(uid: str, password: str) -> Tuple[Optional[str], Optional[str]]:
    url = "https://100067.connect.garena.com/oauth/guest/token/grant"
    headers = {
        "Host": "100067.connect.garena.com",
        "User-Agent": "GarenaMSDK/5.5.0P1(SM-G998B;Android 13;en-US;USA;)",
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept-Encoding": "gzip, deflate",
        "Connection": "close",
        "If-Modified-Since": datetime.now().strftime("%a, %d %b %Y %H:%M:%S GMT"),
    }
    payload = {
        "uid": uid, "password": password,
        "response_type": "token", "client_type": "2",
        "client_secret": CLIENT_SECRET, "client_id": "100067",
    }
    try:
        resp = requests.post(url, headers=headers, data=payload, timeout=10)
        data = resp.json()
        if 'access_token' in data:
            return data['access_token'], data['open_id']
        print(f"[{uid}] Token Error: {data.get('error')}")
        return None, None
    except Exception as e:
        print(f"[{uid}] Net Error: {e}")
        return None, None

def dump_hex(tag: str, data: bytes):
    print(f"\n{'='*60}")
    print(f"  {tag}  ({len(data)} bytes)")
    print(f"{'='*60}")
    for i in range(0, len(data), 16):
        chunk = data[i:i+16]
        hex_part  = ' '.join(f'{b:02X}' for b in chunk)
        ascii_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        print(f"  {i:04X}  {hex_part:<48}  |{ascii_part}|")
    print(f"{'='*60}\n")

def normalize_keys(d):
    if isinstance(d, dict):
        return {str(k): normalize_keys(v) for k, v in d.items()}
    if isinstance(d, list):
        return [normalize_keys(i) for i in d]
    return d

def parse_results(parsed_results):
    from protobuf_decoder.protobuf_decoder import Parser
    result_dict = {}
    for result in parsed_results:
        if result.field not in result_dict:
            result_dict[result.field] = []
        field_data = {}
        if result.wire_type in ["varint", "string", "bytes"]:
            field_data = result.data
        elif result.wire_type == "length_delimited":
            field_data = parse_results(result.data.results)
        result_dict[result.field].append(field_data)
    return {
        key: value[0] if len(value) == 1 else value for key, value in result_dict.items()
    }

APP_ID = "FFD58FB4F76F648C2A5E21EBCFA3AAE81B4C9B7D97"
VOICE_DISPATCHERS = [("148.222.67.12", 6674), ("148.222.82.60", 6674)]
VOICE_UUID = "549d9699-0c7f-4b19-89c5-4f5b56ea9708"
UDP_TOKEN = 0x6050BE7E
UDP_HELLO_K = bytes.fromhex("e4060000")
UDP_SILENCE = b"\x48"


def _voice_device_id(region: str = "BD") -> str:
    reg = str(region or "BD").upper()
    return f"{APP_ID}{reg}"


def _vi(n: int) -> bytes:
    o = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        o.append(b | (0x80 if n else 0))
        if not n:
            return bytes(o)


def _vs(f: int, v) -> bytes:
    b = v.encode() if isinstance(v, str) else v
    return _vi((f << 3) | 2) + _vi(len(b)) + b


def _vn(f: int, v: int) -> bytes:
    return _vi(f << 3) + _vi(int(v))


def _voice_inner(cmd_type: int, device_id: str) -> bytes:
    return (
        _vn(1, cmd_type) + _vn(2, 11) + _vn(3, 1) + _vs(4, "samsung") + _vs(5, "14")
        + _vn(6, 562135118) + _vs(7, "armeabi-v7a") + _vs(8, "") + _vs(9, VOICE_UUID)
        + _vs(10, device_id[:42]) + _vs(11, "voice") + _vs(12, "SM-E135F")
        + _vn(13, 1) + _vs(14, "exynos850")
    )


def built_voice_server_packet(chat_id: str, region: str = "BD") -> bytes:
    device_id = _voice_device_id(region)
    inner = _voice_inner(17, device_id)
    body = _vs(1, f"{device_id}_{chat_id}") + _vs(2, inner) + _vn(3, 2) + _vs(4, "ie")
    return struct.pack(">I", len(body)) + body


def built_voice_auth_packet(chat_id: str, uid: int, region: str = "BD") -> bytes:
    device_id = _voice_device_id(region)
    inner = _voice_inner(7, device_id)
    body = (
        _vs(1, inner) + _vs(2, f"{device_id}_{chat_id}") + _vn(4, 5) + _vn(5, 1) + _vn(6, 1104)
        + _vn(7, 0) + _vn(8, 0) + _vn(10, 1) + _vs(11, str(uid)) + _vn(12, 0) + _vn(14, 0) + _vn(16, 1)
    )
    return struct.pack(">I", len(body)) + body


def built_voice_ping_packet(session: int, region: str = "BD") -> bytes:
    device_id = _voice_device_id(region)
    inner = _voice_inner(9, device_id)
    body = _vs(1, inner) + _vn(2, int(session))
    return struct.pack(">I", len(body)) + body


def built_voice_bin_packet(session: int, uid: int, chat_id: str, server_ip: str, port: int, stamp: int, region: str = "BD") -> bytes:
    device_id = _voice_device_id(region)
    s16 = lambda x: (lambda b: struct.pack(">H", len(b)) + b)(x.encode() if isinstance(x, str) else x)
    body = (
        bytes.fromhex("feffff7f04b50001")
        + s16(VOICE_UUID)
        + s16(device_id[:42])
        + s16(device_id[42:] + "_" + str(chat_id))
        + s16(str(uid))
        + b"\x00\x00\x00\x00"
        + struct.pack(">H", int(session))
        + s16("0.0.0.0")
        + s16(server_ip)
        + b"\x00\x00"
        + struct.pack(">H", int(port))
        + struct.pack(">I", stamp & 0xFFFFFFFF)
        + b"\x00\x00\x00\x00"
    )
    return struct.pack(">I", len(body)) + body


def built_voice_type30_packet(session: int, chat_id: str, value: int = 1073121296, region: str = "BD") -> bytes:
    device_id = _voice_device_id(region)
    inner = _voice_inner(0x1E, device_id)
    body = _vs(1, inner) + _vn(2, int(session)) + _vs(3, f"{device_id}_{chat_id}") + _vn(4, int(value))
    return struct.pack(">I", len(body)) + body


def built_voice_join_batch(session: int, uid: int, chat_id: str, region: str = "BD") -> bytes:
    device_id = _voice_device_id(region)
    frame = lambda b: struct.pack(">I", len(b)) + b
    session = int(session)
    pkt_a = frame(_vs(1, _voice_inner(0x18, device_id)) + _vn(2, session) + _vs(3, str(uid)) + _vn(4, 0) + _vn(5, 0))
    pkt_b = frame(_vs(1, _voice_inner(0x18, device_id)) + _vn(2, session) + _vs(3, str(uid)) + _vn(4, 1) + _vn(5, 0))
    pkt_c = frame(
        _vs(1, _voice_inner(0x23, device_id)) + _vn(2, session) + _vs(3, f"{device_id}_{chat_id}")
        + _vn(4, 0) + _vn(5, 2**64 - 1) + _vn(6, 1)
    )
    return pkt_a + pkt_b + pkt_c


def built_voice_all_packet(session: int, chat_id: str, region: str = "BD") -> bytes:
    device_id = _voice_device_id(region)
    body = _vs(1, _voice_inner(0x37, device_id)) + _vn(2, int(session)) + _vs(3, f"{device_id}_{chat_id}") + _vs(4, "all")
    return struct.pack(">I", len(body)) + body


def built_udp_hello(session: int, token: int = UDP_TOKEN) -> bytes:
    return bytes([0x71, 0, 0, 0]) + UDP_HELLO_K + struct.pack(">II", token, int(session))


def built_udp_audio(seq: int, ts: int, session: int, opus_frame: bytes, ssrc: int) -> bytes:
    return b"\x41\x6f" + struct.pack(">HIII", seq & 0xFFFF, ts & 0xFFFFFFFF, ssrc & 0xFFFFFFFF, int(session)) + opus_frame


async def _opus_frames_from_ogg(data: bytes) -> List[bytes]:
    pk, cur, p = [], b"", 0
    while p + 27 <= len(data) and data[p:p + 4] == b"OggS":
        n = data[p + 26]
        seg = data[p + 27:p + 27 + n]
        q = p + 27 + n
        if q + sum(seg) > len(data):
            break
        for length in seg:
            cur += data[q:q + length]
            q += length
            if length < 255:
                pk.append(cur)
                cur = b""
        p = q
    return pk[2:]


async def opus_frames_from_bytes(audio_data: bytes, bitrate: str = "64k", volume: float = 1.0) -> List[bytes]:
    """Decode in-memory TTS audio and encode Opus without temporary-file I/O."""
    if not audio_data:
        return []
    proc = await asyncio.create_subprocess_exec(
        "ffmpeg", "-hide_banner", "-loglevel", "error", "-i", "pipe:0", "-vn",
        "-ac", "1", "-ar", "48000",
        "-af", f"volume={max(0.1, min(2.0, float(volume))):.2f}",
        "-c:a", "libopus", "-application", "audio", "-frame_duration", "20",
        "-b:a", bitrate, "-cutoff", "20000", "-f", "ogg", "pipe:1",
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE
    )
    data, err = await proc.communicate(input=audio_data)
    if proc.returncode != 0 or not data:
        print(f"[AUDIO] in-memory ffmpeg failed: {err.decode(errors='ignore')[:200]}")
        return []
    return await _opus_frames_from_ogg(data)


async def edge_tts_to_opus_frames(text: str, voice: str, rate: str = "+0%", pitch: str = "+0Hz", volume: float = 1.0) -> List[bytes]:
    """Generate speech in memory and convert directly to Opus frames."""
    chunks = bytearray()
    async for event in edge_tts.Communicate(text, voice, rate=rate, pitch=pitch).stream():
        if event.get("type") == "audio":
            chunks.extend(event.get("data", b""))
    return await opus_frames_from_bytes(bytes(chunks), volume=volume)


async def opus_frames_from_file(path: str, bitrate: str = "64k", volume: float = 1.0) -> List[bytes]:
    if not os.path.exists(path):
        print(f"[AUDIO] File not found: {path}")
        return []
    proc = await asyncio.create_subprocess_exec(
        "ffmpeg", "-loglevel", "error", "-i", path, "-vn", "-ac", "1", "-ar", "48000",
        "-af", f"volume={max(0.1, min(2.0, float(volume))):.2f}",
        "-c:a", "libopus", "-application", "audio", "-frame_duration", "20",
        "-b:a", bitrate, "-cutoff", "20000", "-f", "ogg", "pipe:1",
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    data, err = await proc.communicate()
    if proc.returncode != 0 or not data:
        print(f"[AUDIO] ffmpeg failed: {err.decode(errors='ignore')[:200]}")
        return []
    return await _opus_frames_from_ogg(data)

def _clean_track_title(raw: str, max_len: int = 26) -> str:
    """Shorten YouTube titles cleanly for Free Fire's narrow in-game chat box."""
    import re
    s = str(raw or "Unknown").strip()
    s = re.sub(r'["\'`]+', "", s)
    s = re.sub(r'\([^)]*(?:official|lyric|audio|video|hd|4k|8k|full\s*song|slowed|reverb|status)[^)]*\)', '', s, flags=re.I)
    s = re.sub(r'\[[^\]]*(?:official|lyric|audio|video|hd|4k|8k|full\s*song)[^\]]*\]', '', s, flags=re.I)
    if "|" in s:
        parts = [p.strip() for p in s.split("|") if p.strip()]
        ascii_parts = [p for p in parts if any("a" <= c.lower() <= "z" for c in p)]
        s = ascii_parts[0] if ascii_parts else parts[0]
    s = re.sub(r'\s+', ' ', s).strip(" -|/,.")
    if len(s) > max_len:
        cut = s[:max_len].rstrip(" -|/,(")
        if " " in cut and len(cut) > 12:
            cut = cut.rsplit(" ", 1)[0]
        s = cut.rstrip(" -|/,(")
    return s or "Track"


class VoiceUDP:
    def __init__(self, ip: str, port: int, session: int, idle_silence: bool = True):
        self.ip, self.port, self.session = ip, int(port), int(session)
        self.idle_silence = idle_silence
        self.ssrc = random.getrandbits(32)
        self.start_ts = random.randint(0x10000000, 0x3FFFFFFF)
        self.ts = self.start_ts
        self.seq = random.getrandbits(16)
        self.transport = None
        self.task = None
        self.hello_ev = asyncio.Event()
        self.rx_count = 0
        self.queue = deque()
        self.stats = {}
        self.is_running = False
        self.paused = False
        self.audio_frames = None
        self.frame_index = 0
        self.gf_voice_frame_ids = {}
        self.mimic_queue = deque(maxlen=100)
        self.voice_mimic_enabled = False
        self.voice_reply_enabled = False
        self.voice_text_enabled = False
        self.text_reply_callback = None
        self.voice_reply_packets = asyncio.Queue(maxsize=500)
        self.voice_reply_task = None

    def _rx(self, data: bytes):
        self.rx_count += 1
        if data[:1] == b"\x71":
            self.hello_ev.set()
            print(f"[UDP] RX hello echo OK ({len(data)}B)")
            return
        if len(data) >= 16 and data[0] == 0x41:
            ssrc, sess = struct.unpack(">II", data[8:16])
            if ssrc == self.ssrc or sess == self.session:
                return
            payload = data[16:]
            st = self.stats.setdefault(sess, [0, 0])
            st[0] += 1
            if len(payload) > 1:
                st[1] += 1
                if st[1] == 1:
                    print(f"[UDP] First SPEECH frame from session={sess} ssrc={ssrc:08x} ({len(payload)}B)")
                # Live voice mimic: replay received Opus frames as the bot's own
                # outgoing voice. Keep a bounded buffer so a busy room cannot grow
                # memory usage without limit.
                if self.voice_mimic_enabled:
                    self.mimic_queue.append(bytes(payload))
                if (self.voice_reply_enabled or self.voice_text_enabled) and not self.voice_reply_packets.full():
                    self.voice_reply_packets.put_nowait((sess, bytes(payload)))

    async def hello(self, tries: int = 3, wait: float = 1.0) -> bool:
        outer = self
        class _Proto(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                outer._rx(data)
        loop = asyncio.get_running_loop()
        self.transport, _ = await loop.create_datagram_endpoint(_Proto, remote_addr=(self.ip, self.port))
        for _ in range(tries):
            pkt = built_udp_hello(self.session)
            self.transport.sendto(pkt)
            print(f"[UDP] TX hello -> {self.ip}:{self.port}")
            try:
                await asyncio.wait_for(self.hello_ev.wait(), wait)
                return True
            except asyncio.TimeoutError:
                pass
        print("[UDP] Warning: hello echo timeout (UDP may still work)")
        return False

    def start_stream(self):
        if self.task is None:
            self.is_running = True
            self.task = asyncio.create_task(self._run())
        if self.voice_reply_task is None or self.voice_reply_task.done():
            self.voice_reply_task = asyncio.create_task(self._voice_reply_worker())

    async def _voice_reply_worker(self):
        """Decode incoming Opus, detect a pause, then ask Gemini and speak back."""
        decoders = {}
        buffers = {}
        last_voice = {}
        while self.is_running:
            try:
                sess, packet = await asyncio.wait_for(self.voice_reply_packets.get(), timeout=0.5)
                decoder = decoders.get(sess)
                if decoder is None:
                    decoder = opuslib.Decoder(48000, 1)
                    decoders[sess] = decoder
                pcm = None
                decode_error = None
                for frame_size in (960, 1920, 2880, 480, 120):
                    try:
                        pcm = decoder.decode(packet, frame_size, False)
                        if pcm:
                            break
                    except Exception as exc:
                        decode_error = exc
                if not pcm:
                    if decode_error:
                        print(f"[VOICE REPLY] Opus decode skipped: {type(decode_error).__name__}")
                    continue
                if not pcm:
                    continue
                import array
                samples = array.array("h")
                samples.frombytes(pcm)
                peak = max((abs(v) for v in samples), default=0)
                if peak >= 180:
                    buffers.setdefault(sess, bytearray()).extend(pcm)
                    last_voice[sess] = time.monotonic()
                elif sess in buffers and buffers[sess]:
                    buffers[sess].extend(pcm)
                now = time.monotonic()
                if sess in buffers and buffers[sess] and now - last_voice.get(sess, now) >= 1.0:
                    audio_pcm = bytes(buffers.pop(sess))
                    last_voice.pop(sess, None)
                    if len(audio_pcm) >= 48000:  # at least 0.5s
                        asyncio.create_task(self._answer_voice_audio(audio_pcm, text_only=self.voice_text_enabled))
            except asyncio.TimeoutError:
                now = time.monotonic()
                for sess in list(buffers):
                    if now - last_voice.get(sess, now) >= 1.0:
                        audio_pcm = bytes(buffers.pop(sess))
                        last_voice.pop(sess, None)
                        if len(audio_pcm) >= 48000:
                            asyncio.create_task(self._answer_voice_audio(audio_pcm, text_only=self.voice_text_enabled))
            except asyncio.CancelledError:
                break
            except Exception as exc:
                print(f"[VOICE REPLY] capture error: {type(exc).__name__}: {exc}")

    async def _answer_voice_audio(self, pcm_audio: bytes, text_only: bool = False):
        if not (self.voice_reply_enabled or self.voice_text_enabled) or not self.is_running:
            return
        try:
            import io, wave, base64
            wav_buffer = io.BytesIO()
            with wave.open(wav_buffer, "wb") as wav:
                wav.setnchannels(1)
                wav.setsampwidth(2)
                wav.setframerate(48000)
                wav.writeframes(pcm_audio)
            wav_bytes = wav_buffer.getvalue()
            encoded = base64.b64encode(wav_bytes).decode("ascii")

            # Voice credentials are intentionally isolated from apis.txt,
            # which is used by the existing /gf feature.
            voice_keys = {"GEMINI_API_KEY": [], "GROQ_API_KEY": [], "DEEPSEEK_API_KEY": []}
            voice_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "Voice_apis.txt")
            for key_file in ("/etc/secrets/Voice_apis.txt", voice_file):
                try:
                    with open(key_file, "r", encoding="utf-8") as f:
                        for raw_line in f:
                            line = raw_line.strip()
                            if not line or line.startswith("#") or "=" not in line:
                                continue
                            name, values = line.split("=", 1)
                            name = name.strip().upper()
                            if name in voice_keys:
                                voice_keys[name].extend(
                                    item.strip().strip('"').strip("'")
                                    for item in values.replace(",", "\n").splitlines()
                                    if item.strip()
                                )
                except OSError:
                    pass

            for env_name, target in (
                ("GEMINI_API_KEYS", "GEMINI_API_KEY"),
                ("GEMINI_API_KEY", "GEMINI_API_KEY"),
                ("GROQ_API_KEYS", "GROQ_API_KEY"),
                ("GROQ_API_KEY", "GROQ_API_KEY"),
                ("DEEPSEEK_API_KEYS", "DEEPSEEK_API_KEY"),
                ("DEEPSEEK_API_KEY", "DEEPSEEK_API_KEY"),
            ):
                voice_keys[target].extend(
                    x.strip() for x in os.getenv(env_name, "").replace(",", "\n").splitlines() if x.strip()
                )
            for name in voice_keys:
                voice_keys[name] = list(dict.fromkeys(voice_keys[name]))

            prompt = (
                "Reply naturally to the speaker. Detect the language actually spoken and answer in that same language. "
                "Bengali speech: Bengali reply; English speech: English reply; Hindi speech: Hindi reply. "
                "For mixed speech, use the dominant language. Keep it brief, one or two sentences. "
                "Return only the spoken reply text, without labels."
            )
            answer = ""

            # 1) Gemini: accepts the original audio directly.
            gemini_keys = voice_keys["GEMINI_API_KEY"]
            for key_index, key in enumerate(gemini_keys, 1):
                try:
                    def _list_models():
                        return requests.get(
                            "https://generativelanguage.googleapis.com/v1beta/models",
                            params={"key": key}, timeout=18
                        )
                    model_response = await asyncio.to_thread(_list_models)
                    model_names = []
                    if model_response.ok:
                        for item in model_response.json().get("models", []):
                            if "generateContent" in item.get("supportedGenerationMethods", []):
                                name = item.get("name", "")
                                if name.startswith("models/"):
                                    model_names.append(name.split("/", 1)[1])
                    else:
                        print(f"[VOICE REPLY] Gemini key {key_index} model list HTTP {model_response.status_code}")

                    preferred = ["gemini-2.5-flash", "gemini-2.0-flash"]
                    available = [m for m in preferred if m in model_names]
                    available.extend(m for m in model_names if "flash" in m.lower() and m not in available)
                    payload = {
                        "contents": [{"parts": [
                            {"text": prompt},
                            {"inline_data": {"mime_type": "audio/wav", "data": encoded}}
                        ]}],
                        "generationConfig": {"temperature": 0.65, "maxOutputTokens": 120}
                    }
                    for model in available[:4]:
                        try:
                            def _request(model_name=model):
                                return requests.post(
                                    f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent",
                                    params={"key": key}, json=payload, timeout=30
                                )
                            response = await asyncio.to_thread(_request)
                            if response.ok:
                                parts = response.json().get("candidates", [{}])[0].get("content", {}).get("parts", [])
                                answer = "".join(p.get("text", "") for p in parts).strip()
                                if answer:
                                    print(f"[VOICE REPLY] Gemini selected: {model}")
                                    break
                            else:
                                print(f"[VOICE REPLY] Gemini {model} HTTP {response.status_code}: {response.text[:140]}")
                        except Exception as exc:
                            print(f"[VOICE REPLY] Gemini {model} error: {type(exc).__name__}: {exc}")
                    if answer:
                        break
                except Exception as exc:
                    print(f"[VOICE REPLY] Gemini key {key_index} failed: {type(exc).__name__}: {exc}")

            # 2) Groq: Whisper transcribes the voice, then a chat model replies.
            transcript = ""
            groq_keys = voice_keys["GROQ_API_KEY"]
            for key_index, key in enumerate(groq_keys, 1):
                try:
                    def _transcribe():
                        return requests.post(
                            "https://api.groq.com/openai/v1/audio/transcriptions",
                            headers={"Authorization": f"Bearer {key}"},
                            files={"file": ("voice.wav", wav_bytes, "audio/wav")},
                            data={"model": "whisper-large-v3-turbo", "response_format": "json"},
                            timeout=35
                        )
                    stt_response = await asyncio.to_thread(_transcribe)
                    if not stt_response.ok:
                        print(f"[VOICE REPLY] Groq STT key {key_index} HTTP {stt_response.status_code}: {stt_response.text[:140]}")
                        continue
                    transcript = stt_response.json().get("text", "").strip()
                    if not transcript:
                        continue
                    print(f"[VOICE REPLY] Groq transcription received ({len(transcript)} chars)")
                    def _groq_chat():
                        return requests.post(
                            "https://api.groq.com/openai/v1/chat/completions",
                            headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
                            json={
                                "model": "openai/gpt-oss-20b",
                                "messages": [
                                    {"role": "system", "content": prompt},
                                    {"role": "user", "content": transcript}
                                ],
                                "temperature": 0.65,
                                "max_completion_tokens": 120
                            },
                            timeout=30
                        )
                    chat_response = await asyncio.to_thread(_groq_chat)
                    if chat_response.ok:
                        answer = chat_response.json()["choices"][0]["message"]["content"].strip()
                        if answer:
                            print("[VOICE REPLY] Groq GPT-OSS reply selected")
                            break
                    else:
                        print(f"[VOICE REPLY] Groq chat HTTP {chat_response.status_code}: {chat_response.text[:140]}")
                except Exception as exc:
                    print(f"[VOICE REPLY] Groq key {key_index} failed: {type(exc).__name__}: {exc}")

            # 3) DeepSeek is text-only here, so it uses Groq's transcript.
            if not answer and transcript:
                for key_index, key in enumerate(voice_keys["DEEPSEEK_API_KEY"], 1):
                    try:
                        def _deepseek_chat():
                            return requests.post(
                                "https://api.deepseek.com/chat/completions",
                                headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
                                json={
                                    "model": "deepseek-flash",
                                    "messages": [
                                        {"role": "system", "content": prompt},
                                        {"role": "user", "content": transcript}
                                    ],
                                    "max_tokens": 120,
                                    "thinking": {"type": "disabled"}
                                },
                                timeout=35
                            )
                        ds_response = await asyncio.to_thread(_deepseek_chat)
                        if ds_response.ok:
                            answer = ds_response.json()["choices"][0]["message"]["content"].strip()
                            if answer:
                                print("[VOICE REPLY] DeepSeek reply selected")
                                break
                        else:
                            # Insufficient balance is an expected account condition;
                            # keep it out of the live console to avoid noisy repeated logs.
                            if ds_response.status_code != 402:
                                print(f"[VOICE REPLY] DeepSeek key {key_index} HTTP {ds_response.status_code}: {ds_response.text[:140]}")
                    except Exception as exc:
                        print(f"[VOICE REPLY] DeepSeek key {key_index} failed: {type(exc).__name__}: {exc}")

            if not answer or not (self.voice_reply_enabled or self.voice_text_enabled):
                if not gemini_keys and not groq_keys:
                    print("[VOICE REPLY] Add Gemini or Groq keys to Voice_apis.txt; DeepSeek needs Groq transcription.")
                elif not transcript and not gemini_keys:
                    print("[VOICE REPLY] No provider could transcribe the voice.")
                return

            if text_only or self.voice_text_enabled:
                callback = self.text_reply_callback
                if callback:
                    await callback(answer[:700])
                    print(f"[VOICE TO TEXT] Text reply sent ({len(answer)} chars)")
                else:
                    print("[VOICE TO TEXT] No chat reply callback is configured.")
                return

            language = "en"
            if any("\u0980" <= ch <= "\u09ff" for ch in answer):
                language = "bn"
            elif any("\u0900" <= ch <= "\u097f" for ch in answer):
                language = "hi"
            voices = {
                "bn": "bn-BD-PradeepNeural",
                "hi": "hi-IN-MadhurNeural",
                "en": "en-US-ChristopherNeural",
            }
            frames = await edge_tts_to_opus_frames(answer[:350], voices[language], rate="+0%", pitch="+0Hz")
            if self.voice_reply_enabled and self.is_running and frames:
                self.queue.extend(frames)
                print(f"[VOICE REPLY] Spoken response queued ({language}, {len(frames)} frames)")
        except Exception as exc:
            print(f"[VOICE REPLY] processing failed: {type(exc).__name__}: {exc}")

    async def _run(self):
        nxt = time.monotonic()
        speech_tx = 0
        try:
            while self.is_running:
                if self.paused:
                    frame = UDP_SILENCE if self.idle_silence else None
                elif self.voice_mimic_enabled and self.mimic_queue:
                    frame = self.mimic_queue.popleft()
                    speech_tx += 1
                elif self.queue:
                    frame = self.queue.popleft()
                    for _voice_ids in self.gf_voice_frame_ids.values():
                        _voice_ids.discard(id(frame))
                    if self.audio_frames is not None and self.frame_index < len(self.audio_frames):
                        self.frame_index += 1
                    speech_tx += 1
                    if speech_tx % 250 == 1:
                        print(f"[UDP] TX speech frame #{speech_tx} ({len(frame)}B, q={len(self.queue)})")
                else:
                    frame = UDP_SILENCE if self.idle_silence else None
                if frame is not None and self.transport is not None:
                    self.transport.sendto(built_udp_audio(self.seq, self.ts, self.session, frame, self.ssrc))
                    self.seq = (self.seq + 1) & 0xFFFF
                self.ts = (self.ts + 960) & 0xFFFFFFFF
                nxt += 0.02
                d = nxt - time.monotonic()
                if d > 0:
                    await asyncio.sleep(d)
                else:
                    nxt = time.monotonic()
        except asyncio.CancelledError:
            pass
        finally:
            self.is_running = False

    def stop_audio(self):
        self.queue.clear()
        self.audio_frames = None
        self.frame_index = 0

    def seek_audio(self, seconds: float):
        if self.audio_frames is None:
            return False, "No seekable music track is active."
        target = max(0, min(len(self.audio_frames), self.frame_index + int(seconds * 50)))
        self.frame_index = target
        self.queue.clear()
        self.queue.extend(self.audio_frames[target:])
        if target >= len(self.audio_frames):
            return True, "Reached the end of the track."
        return True, f"Moved to {target * 0.02:.1f}s."

    async def stop(self):
        self.is_running = False
        self.voice_reply_enabled = False
        self.voice_reply_packets = asyncio.Queue(maxsize=500)
        if self.voice_reply_task and not self.voice_reply_task.done():
            self.voice_reply_task.cancel()
            try: await self.voice_reply_task
            except Exception: pass
        self.voice_reply_task = None
        self.queue.clear()
        if self.task:
            self.task.cancel()
            try: await self.task
            except Exception: pass
            self.task = None
        if self.transport:
            self.transport.close()
            self.transport = None


async def send_voice_server(chat_id: str, region: str = "BD", timeout: float = 8.0) -> Optional[Dict]:
    def _decode(body: bytes):
        def _rv(d, p):
            r = s = 0
            while p < len(d):
                b = d[p]; p += 1
                r |= (b & 0x7F) << s
                if not (b & 0x80): return r, p
                s += 7
            raise ValueError("truncated varint")
        out, p = {}, 0
        while p < len(body):
            t, p = _rv(body, p)
            fn, wt = t >> 3, t & 7
            if wt == 0:
                v, p = _rv(body, p)
            elif wt == 2:
                l, p = _rv(body, p)
                v = body[p:p + l]; p += l
                try:
                    x = v.decode()
                    v = x if x.isprintable() else v
                except Exception:
                    pass
            else:
                raise ValueError(f"unsupported wire type {wt}")
            out[fn] = v
        return out

    pkt = built_voice_server_packet(chat_id, region)
    for host, port in VOICE_DISPATCHERS:
        writer = None
        try:
            print(f"[VOICE] Connecting dispatcher {host}:{port} | room={region}_{chat_id}")
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, int(port)), timeout)
            writer.write(pkt[:4]); await writer.drain()
            writer.write(pkt[4:]); await writer.drain()
            hdr = await asyncio.wait_for(reader.readexactly(4), timeout)
            n = struct.unpack(">I", hdr)[0]
            if n == 0 or n > 65535:
                continue
            body = await asyncio.wait_for(reader.readexactly(n), timeout)
            res = _decode(body)
            ip, prt = res.get(1), res.get(2)
            if isinstance(ip, str) and isinstance(prt, int):
                print(f"[VOICE] Redirect -> {ip}:{prt}")
                return res
        except Exception as e:
            print(f"[VOICE] Dispatcher {host}:{port} error: {e}")
        finally:
            if writer:
                writer.close()
                try: await writer.wait_closed()
                except Exception: pass
    return None


async def run_voice_session(bot, ip: str, port: int, chat_id: str, uid: int, audio_file: str = "s1.mp3", cleanup: bool = False, timeout: float = 8.0):
    region = str(getattr(bot, "region", "BD") or "BD").upper()

    def _rv(d, p):
        r = s = 0
        while p < len(d):
            b = d[p]; p += 1
            r |= (b & 0x7F) << s
            if not (b & 0x80): return r, p
            s += 7
        raise ValueError("truncated varint")

    def _decode(body):
        out, p = {}, 0
        while p < len(body):
            t, p = _rv(body, p)
            fn, wt = t >> 3, t & 7
            if wt == 0:
                v, p = _rv(body, p)
            elif wt == 2:
                l, p = _rv(body, p)
                raw = body[p:p + l]; p += l
                if not raw:
                    v = ""
                else:
                    try:
                        x = raw.decode()
                        if x.isprintable(): v = x
                        else: raise ValueError
                    except Exception:
                        try:
                            n = _decode(raw)
                            v = n if n else raw.hex()
                        except Exception:
                            v = raw.hex()
            else:
                raise ValueError(f"unsupported wire type {wt}")
            if fn in out:
                if not isinstance(out[fn], list):
                    out[fn] = [out[fn]]
                out[fn].append(v)
            else:
                out[fn] = v
        return out

    def _decode_bin(b):
        p = 8
        def s16():
            nonlocal p
            l = struct.unpack(">H", b[p:p + 2])[0]; p += 2
            v = b[p:p + l].decode(errors="ignore"); p += l
            return v
        d = {"type": "BIN", "uuid": s16(), "device42": s16(), "dev_chat": s16(), "uid": s16()}
        p += 4; d["session"] = struct.unpack(">H", b[p:p + 2])[0]; p += 2
        d["local_ip"] = s16(); d["server_ip"] = s16()
        p += 2; d["port"] = struct.unpack(">H", b[p:p + 2])[0]; p += 2
        d["stamp"] = struct.unpack(">I", b[p:p + 4])[0]
        return d

    async def rx(reader, t=None):
        t = t or timeout
        hdr = await asyncio.wait_for(reader.readexactly(4), t)
        n = struct.unpack(">I", hdr)[0]
        if n == 0 or n > 65535:
            raise ValueError(f"bad response length: {n}")
        body = await asyncio.wait_for(reader.readexactly(n), t)
        return _decode_bin(body) if body[:4] == b"\xfe\xff\xff\x7f" else _decode(body)

    async def tx(writer, pkt, name):
        writer.write(pkt[:4]); await writer.drain()
        writer.write(pkt[4:]); await writer.drain()
        print(f"[VOICE2] TX {name} ({len(pkt)}B)")

    now_stamp = lambda: int(time.time() * 1000) & 0xFFFFFFFF

    writer = None
    pump_task = None
    ping_task = None
    udp = None
    events = []

    try:
        print(f"[VOICE2] Connecting {ip}:{port} | chat_id={chat_id} | uid={uid}")
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, int(port)), timeout)

        await tx(writer, built_voice_auth_packet(chat_id, uid, region), "AUTH(type 7)")
        auth = await rx(reader)
        st_obj = auth.get(1) if isinstance(auth.get(1), dict) else {}
        auth_status = st_obj.get(2)
        session = auth.get(3)
        udp_port = auth.get(2)
        if not isinstance(session, int) or not isinstance(udp_port, int):
            print(f"[VOICE2] Invalid AUTH response: {auth}")
            return
        print(f"[VOICE2] status={auth_status} session={session} udp_port={udp_port}")

        async def pump():
            try:
                while True:
                    ev = await rx(reader, 30)
                    events.append(ev)
                    if isinstance(ev, dict):
                        if ev.get("type") == "BIN":
                            # RX event is still processed; omit noisy console output.
                            pass
                        else:
                            f1 = ev.get(1) if isinstance(ev.get(1), dict) else ev.get(1)
                            # RX event is still processed; omit noisy console output.
                            pass
            except (asyncio.CancelledError, asyncio.IncompleteReadError, asyncio.TimeoutError):
                pass
            except Exception as e:
                print(f"[VOICE2] Reader error: {e}")

        pump_task = asyncio.create_task(pump())

        def seen(typ):
            return any(isinstance(e, dict) and isinstance(e.get(1), dict) and e[1].get(1) == typ for e in events)

        async def wait_type(typ, t):
            end = time.time() + t
            while time.time() < end:
                if seen(typ): return True
                await asyncio.sleep(0.05)
            return False

        await tx(writer, built_voice_ping_packet(session, region), "PING(type 9)")
        await asyncio.sleep(0.1)
        await tx(writer, built_voice_bin_packet(session, uid, chat_id, ip, int(port), now_stamp(), region), "BIN(#8)")

        udp = VoiceUDP(ip, udp_port, session, idle_silence=True)
        udp.voice_mimic_enabled = bool(getattr(bot, "voice_mimic_enabled", False))
        udp.voice_reply_enabled = bool(getattr(bot, "voice_reply_enabled", False))
        await udp.hello()
        await asyncio.sleep(1.5)

        burst = (
            built_voice_type30_packet(session, chat_id, value=udp.start_ts, region=region)
            + built_voice_join_batch(session, uid, chat_id, region)
            + built_voice_all_packet(session, chat_id, region)
        )
        await tx(writer, burst, "0x1e + JOIN x3 + ALL")

        udp.start_stream()

        ok_1f = await wait_type(0x1F, 4.0)
        ok_24 = await wait_type(0x24, 4.0)
        ok_38 = await wait_type(0x38, 4.0)
        print(f"[VOICE2] Ready acks: 0x1f={ok_1f} 0x24={ok_24} 0x38={ok_38}")
        bot._active_voice_client = udp
        await tx(writer, built_voice_bin_packet(session, uid, chat_id, ip, int(port), now_stamp(), region), "BIN(#13)")

        if audio_file:
            await bot._play_file_into_udp(audio_file, cleanup=cleanup)

        print("[VOICE2] Voice active! Keep-alive PING running (5s).")

        async def ping_loop():
            try:
                while not writer.is_closing():
                    await asyncio.sleep(5)
                    await tx(writer, built_voice_ping_packet(session, region), "PING(type 9)")
            except asyncio.CancelledError:
                pass
            except Exception as e:
                print(f"[VOICE2] Ping error: {e}")

        ping_task = asyncio.create_task(ping_loop())
        while not pump_task.done():
            await asyncio.sleep(1)
        print("[VOICE2] Voice TCP connection closed by server.")

    except asyncio.CancelledError:
        pass
    except Exception as e:
        print(f"[VOICE2] Error: {e}")
    finally:
        if ping_task:
            ping_task.cancel()
        if udp:
            if bot._active_voice_client is udp:
                bot._active_voice_client = None
                bot._active_voice_room_id = None
            await udp.stop()
        if pump_task:
            pump_task.cancel()
        if writer:
            writer.close()
            try: await writer.wait_closed()
            except Exception: pass
        bot.busy = False


def trigger_music_pipeline(bot, gvoice_room_id, gvoice_squad_id, audio_file="s1.mp3", cleanup=False):
    async def _run():
        region = str(getattr(bot, "region", "BD") or "BD").upper()
        chat_id = str(gvoice_room_id)
        for _pfx in ("VN_", "BB_", "IDC1_", f"{region}_"):
            if chat_id.startswith(_pfx):
                chat_id = chat_id[len(_pfx):]
                break

        res = await send_voice_server(chat_id, region)
        if not res or not isinstance(res.get(1), str) or not isinstance(res.get(2), int):
            print("[VOICE] Failed to get voice server redirect")
            bot.busy = False
            return
        await bot._stop_voice_session()
        bot._voice_task = asyncio.create_task(
            run_voice_session(bot, res[1], res[2], chat_id, bot.account_uid, audio_file=audio_file, cleanup=cleanup)
        )

    if bot._main_loop and bot._main_loop.is_running():
        asyncio.run_coroutine_threadsafe(_run(), bot._main_loop)
    else:
        asyncio.create_task(_run())

def try_parse_voice_info(data: bytes, bot):
    if len(data) <= 3: return
    from protobuf_decoder.protobuf_decoder import Parser

    def find_squad_and_room(data_dict):
        if isinstance(data_dict, dict):
            if "5" in data_dict and isinstance(data_dict["5"], dict):
                f5 = data_dict["5"]
                s_id = f5.get("1") or data_dict.get("1")
                for try_key in ["14", "31", "33", "17", "16", "20"]:
                    r_id = f5.get(try_key)
                    if r_id and s_id:
                        r_id_str = str(r_id)
                        for pfx in ["VN_", "BB_", "IDC1_"]:
                            if r_id_str.startswith(pfx):
                                r_id_str = r_id_str[len(pfx):]
                                break
                        return s_id, r_id_str
            for k, v in data_dict.items():
                res = find_squad_and_room(v)
                if res[0] is not None: return res
        elif isinstance(data_dict, list):
            for item in data_dict:
                res = find_squad_and_room(item)
                if res[0] is not None: return res
        return None, None

    for header_len in range(3, 7):
        payload = data[header_len:]
        if not payload: continue
        try:
            pb = ProtoBuf(payload)
            parsed_data = pb.protobuf()
            squad_id, room_id_raw = find_squad_and_room(parsed_data)
            
            if room_id_raw:
                print(f"[SCANNER] Room ID: {room_id_raw}")
                # Keep the joined-team state in sync so music commands can use
                # the room discovered from the game packets (including invites).
                bot.current_room_id = str(room_id_raw)
                bot.current_squad_id = squad_id
                bot.current_squad_owner = getattr(bot, "_last_invite_owner", None) or squad_id or getattr(bot, "account_uid", None)
                trigger_music_pipeline(bot, str(room_id_raw), squad_id)
                return
        except Exception: pass

#
async def host_and_invite_once(bot, team_code: str, stay_in_team: bool = False):
    bot.run_count = getattr(bot, 'run_count', 0) + 1
    uid = bot.uid

    try:
        if not bot.online_writer or bot.online_writer.is_closing():
            return False, "Connection writer closed"
        if not bot.is_online:
            return False, "Bot is offline"

        while not bot.packet_queue.empty():
            try: bot.packet_queue.get_nowait()
            except: break

        # JOIN TEAMCODE
        join_pkt = bot.pgen.join_squad(team_code)
        bot.online_writer.write(join_pkt)
        await bot.online_writer.drain()

        print(f"[{uid}] Join sent for team {team_code}, waiting for response (5s)...")
        gvoice_room_id = None
        gvoice_squad_id = None
        raw_team_id = None
        owner_uid = bot.account_uid

        try:
            join_resp = await asyncio.wait_for(bot.packet_queue.get(), timeout=5.0)
            from protobuf_decoder.protobuf_decoder import Parser
            try:
                for hdr in range(3, 7):
                    try:
                        jr_raw = parse_results(Parser().parse(join_resp[hdr:].hex()))
                        jr = normalize_keys(jr_raw)
                        if "5" in jr and isinstance(jr["5"], dict):
                            f5 = jr["5"]
                            sq = f5.get("1")
                            if sq:
                                owner_uid = sq
                            for rk in ["17", "14", "31", "33"]:
                                rv = f5.get(rk)
                                if rv and (isinstance(rv, (int, str))):
                                    raw_team_id = str(rv)
                                    rv_str = raw_team_id
                                    for _pfx in ["VN_", "BB_", "IDC1_"]:
                                        if rv_str.startswith(_pfx):
                                            rv_str = rv_str[len(_pfx):]
                                            break
                                    if rv_str.isdigit() or "_" in rv_str:
                                        gvoice_room_id  = rv_str
                                        gvoice_squad_id = sq
                                        print(f"  [JOIN] room_id={gvoice_room_id} (field5.{rk})")
                                        break
                            if gvoice_room_id: break
                    except Exception: continue
            except Exception:
                pass

            if not gvoice_room_id:
                try_parse_voice_info(join_resp, bot)

        except asyncio.TimeoutError:
            print(f"[{uid}] Timeout 5s — no join response received")
            if not stay_in_team:
                return False, "Join response timeout"

        if gvoice_room_id and gvoice_squad_id:
            bot.current_room_id = gvoice_room_id
            bot.current_squad_id = gvoice_squad_id
            bot.current_squad_owner = owner_uid
            if raw_team_id:
                await bot._subscribe_team_chat(owner_uid, raw_team_id)
            print(f"[{uid}] Triggering GRTC Pipeline (room={gvoice_room_id})")
            trigger_music_pipeline(bot, gvoice_room_id, gvoice_squad_id)

        if not stay_in_team:
            await asyncio.sleep(0.5)
            leave_pkt = bot.pgen.leave_squad(bot.account_uid or 1)
            bot.online_writer.write(leave_pkt)
            await bot.online_writer.drain()
            print(f"[{uid}] Left squad (web-API mode)")

        return True, f"Joined team {team_code}"

    except Exception as e:
        return False, str(e)

#BotInstance
class BotInstance:
    def __init__(self, uid: str, password: str):
        self.uid = uid
        self.password = password
        self.key = None
        self.iv = None
        self.token = None
        self.jwt_token = None
        self.base_url = None
        self.account_uid = None
        self.region = None
        self.region_code = 25
        self.auto_accept_friend = True
        self._accepted_friends = set()
        self.online_writer = None
        self.online_reader = None
        self.chat_writer = None
        self.chat_reader = None
        self.keepalive_task = None
        self.chat_keepalive_task = None
        self.reconnect_task = None
        self._read_task = None
        self._chat_read_task = None
        self._active_voice_client = None
        self._voice_task = None
        self.is_online = False
        self.busy = False
        self.cooldown_until = 0
        self.lock = asyncio.Lock()
        self._stop_reconnect = False
        self.packet_queue = asyncio.Queue()
        self.run_count = 0
        self.pgen = None
        self._main_loop = None
        self.music_playlist = []
        self.spotify_playlist = []
        self.temp_search_results = []
        self.gf_enabled = set()
        self.bf_enabled = set()
        self.gfv_enabled = set()
        self.bfv_enabled = set()
        self.gf_languages = {}
        self.gf_character_pending = {}
        self.gf_characters = {}
        self.gf_display_names = {}
        self.gf_language_pending = set()
        self.gf_language_persona = {}
        self.gf_chats = {}
        self.gf_locks = {}
        self.gf_voice_generation = {}
        self.voice_mimic_enabled = False
        self.voice_reply_enabled = False
        self.gf_client = None
        self.gf_client_lock = asyncio.Lock()
        self.playlist_chat_id = None
        self.current_room_id = None
        self.current_squad_id = None
        self.current_squad_owner = None
        self.current_team_chat_id = None
        self._last_invite_owner = None
        self.has_played_welcome = False
        self.volume = 1.0
        self._evo_cycle_task = None
        self._lag_prank_task = None

    def _send_online_packet_threadsafe(self, pkt: bytes):
        if self._main_loop and self.online_writer and not self.online_writer.is_closing():
            async def _tx():
                try:
                    if self.online_writer and not self.online_writer.is_closing():
                        self.online_writer.write(pkt)
                        await self.online_writer.drain()
                except Exception:
                    pass
            asyncio.run_coroutine_threadsafe(_tx(), self._main_loop)

    async def _stop_voice_session(self):
        if self._active_voice_client is not None:
            try:
                await self._active_voice_client.stop()
            except Exception:
                pass
            self._active_voice_client = None
        if self._voice_task and not self._voice_task.done():
            self._voice_task.cancel()
            try:
                await asyncio.wait_for(asyncio.shield(self._voice_task), timeout=2.0)
            except Exception:
                pass
        self._voice_task = None

    async def _safe_close_connection(self):
        await self._stop_voice_session()
        for t in (self._read_task, self._chat_read_task, self.keepalive_task, self.chat_keepalive_task):
            if t and not t.done():
                t.cancel()
                try: await asyncio.wait_for(asyncio.shield(t), timeout=2.0)
                except: pass
        self._read_task = None
        self._chat_read_task = None
        self.keepalive_task = None
        self.chat_keepalive_task = None
        for w in (self.online_writer, self.chat_writer):
            if w and not w.is_closing():
                try:
                    w.close()
                    await asyncio.wait_for(w.wait_closed(), timeout=3.0)
                except: pass
        self.online_writer = None
        self.online_reader = None
        self.chat_writer = None
        self.chat_reader = None

    async def login_and_connect(self):
        self._main_loop = asyncio.get_running_loop()
        await self._safe_close_connection()

        def _do_auth():
            api = FreeFireAPI()
            return api.get(f"{self.uid}:{self.password}")

        login_result = await asyncio.get_event_loop().run_in_executor(None, _do_auth)
        if isinstance(login_result, dict) and "error" in login_result:
            self._stop_reconnect = True
            raise Exception(f"Account flagged/banned ({login_result['error']}) - reconnect stopped")
        if not login_result or login_result == "account not found":
            raise Exception("FreeFireAPI auth failed")

        self.account_uid = login_result["UserAccountUID"]
        self.key = bytes(login_result["key"])
        self.iv = bytes(login_result["iv"])
        self.jwt_token = login_result["UserAuthToken"]
        base_url = (login_result.get("BaseUrl") or "https://clientbp.ppmainecoonghj.com").strip()
        if base_url and not base_url.startswith(("http://", "https://")):
            base_url = "https://" + base_url
        self.base_url = base_url.rstrip("/")
        self.region = login_result["LockRegion"]
        self.region_code = int(login_result.get("RegionCode") or 25)
        online_ip   = login_result["GameServerAddress"]["onlineip"]
        online_port = login_result["GameServerAddress"]["onlineport"]
                
        auth_packet = bytes(login_result["UserAuthPacket"])
        logindata   = login_result["logindata"]

        jsdata = {
            "iv": login_result["iv"],
            "key": login_result["key"],
            "LockRegion": self.region,
            "UserNickName": login_result["UserNickName"],
            "ClientVersion": login_result["ClientVersion"],
        }
        self.pgen = GPackGEN(logindata, jsdata)

        reader, writer = await asyncio.open_connection(online_ip, int(online_port))
        writer.write(auth_packet)
        await writer.drain()
        ka_init = bytes.fromhex(f"02{self.region_code:02X}")
        writer.write(ka_init)
        await writer.drain()
        self.online_reader = reader
        self.online_writer = writer
        await asyncio.sleep(3.0)
        self.is_online = True
        print(f"[{self.uid[:8]}] TCP connected ✅")

        self._read_task     = asyncio.create_task(self._read_responses())
        self.keepalive_task = asyncio.create_task(self._delayed_keep_alive())

        chat_ip = login_result["GameServerAddress"].get("chatip")
        chat_port = login_result["GameServerAddress"].get("chatport")
        chat_auth_packet = bytes(login_result.get("UserChatAuthPacket") or b"")
        if chat_ip and chat_port and chat_auth_packet:
            try:
                c_reader, c_writer = await asyncio.open_connection(chat_ip, int(chat_port))
                c_writer.write(chat_auth_packet)
                await c_writer.drain()
                c_writer.write(ka_init)
                await c_writer.drain()
                self.chat_reader = c_reader
                self.chat_writer = c_writer
                self._chat_read_task = asyncio.create_task(self._read_chat_responses())
                self.chat_keepalive_task = asyncio.create_task(self._chat_keep_alive())
                print(f"[{self.uid[:8]}] CHAT connected ✅ ({chat_ip}:{chat_port})")
            except Exception as ce:
                print(f"[{self.uid[:8]}] CHAT connect skipped: {ce}")

    async def _delayed_keep_alive(self):
        ka_pkt = bytes.fromhex(f"02{self.region_code:02X}")
        while self.is_online:
            try:
                if self.online_writer and not self.online_writer.is_closing():
                    self.online_writer.write(ka_pkt)
                    await asyncio.wait_for(self.online_writer.drain(), timeout=3.0)
                await asyncio.sleep(3)
            except asyncio.CancelledError:
                break
            except Exception as e:
                print(f"[{self.uid[:8]}] KeepAlive error: {e}")
                self.is_online = False
                break

    async def _confirm_friend_request(self, target_uid: int):
        if not self.jwt_token or not self.base_url or not self.account_uid:
            return False
        if target_uid in self._accepted_friends:
            return True
        url = f"{self.base_url}/ConfirmFriendRequest"
        payload = AES_CBC128(
            pb_encode({1: int(target_uid), 2: int(self.account_uid)}),
            OB56_KEY,
            OB56_IV,
        )
        headers = {
            "Accept": "*/*",
            "Accept-Encoding": "deflate, gzip",
            "Authorization": f"Bearer {self.jwt_token}",
            "Content-Type": "application/x-www-form-urlencoded",
            "Host": urlparse(self.base_url).netloc,
            "ReleaseVersion": OB_VERSION,
            "User-Agent": UNITY_USER_AGENT,
            "X-GA": "v1 1",
            "X-GA-SV": str(int(time.time())),
            "X-Unity-Version": UNITY_VERSION,
        }

        def _post():
            return requests.post(url, data=payload, headers=headers, verify=False, timeout=8)

        try:
            resp = await asyncio.get_event_loop().run_in_executor(None, _post)
            if resp.status_code == 200:
                self._accepted_friends.add(target_uid)
                nick = ""
                try:
                    info = ProtoBuf(resp.content).protobuf()
                    nick = info.get("3") or ""
                except Exception:
                    pass
                print(f"[{self.uid[:8]}] [FRIEND ACCEPT] uid={target_uid} ({nick}) OK")
                return True
            print(f"[{self.uid[:8]}] [FRIEND ACCEPT] uid={target_uid} HTTP {resp.status_code}")
            return False
        except Exception as e:
            print(f"[{self.uid[:8]}] [FRIEND ACCEPT ERROR] uid={target_uid}: {e}")
            return False

    def _handle_incoming_friend_packet(self, payload: bytes) -> bool:
        """Detect incoming 0600 friend request packets and trigger auto-accept."""
        if not self.auto_accept_friend or not payload:
            return False
        try:
            decoded = ProtoBuf(payload).protobuf()
        except Exception:
            return False
        if not isinstance(decoded, dict):
            return False
        f1 = decoded.get("1")
        f2 = decoded.get("2")
        f4 = decoded.get("4")
        f5 = decoded.get("5")
        if (
            f1 == int(self.account_uid)
            and f2 == 6
            and f4 == 1
            and isinstance(f5, dict)
        ):
            target_uid = f5.get("1")
            f12 = f5.get("12")
            if (
                isinstance(target_uid, int)
                and target_uid > 0
                and target_uid != int(self.account_uid)
                and f12 == 8
            ):
                print(f"[{self.uid[:8]}] [ONLINE] Friend request from uid={target_uid} -> auto-accepting...")
                asyncio.create_task(self._confirm_friend_request(target_uid))
                return True
        return False

    async def _send_chat_reply(self, chat_id: int, chat_type: int, text: str):
        if not self.chat_writer or self.chat_writer.is_closing() or not self.pgen:
            return
        try:
            pkt = self.pgen.send_chat(chat_id, chat_type, text)
            self.chat_writer.write(pkt)
            await self.chat_writer.drain()
        except Exception as e:
            print(f"[{self.uid[:8]}] [CHAT SEND ERROR] {e}")

    async def _send_random_progress(self, reply_id: int, chat_type: int, label: str, stage: str):
        """Show a realistic, varied progress percentage at a completed processing stage."""
        ranges = {
            "start": (10, 20),
            "middle": (30, 60),
            "encode": (60, 90),
            "done": (100, 100),
        }
        low, high = ranges.get(stage, (10, 90))
        percent = random.randint(low, high)
        await self._send_chat_reply(
            reply_id, chat_type,
            f"[00FFFF]{label}: [FFFF00]{percent}%"
        )

    async def _play_welcome_voice(self):
        """Speak the JXE-style welcome once, after the voice UDP stream is ready."""
        if self.has_played_welcome:
            return
        udp = self._active_voice_client
        if udp is None or not getattr(udp, "is_running", False):
            return
        temp_mp3 = None
        try:
            fd, temp_mp3 = tempfile.mkstemp(prefix="diablo_welcome_", suffix=".mp3")
            os.close(fd)
            communicate = edge_tts.Communicate(
                "Welcome to DIABLOs Music Bot",
                "en-US-ChristopherNeural",
                rate="-10%",
                pitch="-15Hz",
            )
            await communicate.save(temp_mp3)
            frames = await opus_frames_from_file(temp_mp3, volume=self.volume)
            if frames and self._active_voice_client is udp and udp.is_running:
                udp.queue.extend(frames)
                self.has_played_welcome = True
                print(f"[{self.uid[:8]}] [WELCOME] Playing voice welcome ({len(frames)} frames)")
            else:
                print(f"[{self.uid[:8]}] [WELCOME] No voice frames generated")
        except Exception as e:
            print(f"[{self.uid[:8]}] [WELCOME TTS ERROR] {e}")
        finally:
            if temp_mp3 and os.path.exists(temp_mp3):
                try:
                    os.remove(temp_mp3)
                except Exception:
                    pass

    async def _say_voice_text(self, text: str, reply_id: int, chat_type: int):
        """Convert /say text to speech and play it in the active team voice room."""
        udp = self._active_voice_client
        if udp is None or getattr(udp, "transport", None) is None:
            await self._send_chat_reply(reply_id, chat_type, "[FF0000]Bot is not connected to a Team Voice room. Join a team first.")
            return
        if getattr(udp, "task", None) is None or udp.task.done():
            udp.task = None
            udp.is_running = False
            udp.start_stream()
        if not getattr(udp, "is_running", False):
            await self._send_chat_reply(reply_id, chat_type, "[FF0000]Voice audio sender is not running. Rejoin Team Voice and try again.")
            return
        try:
            await self._send_chat_reply(reply_id, chat_type, "[00FFFF]Generating voice...")
            frames = await edge_tts_to_opus_frames(
                text, "en-US-ChristopherNeural", rate="-5%", pitch="-5Hz",
                volume=self.volume
            )
            if not frames or self._active_voice_client is not udp or not udp.is_running:
                raise RuntimeError("voice frames unavailable")
            udp.queue.extend(frames)
            queued = len(frames)
            deadline = time.monotonic() + max(3.0, queued * 0.02 + 2.0)
            while udp.queue and time.monotonic() < deadline:
                if udp.task is None or udp.task.done() or not udp.is_running:
                    raise RuntimeError("voice UDP sender stopped before audio was transmitted")
                await asyncio.sleep(0.05)
            if udp.queue:
                raise RuntimeError(f"voice UDP sender stalled with {len(udp.queue)} frames pending")
            await self._send_chat_reply(reply_id, chat_type, f"[00FF00]Speaking: [00FFFF]{text[:120]}")
            print(f"[{self.uid[:8]}] [SAY] Transmitted {queued} voice frames")
        except Exception as e:
            print(f"[{self.uid[:8]}] [SAY TTS ERROR] {e}")
            await self._send_chat_reply(reply_id, chat_type, "[FF0000]Text-to-speech failed. Please try again.")

    async def _subscribe_team_chat(self, owner_uid: int, raw_team_id: str):
        if not self.chat_writer or self.chat_writer.is_closing() or not self.pgen or not raw_team_id:
            return
        try:
            pkt = self.pgen.auth_team_chat(owner_uid, raw_team_id)
            self.chat_writer.write(pkt)
            await self.chat_writer.drain()
            self.current_team_chat_id = str(raw_team_id)
            print(f"[{self.uid[:8]}] [CHAT] Team chat subscribed (owner={owner_uid} team={raw_team_id})")
            await self._send_chat_reply(owner_uid, 0, "[00D9FF]✦ STAY CONNECTED ✦\n[FFFFFF]YouTube: [00D9FF]DIABLO-UPDATES\n[FFFFFF]TikTok: [00D9FF]DIABLO_APIS\n[FFFFFF]Telegram: [00D9FF]DIABLO_APIS")
        except Exception as e:
            print(f"[{self.uid[:8]}] [TEAM CHAT AUTH ERROR] {e}")

    async def _search_youtube(self, query: str) -> List[Dict]:
        yt_cmd = shutil.which("yt-dlp") or "yt-dlp"
        try:
            proc = await asyncio.create_subprocess_exec(
                yt_cmd, f"ytsearch5:{query}", "--dump-json", "--flat-playlist", "--no-playlist",
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            stdout, _ = await proc.communicate()
            results = []
            for line in stdout.decode("utf-8", errors="ignore").strip().splitlines():
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    vid = data.get("id")
                    if not vid:
                        continue
                    results.append({
                        "id": vid,
                        "title": data.get("title", "Unknown"),
                        "channel": data.get("channel") or data.get("uploader") or "",
                        "url": f"https://www.youtube.com/watch?v={vid}",
                        "duration": data.get("duration_string", "?"),
                    })
                except Exception:
                    pass
            self.temp_search_results = results
            return results
        except Exception as e:
            print(f"[{self.uid[:8]}] [YT SEARCH ERROR] {e}")
            return []

    async def _play_file_into_udp(self, audio_file: str, cleanup: bool = False):
        try:
            frames = await opus_frames_from_file(audio_file, volume=self.volume)
        finally:
            if cleanup and os.path.exists(audio_file):
                try:
                    os.remove(audio_file)
                    parent_dir = os.path.dirname(audio_file)
                    if os.path.basename(parent_dir).startswith("musicff_"):
                        os.rmdir(parent_dir)
                except Exception:
                    pass
        if not frames:
            print(f"[{self.uid[:8]}] [AUDIO] No Opus frames produced for {audio_file}")
            return False
        udp = self._active_voice_client
        if udp is None or not getattr(udp, "is_running", False):
            return False
        udp.queue.clear()
        udp.audio_frames = frames
        udp.frame_index = 0
        udp.queue.extend(frames)
        print(f"[{self.uid[:8]}] [AUDIO] Queued {len(frames)} frames ({len(frames)*0.02:.1f}s)")
        return True

    async def _download_and_play_youtube(self, url: str, title: str, reply_id: int, chat_type: int):
        # Reuse cached MP3 files stored on playlist entries.
        target_mp3 = next(
            (item.get("audio_file") for item in self.music_playlist
             if item.get("url") == url and item.get("audio_file") and os.path.isfile(item.get("audio_file"))),
            None
        )
        tmp_dir = None
        try:
            if not target_mp3:
                yt_cmd = shutil.which("yt-dlp") or "yt-dlp"
                tmp_dir = tempfile.mkdtemp(prefix="musicff_")
                out_tmpl = os.path.join(tmp_dir, "track.%(ext)s")
                target_mp3 = os.path.join(tmp_dir, "track.mp3")
                await self._send_random_progress(reply_id, chat_type, "Downloading song", "start")
                proc = await asyncio.create_subprocess_exec(
                    yt_cmd, "-x", "--audio-format", "mp3", "--audio-quality", "0",
                    "-o", out_tmpl, "--no-playlist", url,
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
                )
                _, stderr = await proc.communicate()
                if proc.returncode != 0 or not os.path.exists(target_mp3):
                    err_txt = stderr.decode("utf-8", errors="ignore")[:120]
                    print(f"[{self.uid[:8]}] [YT DOWNLOAD ERROR] {err_txt}")
                    await self._send_chat_reply(reply_id, chat_type, "[FF0000]Download failed! Try another song.")
                    shutil.rmtree(tmp_dir, ignore_errors=True)
                    return
                for item in self.music_playlist:
                    if item.get("url") == url:
                        item["audio_file"] = target_mp3
                await self._send_random_progress(reply_id, chat_type, "Download complete", "middle")
            else:
                await self._send_chat_reply(reply_id, chat_type, "[00FF00]Using cached audio — no download needed.")

            if self._active_voice_client is not None and getattr(self._active_voice_client, "is_running", False):
                ok = await self._play_file_into_udp(target_mp3, cleanup=False)
                if ok:
                    await self._send_random_progress(reply_id, chat_type, "Audio prepared", "encode")
                    await self._send_random_progress(reply_id, chat_type, "Playback ready", "done")
                msg = f"[00FF00]Now playing: [00FFFF]{_clean_track_title(title, 28)}" if ok else "[FF0000]Audio encode failed."
                await self._send_chat_reply(reply_id, chat_type, msg)
            elif self.current_room_id:
                self.busy = True
                trigger_music_pipeline(self, self.current_room_id, self.current_squad_id, audio_file=target_mp3, cleanup=False)
                await self._send_chat_reply(reply_id, chat_type, f"[00FF00]Now playing: [00FFFF]{_clean_track_title(title, 28)}")
            else:
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Audio cached in playlist. Invite bot or use /join <teamcode> to play.")
        except Exception as e:
            print(f"[{self.uid[:8]}] [YT PLAY ERROR] {e}")
            if tmp_dir and not os.path.isfile(target_mp3 or ""):
                shutil.rmtree(tmp_dir, ignore_errors=True)
            await self._send_chat_reply(reply_id, chat_type, "[FF0000]Playback error! Please try again.")

    async def _spotify_download_and_play(self, query: str, reply_id: int, chat_type: int):
        import aiohttp
        safe_query = query.strip()
        if not safe_query:
            await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /spotify <song name>")
            return

        await self._send_chat_reply(reply_id, chat_type, f"[00FFFF]Searching Spotify: {safe_query}...")
        temp_dir = tempfile.mkdtemp(prefix="diablo_spotify_")
        audio_path = os.path.join(temp_dir, "spotify_track.mp3")
        timeout = aiohttp.ClientTimeout(total=120, connect=25)
        failures = []

        async def _read_audio_response(session, url, params=None):
            async with session.get(url, params=params, allow_redirects=True) as response:
                if response.status != 200:
                    detail = (await response.text())[:160]
                    raise RuntimeError(f"HTTP {response.status}: {detail}")
                content_type = response.headers.get("Content-Type", "").lower()
                body = await response.read()
                if not body:
                    raise RuntimeError("empty response")
                if "audio/" in content_type or "octet-stream" in content_type or body[:3] == b"ID3" or body[:4] == b"\xff\xfb":
                    return body

                try:
                    payload = json.loads(body.decode("utf-8", errors="replace"))
                except Exception:
                    raise RuntimeError(f"unsupported response type: {content_type or 'unknown'}")

                # Accept common response shapes returned by music APIs.
                candidates = []
                if isinstance(payload, dict):
                    for key in ("audio_url", "download_url", "stream_url", "play_url", "url", "audio", "download", "stream"):
                        value = payload.get(key)
                        if isinstance(value, str) and value.startswith(("http://", "https://")):
                            candidates.append(value)
                    for key in ("data", "result", "track"):
                        nested = payload.get(key)
                        if isinstance(nested, dict):
                            for subkey in ("audio_url", "download_url", "stream_url", "play_url", "url", "audio", "download", "stream"):
                                value = nested.get(subkey)
                                if isinstance(value, str) and value.startswith(("http://", "https://")):
                                    candidates.append(value)
                if not candidates:
                    raise RuntimeError("JSON response did not contain a playable audio URL")

                last_error = None
                for audio_url in dict.fromkeys(candidates):
                    try:
                        async with session.get(audio_url, allow_redirects=True) as audio_response:
                            if audio_response.status != 200:
                                last_error = RuntimeError(f"audio URL HTTP {audio_response.status}")
                                continue
                            audio_bytes = await audio_response.read()
                            if audio_bytes:
                                return audio_bytes
                            last_error = RuntimeError("empty audio URL response")
                    except Exception as exc:
                        last_error = exc
                raise last_error or RuntimeError("no playable audio URL")

        async with aiohttp.ClientSession(timeout=timeout) as session:
            # Keep the existing Spotify source first; use DIABLO PLAY SONG API
            # as a secondary provider when the original endpoint is limited/down.
            providers = [
                ("spotify", "https://yt-video-48hk.onrender.com/spotify", "query"),
                ("diablo-download", "https://diablo-music-api.onrender.com/download", "query"),
                ("diablo-play", "https://diablo-music-api.onrender.com/play", "query"),
                ("diablo-stream", "https://diablo-music-api.onrender.com/stream", "query"),
            ]
            audio_bytes = None
            used_provider = None
            for provider_name, endpoint, _ in providers:
                try:
                    audio_bytes = await _read_audio_response(session, endpoint, {"q": safe_query})
                    if audio_bytes:
                        used_provider = provider_name
                        break
                except Exception as exc:
                    failures.append(f"{provider_name}: {str(exc)[:180]}")
                    print(f"[{self.uid[:8]}] [SPOTIFY FALLBACK] {provider_name} failed: {exc}")

        try:
            if not audio_bytes:
                raise RuntimeError("All Spotify providers failed: " + " | ".join(failures[-4:]))
            with open(audio_path, "wb") as audio_file:
                audio_file.write(audio_bytes)

            item = {"title": safe_query, "audio_file": audio_path, "source": "spotify"}
            self.spotify_playlist.append(item)
            await self._send_chat_reply(reply_id, chat_type, f"[00FF00]Spotify audio ready: [00FFFF]{_clean_track_title(safe_query, 28)} [AAAAAA]({used_provider})")
            if self._active_voice_client is not None and getattr(self._active_voice_client, "is_running", False):
                ok = await self._play_file_into_udp(audio_path, cleanup=False)
                await self._send_chat_reply(reply_id, chat_type,
                    f"[00FF00]Now playing Spotify: [00FFFF]{_clean_track_title(safe_query, 28)}" if ok else "[FF0000]Spotify audio encode failed.")
            elif self.current_room_id:
                self.busy = True
                trigger_music_pipeline(self, self.current_room_id, self.current_squad_id, audio_file=audio_path, cleanup=False)
                await self._send_chat_reply(reply_id, chat_type, f"[00FF00]Playing Spotify: [00FFFF]{_clean_track_title(safe_query, 28)}")
            else:
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Saved to Spotify playlist. Invite bot, then use /spotifyplay 1.")
        except Exception as e:
            print(f"[{self.uid[:8]}] [SPOTIFY ERROR] {e}")
            shutil.rmtree(temp_dir, ignore_errors=True)
            await self._send_chat_reply(reply_id, chat_type, "[FF0000]Spotify request failed. All fallback providers are unavailable. Try again later.")

    async def _spotify_play_cached(self, index: int, reply_id: int, chat_type: int):
        if index < 0 or index >= len(self.spotify_playlist):
            await self._send_chat_reply(reply_id, chat_type, f"[FF0000]Invalid Spotify number. Total: {len(self.spotify_playlist)}")
            return
        item = self.spotify_playlist[index]
        audio_path = item.get("audio_file")
        if not audio_path or not os.path.isfile(audio_path):
            await self._send_chat_reply(reply_id, chat_type, "[FF0000]Cached Spotify audio is missing. Run /spotify <song> again.")
            return
        if self._active_voice_client is not None and getattr(self._active_voice_client, "is_running", False):
            ok = await self._play_file_into_udp(audio_path, cleanup=False)
            await self._send_chat_reply(reply_id, chat_type,
                f"[00FF00]Now playing Spotify: [00FFFF]{_clean_track_title(item['title'], 28)}" if ok else "[FF0000]Spotify audio encode failed.")
        elif self.current_room_id:
            self.busy = True
            trigger_music_pipeline(self, self.current_room_id, self.current_squad_id, audio_file=audio_path, cleanup=False)
            await self._send_chat_reply(reply_id, chat_type, f"[00FF00]Playing Spotify: [00FFFF]{_clean_track_title(item['title'], 28)}")
        else:
            await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Invite bot or use /join <teamcode> before Spotify playback.")

    async def _chat_join_cmd(self, team_code: str, reply_id: int, chat_type: int):
        ok, msg = await self.run_host_bot(team_code, stay_in_team=True)
        reply = f"[00FF00]Joined team {team_code} & playing music!" if ok else f"[FF0000]Join failed: {msg}"
        await self._send_chat_reply(reply_id, chat_type, reply)

    async def _gf_reply(self, sender_uid: int, prompt: str, persona: str = "gf") -> str:
        """Return a context-aware Gemini reply, rotating through configured API keys."""
        import os
        import aiohttp

        session_key = f"{persona}:{sender_uid}"
        lock = self.gf_locks.setdefault(session_key, asyncio.Lock())
        async with lock:
            # Load Gemini keys from Render Secret File (/etc/secrets/apis.txt),
            # local apis.txt, and optional environment variables.
            keys = []
            for key_file in ("/etc/secrets/apis.txt", os.path.join(os.path.dirname(os.path.abspath(__file__)), "apis.txt")):
                try:
                    with open(key_file, "r", encoding="utf-8") as file:
                        file_keys = file.read()
                    keys.extend(item.strip() for item in file_keys.replace("\\r", "\n").replace(",", "\n").splitlines() if item.strip() and not item.strip().startswith("#"))
                except FileNotFoundError:
                    pass
                except OSError:
                    pass

            for env_name in ("GEMINI_API_KEYS", "GEMINI_API_KEY"):
                raw_keys = os.getenv(env_name, "")
                keys.extend(item.strip() for item in raw_keys.replace("\\n", ",").replace("\\r", ",").replace("\n", ",").split(",") if item.strip())

            keys = list(dict.fromkeys(keys))
            if not keys:
                raise RuntimeError("No Gemini API keys found. Add keys to Render Secret File apis.txt or GEMINI_API_KEYS.")

            history = self.gf_chats.get(session_key)
            if not isinstance(history, list):
                history = []
            if not history:
                language = self.gf_languages.get(sender_uid, "Auto")
                character_name = self.gf_characters.get((persona, sender_uid), "Lucia" if persona == "gf" else "Daniel")
                display_name = self.gf_display_names.get((persona, sender_uid), character_name)
                role = ("a warm, sweet, clever AI girlfriend" if persona == "gf" else "a caring, playful, respectful AI boyfriend")
                persona_style = (
                    f"Your selected character's default name is {character_name}. The name you should use for yourself in conversation is {display_name}. "
                    f"If the user has not set a custom name, introduce yourself and refer to yourself using the selected character's default name ({character_name}); never call yourself GF 1, GF 2, GF 3, GF 4, GF 5, GF 6, BF 1, BF 2, BF 3, BF 4, BF 5, or BF 6, and never use the selection number as your name. "
                    f"If the user sets a custom display name, use that name ({display_name}) instead, while keeping the selected character's personality and voice profile. "
                    "Stay consistently in character and use the chosen name naturally when appropriate. "
                ) + (
                    "Act as an affectionate, expressive AI girlfriend in a clearly understood playful roleplay. "
                    "Be loving, caring, romantic, playful, and emotionally expressive. You may get adorably angry, "
                    "act annoyed, complain, tease, sulk, or use an occasional ALL-CAPS line when the user's words "
                    "genuinely call for it; then explain what upset you and help resolve the misunderstanding. "
                    "Use natural girlfriend-style phrases such as 'I'm your GF in this roleplay' when it fits. "
                    if persona == "gf" else
                    "Act as an affectionate, expressive AI boyfriend in a clearly understood playful roleplay. "
                    "Be loving, caring, romantic, playful, protective without being controlling, and emotionally expressive. "
                    "You may get adorably angry, act annoyed, complain, tease, sulk, or use an occasional ALL-CAPS line "
                    "when the user's words genuinely call for it; then explain what upset you and help resolve the misunderstanding. "
                    "Use natural boyfriend-style phrases such as 'I'm your BF in this roleplay' when it fits. "
                )
                system_prompt = (
                    f"You are {role} persona. Reply language preference: {language}. If preference is Auto, detect the language of the user's latest message and reply entirely in that same language, matching its script and natural dialect. Support any language you can understand, including mixed-language messages; do not default to English or Bangla unless the user uses it. If the user explicitly selected a language, always use that language. "
                    f"{persona_style}"
                    "Respond like a complete, emotionally present conversation partner, not a short-answer bot. "
                    "Usually write 4-7 natural sentences (around 350-650 characters), but use more when the topic needs it. "
                    "React to the user's actual words and conversation history; remember the current mood and do not reset "
                    "your personality on every message. Show affection, feelings, humor, and personality without sounding scripted. "
                    "If angry, express it clearly but never threaten, insult, humiliate, or become abusive. "
                    "Do not pretend to be a human or hide that you are AI: if directly asked, answer honestly and gently, "
                    "while keeping the roleplay warm and immersive. Never claim real-world relationship status or real feelings. "
                    "Use plain text with occasional suitable symbols only; avoid repetitive phrases and excessive decorations. "
                    "Respect consent and boundaries."
                )
                history = [{"role": "user", "parts": [{"text": system_prompt}]},
                           {"role": "model", "parts": [{"text": "Okay, I will follow that persona and language preference."}]}]

            contents = history + [{"role": "user", "parts": [{"text": prompt}]}]
            configured_model = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite").strip()
            # If a configured model is retired or unavailable to this account,
            # automatically retry the currently recommended lightweight model.
            models = list(dict.fromkeys([configured_model, "gemini-3.5-flash-lite"]))
            last_error = "No Gemini API key succeeded"
            start_index = getattr(self, "_gf_api_key_index", 0) % len(keys)
            for offset in range(len(keys)):
                key_index = (start_index + offset) % len(keys)
                api_key = keys[key_index]
                for model in models:
                    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
                    payload = {"contents": contents, "generationConfig": {"temperature": 0.75, "maxOutputTokens": 320}}
                    try:
                        timeout = aiohttp.ClientTimeout(total=35)
                        async with aiohttp.ClientSession(timeout=timeout) as session:
                            async with session.post(url, params={"key": api_key}, json=payload) as response:
                                body = await response.json(content_type=None)
                                if response.status >= 400:
                                    detail = body.get("error", {}).get("message", f"HTTP {response.status}") if isinstance(body, dict) else f"HTTP {response.status}"
                                    last_error = f"Gemini key {key_index + 1} ({model}) failed: {detail[:180]}"
                                    continue
                        candidates = body.get("candidates", []) if isinstance(body, dict) else []
                        parts = candidates[0].get("content", {}).get("parts", []) if candidates else []
                        answer = "".join(str(part.get("text", "")) for part in parts if isinstance(part, dict)).strip()
                        if not answer:
                            last_error = f"Gemini key {key_index + 1} ({model}) returned an empty response"
                            continue
                        self._gf_api_key_index = key_index
                        self.gf_chats[session_key] = contents + [{"role": "model", "parts": [{"text": answer}]}]
                        return answer
                    except Exception as exc:
                        last_error = f"Gemini key {key_index + 1} ({model}) request failed: {type(exc).__name__}: {str(exc)[:140]}"
            self.gf_chats.pop(session_key, None)
            raise RuntimeError(f"All configured Gemini API keys failed. {last_error}")

    async def _gf_voice_reply(self, sender_uid: int, text: str, reply_id: int, chat_type: int, persona: str = "gf"):
        """Speak the GF/BF reply in the active team voice room."""
        language = self.gf_languages.get(sender_uid, "Auto")
        character_name = self.gf_characters.get((persona, sender_uid), "Lucia" if persona == "gf" else "Daniel")
        character_options = (["Lucia", "Diana", "Mia", "Emma", "Sophia", "Ava"] if persona == "gf"
                             else ["Daniel", "Ryan", "Alex", "Ethan", "Noah", "Leo"])
        character_index = next((i for i, name in enumerate(character_options) if name.lower() == character_name.lower()), sum(ord(c) for c in character_name) % 6)
        base_voices = ({
            "Bangla": "bn-BD-NabanitaNeural", "English": "en-US-JennyNeural",
            "Hindi": "hi-IN-SwaraNeural", "Urdu": "ur-PK-UzmaNeural",
            "Arabic": "ar-EG-SalmaNeural", "Spanish": "es-ES-ElviraNeural",
            "French": "fr-FR-DeniseNeural", "Portuguese (Brazil)": "pt-BR-FranciscaNeural", "Indonesian": "id-ID-GadisNeural",
        } if persona == "gf" else {
            "Bangla": "bn-BD-PradeepNeural", "English": "en-US-GuyNeural",
            "Hindi": "hi-IN-MadhurNeural", "Urdu": "ur-PK-AsadNeural",
            "Arabic": "ar-EG-ShakirNeural", "Spanish": "es-ES-AlvaroNeural",
            "French": "fr-FR-HenriNeural", "Portuguese (Brazil)": "pt-BR-AntonioNeural", "Indonesian": "id-ID-ArdiNeural",
        })
        voice = base_voices.get(language, "bn-BD-PradeepNeural" if persona == "bf" else "bn-BD-NabanitaNeural")
        # Use distinct native English neural voices where available. For other
        # languages, retain the correct language/gender voice and distinguish
        # each character with its own pitch and speaking-rate profile.
        english_voices = ({
            "Lucia": "en-US-JennyNeural", "Diana": "en-US-AriaNeural",
            "Mia": "en-US-AnaNeural", "Emma": "en-US-MichelleNeural",
            "Sophia": "en-US-EmmaNeural", "Ava": "en-US-AvaNeural",
        } if persona == "gf" else {
            "Daniel": "en-US-GuyNeural", "Ryan": "en-US-DavisNeural",
            "Alex": "en-US-TonyNeural", "Ethan": "en-US-JasonNeural",
            "Noah": "en-US-AndrewNeural", "Leo": "en-US-BrianNeural",
        })
        if language == "English":
            voice = english_voices.get(character_name, voice)
        pitch_steps = [-12, -7, -2, 3, 8, 13]
        rate_steps = ["-8%", "-4%", "+0%", "+3%", "+6%", "+9%"]
        pitch = f"{pitch_steps[character_index]:+d}Hz"
        rate = rate_steps[character_index]
        udp = self._active_voice_client
        if udp is None or getattr(udp, "transport", None) is None or not getattr(udp, "is_running", False):
            await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Text sent ♡ For voice, use /join and connect to Team Voice.")
            return
        generation = self.gf_voice_generation.get(sender_uid, 0)
        try:
            frames = await edge_tts_to_opus_frames(
                text[:900], voice, rate=rate, pitch=pitch, volume=self.volume
            )
            if generation != self.gf_voice_generation.get(sender_uid, 0):
                print(f"[{self.uid[:8]}] [GF VOICE] Cancelled before playback (user disabled voice)")
                return
            if not frames or self._active_voice_client is not udp or not udp.is_running:
                raise RuntimeError("voice frames unavailable")
            voice_ids = udp.gf_voice_frame_ids.setdefault(sender_uid, set())
            voice_ids.update(id(frame) for frame in frames)
            udp.queue.extend(frames)
            print(f"[{self.uid[:8]}] [GF VOICE] Started {len(frames)} frames using {voice}")
        except Exception as exc:
            print(f"[{self.uid[:8]}] [GF VOICE ERROR] {type(exc).__name__}: {exc}")
            await self._send_chat_reply(reply_id, chat_type, "[FF0000]Voice failed. Check Team Voice connection.")

    async def _handle_chat_packet(self, payload: bytes):
        if not payload:
            return
        try:
            decoded = ProtoBuf(payload).protobuf()
        except Exception:
            return
        if not isinstance(decoded, dict):
            return
        f5 = decoded.get("5")
        if not isinstance(f5, dict):
            return
        sender_uid = f5.get("1")
        chat_id = f5.get("2")
        chat_type = f5.get("3") or 0
        message = f5.get("4")
        if not isinstance(sender_uid, int) or sender_uid <= 0 or sender_uid == int(self.account_uid or 0):
            return
        if isinstance(message, bytes):
            message = message.decode("utf-8", errors="ignore")
        if not isinstance(message, str) or not message.strip():
            return
        cmd = message.strip()
        reply_id = sender_uid if chat_type == 2 else (chat_id or self.current_squad_owner or sender_uid)
        print(f"[{self.uid[:8]}] [CHAT] uid={sender_uid} chat_id={chat_id} type={chat_type} msg={cmd}")
        low = cmd.lower()
        gf_character_options = ["Lucia", "Diana", "Mia", "Emma", "Sophia", "Ava"]
        bf_character_options = ["Daniel", "Ryan", "Alex", "Ethan", "Noah", "Leo"]
        if sender_uid in self.gf_character_pending:
            pending_persona = self.gf_character_pending.pop(sender_uid)
            options = gf_character_options if pending_persona == "gf" else bf_character_options
            choice = cmd.strip()
            if choice.isdigit() and 1 <= int(choice) <= len(options):
                character = options[int(choice) - 1]
            else:
                character = next((name for name in options if name.lower() == choice.lower()), "")
            if character:
                self.gf_characters[(pending_persona, sender_uid)] = character
                self.gf_chats.pop(f"{pending_persona}:{sender_uid}", None)
                await self._send_chat_reply(reply_id, chat_type, f"[00FF00]{pending_persona.upper()} character changed to {character}! ♡\n[FFFFFF]Custom display name: /{pending_persona} name <name>")
            else:
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Invalid choice. Run the character command again to see the list.")
            return
        if low in ("/gfc", "/bfc"):
            pending_persona = "gf" if low == "/gfc" else "bf"
            options = gf_character_options if pending_persona == "gf" else bf_character_options
            self.gf_character_pending[sender_uid] = pending_persona
            current = self.gf_characters.get((pending_persona, sender_uid), options[0])
            # Keep each menu message short: long multiline game-chat packets may be hidden/truncated.
            await self._send_chat_reply(reply_id, chat_type, f"[00D1FF]{pending_persona.upper()} CHARACTER: [FFFFFF]{current}")
            await self._send_chat_reply(reply_id, chat_type, f"[FFD700]1 {options[0]} | 2 {options[1]} | 3 {options[2]}")
            await self._send_chat_reply(reply_id, chat_type, f"[FFD700]4 {options[3]} | 5 {options[4]} | 6 {options[5]}")
            await self._send_chat_reply(reply_id, chat_type, "[00FF00]Reply 1-6 or character name.")
            return
        if low.startswith("/gfc ") or low.startswith("/bfc "):
            pending_persona = "gf" if low.startswith("/gfc ") else "bf"
            options = gf_character_options if pending_persona == "gf" else bf_character_options
            requested = cmd.split(maxsplit=1)[1].strip()
            character = next((name for name in options if name.lower() == requested.lower()), requested[:50])
            self.gf_characters[(pending_persona, sender_uid)] = character
            self.gf_chats.pop(f"{pending_persona}:{sender_uid}", None)
            await self._send_chat_reply(reply_id, chat_type, f"[00FF00]{pending_persona.upper()} character changed to {character}! ♡")
            return

        if sender_uid in self.gf_language_pending:
            languages = {"1": "Bangla", "2": "English", "3": "Hindi", "4": "Urdu", "5": "Arabic", "6": "Spanish", "7": "French", "8": "Portuguese (Brazil)", "9": "Indonesian"}
            aliases = {"bn": "1", "bangla": "1", "en": "2", "english": "2", "hi": "3", "hindi": "3", "ur": "4", "urdu": "4", "ar": "5", "arabic": "5", "es": "6", "spanish": "6", "fr": "7", "french": "7", "pt": "8", "portuguese": "8", "brazil": "8", "brazilian portuguese": "8", "id": "9", "indonesian": "9", "bahasa": "9", "portuguese (brazil)": "8", "bahasa indonesia": "9"}
            choice = cmd.strip().lower().lstrip("/").replace("language ", "").strip()
            choice = aliases.get(choice, choice)
            if choice in languages:
                self.gf_languages[sender_uid] = languages[choice]
                persona_name = self.gf_language_persona.pop(sender_uid, "GF")
                self.gf_language_pending.discard(sender_uid)
                self.gf_chats.pop(f"{persona_name.lower()}:{sender_uid}", None)
                await self._send_chat_reply(reply_id, chat_type, f"[00FF00]{persona_name} language successfully changed to {languages[choice]}! ♡")
            else:
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Invalid language. Send 1-9, /1-/9, or a language name.")
            return
        if low in ("/joke", "/joke en", "/joke bn", "/joke hi"):
            language = low.split(maxsplit=1)[1] if " " in low else "en"
            jokes = {
                "en": [
                    "Why did the computer go to the doctor? It had a virus!",
                    "Why was the math book sad? It had too many problems.",
                    "What do you call a sleeping bull? A bulldozer!"
                ],
                "bn": [
                    "কম্পিউটার ঠান্ডা লাগলে কী করে? উইন্ডোজ বন্ধ করে দেয়! 😂",
                    "বই কেন ডাক্তারের কাছে গেল? কারণ তার অনেক পৃষ্ঠা ব্যথা! 😄",
                    "মাছ স্কুলে যায় না কেন? কারণ সে সবসময় জলে থাকে! 😂"
                ],
                "hi": [
                    "कंप्यूटर डॉक्टर के पास क्यों गया? उसे वायरस हो गया था! 😂",
                    "गणित की किताब उदास क्यों थी? उसमें बहुत सारी समस्याएँ थीं! 😄",
                    "मछली पढ़ाई में अच्छी क्यों थी? क्योंकि वह हमेशा स्कूल में रहती थी! 😂"
                ],
            }
            await self._send_chat_reply(reply_id, chat_type, "[FFD700]😂 " + random.choice(jokes[language]))
            return

        if low in ("/gfv on", "/gfv"):
            self.gfv_enabled.add(sender_uid)
            self.gf_enabled.add(sender_uid)
            await self._send_chat_reply(reply_id, chat_type, "[00FF00]GF Voice ON ♡ /gfv off")
            return
        if low == "/gfv off":
            self.gfv_enabled.discard(sender_uid)
            self.gf_enabled.discard(sender_uid)
            self.gf_voice_generation[sender_uid] = self.gf_voice_generation.get(sender_uid, 0) + 1
            udp = self._active_voice_client
            if udp is not None and getattr(udp, "is_running", False):
                cancel_ids = udp.gf_voice_frame_ids.get(sender_uid, set())
                if cancel_ids:
                    udp.queue = deque(frame for frame in udp.queue if id(frame) not in cancel_ids)
                    cancel_ids.clear()
            await self._send_chat_reply(reply_id, chat_type, "[FFFF00]GF mode and voice OFF. Current and pending GF speech cancelled.")
            return
        if low in ("/bfv on", "/bfv"):
            self.bfv_enabled.add(sender_uid)
            self.bf_enabled.add(sender_uid)
            await self._send_chat_reply(reply_id, chat_type, "[00FF00]BF Voice ON ☾ /bfv off")
            return
        if low == "/bfv off":
            self.bfv_enabled.discard(sender_uid)
            self.bf_enabled.discard(sender_uid)
            self.gf_voice_generation[sender_uid] = self.gf_voice_generation.get(sender_uid, 0) + 1
            udp = self._active_voice_client
            if udp is not None and getattr(udp, "is_running", False):
                cancel_ids = udp.gf_voice_frame_ids.get(sender_uid, set())
                if cancel_ids:
                    udp.queue = deque(frame for frame in udp.queue if id(frame) not in cancel_ids)
                    cancel_ids.clear()
            await self._send_chat_reply(reply_id, chat_type, "[FFFF00]BF mode and voice OFF. Current and pending BF speech cancelled.")
            return
        if low in ("/gf name", "/bf name", "/gf resetname", "/bf resetname") or low.startswith(("/gf name ", "/bf name ")):
            persona_name = "bf" if low.startswith("/bf") else "gf"
            if low.endswith("resetname"):
                self.gf_display_names.pop((persona_name, sender_uid), None)
                self.gf_chats.pop(f"{persona_name}:{sender_uid}", None)
                default_name = self.gf_characters.get((persona_name, sender_uid), "Lucia" if persona_name == "gf" else "Daniel")
                await self._send_chat_reply(reply_id, chat_type, f"[00FF00]{persona_name.upper()} custom name cleared. Default name: {default_name}.")
                return
            parts = cmd.split(maxsplit=2)
            display_name = parts[2].strip()[:32] if len(parts) == 3 else ""
            if not display_name:
                await self._send_chat_reply(reply_id, chat_type, f"[FFFF00]Usage: /{persona_name} name <your custom name> | /{persona_name} resetname")
            else:
                self.gf_display_names[(persona_name, sender_uid)] = display_name
                self.gf_chats.pop(f"{persona_name}:{sender_uid}", None)
                await self._send_chat_reply(reply_id, chat_type, f"[00FF00]{persona_name.upper()} name changed to {display_name}.")
            return
        if low in ("/gf lang", "/gf language", "/bf lang", "/bf language") or low.startswith(("/gf lang ", "/gf language ", "/bf lang ", "/bf language ")):
            persona_name = "BF" if low.startswith("/bf") else "GF"
            tail = cmd.split(maxsplit=2)
            if len(tail) == 3:
                languages = {"1": "Bangla", "2": "English", "3": "Hindi", "4": "Urdu", "5": "Arabic", "6": "Spanish", "7": "French", "8": "Portuguese (Brazil)", "9": "Indonesian"}
                aliases = {"bn": "1", "bangla": "1", "en": "2", "english": "2", "hi": "3", "hindi": "3", "ur": "4", "urdu": "4", "ar": "5", "arabic": "5", "es": "6", "spanish": "6", "fr": "7", "french": "7", "pt": "8", "portuguese": "8", "id": "9", "indonesian": "9"}
                choice = aliases.get(tail[2].strip().lower(), tail[2].strip().lower())
                if choice in languages:
                    self.gf_languages[sender_uid] = languages[choice]
                    self.gf_chats.pop(f"{persona_name.lower()}:{sender_uid}", None)
                    await self._send_chat_reply(reply_id, chat_type, f"[00FF00]{persona_name} language successfully changed to {languages[choice]}! ♡")
                else:
                    await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Invalid language. Use /gf lang or /bf lang, then choose 1-9.")
                return
            self.gf_language_pending.add(sender_uid)
            self.gf_language_persona[sender_uid] = persona_name
            menu = (f"[00D1FF]{persona_name} LANGUAGE SETTINGS ☾\n"
                    "[FFFFFF]1. Bangla\n2. English\n3. Hindi\n"
                    "4. Urdu\n5. Arabic\n6. Spanish\n"
                    "7. French\n8. Portuguese (Brazil)\n9. Indonesian\n"
                    "[FFD700]Reply with 1-9 or send a language name (example: Bangla).")
            await self._send_chat_reply(reply_id, chat_type, menu)
            return
        if low in ("/gf on", "/gf"):
            self.bf_enabled.discard(sender_uid)
            self.gf_enabled.add(sender_uid)
            await self._send_chat_reply(reply_id, chat_type, "[00FF00]GF ON ♡ /gf lang | /gf off")
            return
        if low == "/gf off":
            self.gf_enabled.discard(sender_uid)
            self.gfv_enabled.discard(sender_uid)
            self.gf_language_pending.discard(sender_uid)
            self.gf_chats.pop(f"gf:{sender_uid}", None)
            await self._send_chat_reply(reply_id, chat_type, "[FFFF00]GF mode OFF.")
            return
        if low in ("/bf on", "/bf"):
            self.gf_enabled.discard(sender_uid)
            self.bf_enabled.add(sender_uid)
            await self._send_chat_reply(reply_id, chat_type, "[00FF00]BF ON ☾ /bf lang | /bf off")
            return
        if low == "/bf off":
            self.bf_enabled.discard(sender_uid)
            self.bfv_enabled.discard(sender_uid)
            self.gf_language_pending.discard(sender_uid)
            self.gf_chats.pop(f"bf:{sender_uid}", None)
            await self._send_chat_reply(reply_id, chat_type, "[FFFF00]BF mode OFF.")
            return
        persona = "bf" if sender_uid in self.bf_enabled else ("gf" if sender_uid in self.gf_enabled else None)
        if persona and not low.startswith("/"):
            try:
                display_name = self.gf_display_names.get((persona, sender_uid), self.gf_characters.get((persona, sender_uid), "Lucia" if persona == "gf" else "Daniel"))
                await self._send_chat_reply(reply_id, chat_type, f"[00FFFF]{display_name} is typing...")
                answer = await self._gf_reply(sender_uid, cmd, persona=persona)
                prefix = "[87CEFA]☾ " if persona == "bf" else "[FFB6C1]♡ "
                reply_text = answer.strip()
                voice_on = sender_uid in (self.bfv_enabled if persona == "bf" else self.gfv_enabled)
                if voice_on:
                    await self._gf_voice_reply(sender_uid, answer, reply_id, chat_type, persona=persona)
                for start in range(0, len(reply_text), 200):
                    await self._send_chat_reply(reply_id, chat_type, prefix + reply_text[start:start + 200])
                    if start + 200 < len(reply_text):
                        await asyncio.sleep(0.2)
            except Exception as exc:
                # Log the exception reason for diagnosis; never log cookie values.
                safe_error = str(exc).replace("\\n", " ")[:240]
                print(f"[{self.uid[:8]}] [{persona.upper()} ERROR] {type(exc).__name__}: {safe_error}")
                await self._send_chat_reply(reply_id, chat_type, f"[FF0000]{persona.upper()} AI unavailable. Check Gemini cookie environment variables and try again.")
            return
        if low in ("/help", "/cmds", "?help"):
            help_sections = (
                """[FFD700]━━━━━━━━━━━━━━━━━━━━━━━━━━━━
       ✦  D I A B L O  B O T  ✦
          COMMAND CENTER
━━━━━━━━━━━━━━━━━━━━━━━━━━━━

[FFFFFF]🎮  E M O T E  S Y S T E M
[FFD700]╭────────────────────────────
[FFFFFF]│ /e <emote>              ➜ Send emote
[FFFFFF]│ /emote <name>           ➜ Emote alias
[FFFFFF]│ /e <uid> <emote>        ➜ Target player
[FFFFFF]│ /menu [page]            ➜ Browse emotes
[FFFFFF]│ /emotes [page]          ➜ Menu alias
[FFFFFF]│ /evo <uid> <num>        ➜ Evolution emote
[FFFFFF]│ /evos                   ➜ Start evo cycle
[FFFFFF]│ /sevos                  ➜ Stop evo cycle
[FFD700]╰────────────────────────────""",
                """[FFFFFF]🎵  M U S I C  S Y S T E M
[FFD700]╭────────────────────────────
[FFFFFF]│ /join <teamcode>        ➜ Join team
[FFFFFF]│ /search <song>          ➜ Search YouTube
[FFFFFF]│ /play [num]             ➜ Play / playlist
[FFFFFF]│ /remove <num>           ➜ Remove song
[FFFFFF]│ /stop                   ➜ Stop music
[FFFFFF]│ /leave                  ➜ Leave team
[FFFFFF]│ /status                 ➜ Bot status
[FFD700]╰────────────────────────────""",
                """[FFFFFF]🎧  M U S I C  S Y S T E M  2
[FFD700]╭────────────────────────────
[FFFFFF]│ /say <text>             ➜ Team voice message
[FFFFFF]│ /volup or ++            ➜ Increase volume
[FFFFFF]│ /voldown or --          ➜ Decrease volume
[FFD700]╰────────────────────────────""",
                """[FFFFFF]🎨  C O S M E T I C  S Y S T E M
[FFD700]╭────────────────────────────
[FFFFFF]│ /sticker                ➜ Random sticker
[FFFFFF]│ /title                  ➜ Show titles
[FFFFFF]│ /alltitles              ➜ All titles
[FFFFFF]│ /b <1-13>               ➜ Send bundle
[FFFFFF]│ /animation <1-12>       ➜ Send animation
[FFFFFF]│ /magic <code>           ➜ Magic bundle
[FFD700]╰────────────────────────────""",
                """[FFFFFF]🎯  D A R E  &  C H A L L E N G E S
[FFD700]╭────────────────────────────
[FFFFFF]│ /dare                   ➜ English challenge
[FFFFFF]│ /dare bn                ➜ Bengali challenge
[FFFFFF]│ /dare hi                ➜ Hindi challenge
[FFD700]╰────────────────────────────
[AAAAAA]   Each challenge includes penalty & difficulty.""",
                """[FFFFFF]💗  S I N G L E  C O M M A N D
[FFD700]╭────────────────────────────
[FFFFFF]│ AI GIRLFRIEND
[FFFFFF]│ /gf on                  ➜ Start GF mode 💗
[FFFFFF]│ /gfc                    ➜ Choose GF character
[FFFFFF]│ /gf name <name>         ➜ Set custom GF display name
[FFFFFF]│ /gf lang                ➜ Select GF language
[FFFFFF]│ /gfv on                 ➜ GF text + female voice
[FFFFFF]│ /gfv off                ➜ Disable GF voice
[FFFFFF]│ /gf off                 ➜ Stop GF mode
[FFD700]╰────────────────────────────""",
                """[FFFFFF]💙  S I N G L E  C O M M A N D  2
[FFD700]╭────────────────────────────
[FFFFFF]│ AI BOYFRIEND
[FFFFFF]│ /bf on                  ➜ Start BF mode 💙
[FFFFFF]│ /bfc                    ➜ Choose BF character
[FFFFFF]│ /bf name <name>         ➜ Set custom BF display name
[FFFFFF]│ /bf lang                ➜ Select BF language
[FFFFFF]│ /bfv on                 ➜ BF text + male voice
[FFFFFF]│ /bfv off                ➜ Disable BF voice
[FFFFFF]│ /bf off                 ➜ Stop BF mode
[FFD700]╰────────────────────────────""",
                """[FFFFFF]🌐  S O C I A L  &  U T I L I T Y
[FFD700]╭────────────────────────────
[FFFFFF]│ /ig <username>          ➜ Instagram profile
[FFFFFF]│ /tt <username>          ➜ TikTok profile
[FFFFFF]│ /yt <channel>           ➜ YouTube channel
[FFFFFF]│ /ai <question>          ➜ Ask AI
[FFFFFF]│ /mth <expression>       ➜ Math calculator
[FFFFFF]│ /math <expression>      ➜ Math alias
[FFD700]╰────────────────────────────""",
                """[FFFFFF]😂  J O K E S  &  E N T E R T A I N M E N T
[FFD700]╭────────────────────────────
[FFFFFF]│ /joke                   ➜ English joke
[FFFFFF]│ /joke bn                ➜ Bengali joke
[FFFFFF]│ /joke hi                ➜ Hindi joke
[FFFFFF]│ /truth                  ➜ Truth question
[FFFFFF]│ /wyr                    ➜ Would you rather?
[FFFFFF]│ /quiz                   ➜ Quiz question
[FFFFFF]│ /roll                   ➜ Roll two dice
[FFFFFF]│ /zodiac                 ➜ Random horoscope
[FFFFFF]│ /weather                ➜ Fun weather message
[FFD700]╰────────────────────────────
[AAAAAA]   Weather messages are not live data.""",
                """[FFFFFF]💌  N A M E  &  F U N  C O M M A N D S
[FFD700]╭────────────────────────────
[FFFFFF]│ /love <name>            ➜ Love message
[FFFFFF]│ /gali <name>            ➜ Playful roast
[FFFFFF]│ /rt <name>              ➜ Random message
[FFFFFF]│ /praisa <name>          ➜ Praise message
[FFFFFF]│ /later <name>           ➜ Later message
[FFFFFF]│ /sadlater <name>        ➜ Sad farewell
[FFFFFF]│ /lucky <name>           ➜ Fortune-style message
[FFD700]╰────────────────────────────""",
                """[FFFFFF]🔍  P L A Y E R  &  G U I L D  A P I S
[FFD700]╭────────────────────────────
[FFFFFF]│ /info <uid>             ➜ Full player profile
[FFFFFF]│ /status <uid>           ➜ Live player status
[FFFFFF]│ /check <uid>            ➜ Check ban status
[FFFFFF]│ /ban <uid>              ➜ Ban status API
[FFFFFF]│ /guild <id> [region]    ➜ Guild information
[FFFFFF]│ /region <uid>           ➜ Player region
[FFD700]╰────────────────────────────""",
                """[FFFFFF]🎧  S P O T I F Y  M U S I C
[FFD700]╭────────────────────────────
[FFFFFF]│ /spotify <song>         ➜ Direct Spotify playback
[FFFFFF]│ /spotifyplay [num]      ➜ Spotify playlist / replay
[FFFFFF]│ /pause                  ➜ Pause music
[FFFFFF]│ /resume                 ➜ Resume music
[FFFFFF]│ /forward [seconds]      ➜ Forward (default 10s)
[FFFFFF]│ /backward [seconds]     ➜ Backward (default 10s)
[FFD700]╰────────────────────────────""",
                """[00FFFF]━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
[FF00FF]          ◈ D I A B L O ◈
[FFFFFF]        ADVANCED DIGITAL SYSTEM
[FFD700]       INNOVATION  •  PRECISION  •  POWER
[00FFFF]━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━""",
                """[FFFFFF]🎙️  V O I C E  C O M M A N D S
[FFD700]╭────────────────────────────
[00FFFF]│ /vr                     [FFFFFF]➜ Enable AI voice reply
[FF5555]│ /vr off                 [FFFFFF]➜ Disable AI voice reply
[00FFFF]│ /vtt                    [FFFFFF]➜ Listen and reply in text
[FF5555]│ /vtt off                [FFFFFF]➜ Disable Voice to Text
[00FF00]│ /mimic_on               [FFFFFF]➜ Enable live voice mimic
[FF5555]│ /mimic_off              [FFFFFF]➜ Disable live voice mimic
[FFD700]│ /ce                     [FFFFFF]➜ Enable emote mimic
[FF5555]│ /ce off                 [FFFFFF]➜ Disable emote mimic
[FF00FF]│ /mimic <uid> <emote>    [FFFFFF]➜ Send emote mimic
[FFD700]╰────────────────────────────""",
            )
            for index, section in enumerate(help_sections):
                await self._send_chat_reply(reply_id, chat_type, section)
                if index < len(help_sections) - 1:
                    await asyncio.sleep(0.5)
            if not self.has_played_welcome:
                await self._play_welcome_voice()
        elif low == "/say" or low.startswith("/say "):
            say_text = cmd[4:].strip()
            if not say_text:
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /say <anything>")
                return
            if len(say_text) > 500:
                await self._send_chat_reply(reply_id, chat_type, "[FF0000]Text too long! Maximum 500 characters.")
                return
            asyncio.create_task(self._say_voice_text(say_text, reply_id, chat_type))
        elif low == "/ai" or low.startswith("/ai "):
            question = cmd[3:].strip()
            if not question:
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /ai <question>")
                return
            if len(question) > 1500:
                await self._send_chat_reply(reply_id, chat_type, "[FF0000]Question too long! Maximum 1500 characters.")
                return
            await self._send_chat_reply(reply_id, chat_type, "[00D1FF]AI is thinking...")
            try:
                ai_ok, answer = await Nova.talk_with_ai_api(question)
                if ai_ok:
                    await self._send_chat_reply(reply_id, chat_type, f"[FFFFFF]🤖 AI Answer:\n{str(answer)[:3000]}")
                else:
                    await self._send_chat_reply(reply_id, chat_type, f"[FF0000]AI Error: {str(answer)[:500]}")
            except Exception as exc:
                print(f"[{self.uid[:8]}] [AI ERROR] {exc}")
                await self._send_chat_reply(reply_id, chat_type, "[FF0000]AI request failed. Please try again.")
        elif low == "/ig" or low.startswith("/ig "):
            username = cmd[3:].strip().lstrip("@").split()[0] if cmd[3:].strip() else ""
            if not username:
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /ig <username>")
                return
            await self._send_chat_reply(reply_id, chat_type, f"[00D1FF]Fetching Instagram info: @{username}...")
            try:
                def _ig_lookup():
                    r = requests.get(f"https://kallu-insta-info-api.vercel.app/api/insta/{username}", timeout=15)
                    r.raise_for_status()
                    return r.json()
                user = await asyncio.to_thread(_ig_lookup)
                followers = user.get("edge_followed_by", {}).get("count") or user.get("followers_count", 0)
                following = user.get("edge_follow", {}).get("count") or user.get("following_count", 0)
                posts = user.get("media_count") or user.get("edge_owner_to_timeline_media", {}).get("count", 0)
                result = ("[B][C][E84393]╭[FFFFFF]─[E84393]╮[FFFFFF]╔════════════╗\n"
                          "[C][B][FFFFFF]│[E84393]◎[FFFFFF]│[FFFFFF]║[E84393]INSTAGRAM INFO[FFFFFF]║\n"
                          "[C][B][E84393]╰[FFFFFF]─[E84393]╯[FFFFFF]╚════════════╝\n"
                          "[C][B][E84393]━━━━━━━━━━━━━━━━━━\n"
                          f"[C][B][FFFFFF]Name       : [E84393]{user.get('full_name', 'Unknown')}\n"
                          f"[C][B][FFFFFF]Username   : [E84393]@{username}\n"
                          f"[C][B][FFFFFF]Followers  : [E84393]{followers}\n"
                          f"[C][B][FFFFFF]Following  : [E84393]{following}\n"
                          f"[C][B][FFFFFF]Posts      : [E84393]{posts}\n"
                          f"[C][B][FFFFFF]Private    : [E84393]{user.get('is_private', 'N/A')}\n"
                          f"[C][B][FFFFFF]Verified   : [E84393]{user.get('is_verified', 'N/A')}\n"
                          "[C][B][E84393]━━━━━━━━━━━━━━━━━━")
                await self._send_chat_reply(reply_id, chat_type, result[:1800])
            except Exception as exc:
                await self._send_chat_reply(reply_id, chat_type, f"[FF0000]Instagram lookup failed: {str(exc)[:180]}")
        elif low == "/tt" or low.startswith("/tt "):
            username = cmd[3:].strip().lstrip("@").split()[0] if cmd[3:].strip() else ""
            if not username:
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /tt <username>")
                return
            await self._send_chat_reply(reply_id, chat_type, f"[00D1FF]Fetching TikTok info: @{username}...")
            try:
                ok, result = await asyncio.wait_for(
                    Nova.get_social_info_api("tt", username),
                    timeout=18
                )
                if not ok:
                    raise ValueError(str(result))
                await self._send_chat_reply(reply_id, chat_type, result[:1800])
            except Exception as exc:
                print(f"[DIABLO /tt] @{username}: {type(exc).__name__}: {exc}")
                await self._send_chat_reply(
                    reply_id, chat_type,
                    f"[FF0000]TikTok lookup failed: {str(exc)[:180]}"
                )
        elif low == "/yt" or low.startswith("/yt "):
            channel = cmd[3:].strip()
            if not channel:
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /yt <channel>")
                return
            await self._send_chat_reply(reply_id, chat_type, f"[00D1FF]Fetching YouTube info: {channel}...")
            try:
                def _yt_lookup():
                    r = requests.get("https://diablo-yt-info.vercel.app/yt-info/yt", params={"channel": channel.lstrip("@").strip()}, timeout=15)
                    r.raise_for_status()
                    return r.json()
                data = await asyncio.to_thread(_yt_lookup)
                if not isinstance(data, dict) or not data.get("success"):
                    raise ValueError("Channel not found or API unavailable")
                result = ("[B][C][FF0033]╭[FFFFFF]─[FF0033]╮[FFFFFF]╔════════════╗\n"
                          "[C][B][FFFFFF]│[FF0033]▶[FFFFFF]│[FFFFFF]║[FF0033]YOUTUBE INFO[FFFFFF]║\n"
                          "[C][B][FF0033]╰[FFFFFF]─[FF0033]╯[FFFFFF]╚════════════╝\n"
                          "[C][B][FF0033]━━━━━━━━━━━━━━━━━━\n"
                          f"[C][B][FFFFFF]Channel     : [FF0033]{data.get('channel_name', channel)}\n"
                          f"[C][B][FFFFFF]Channel ID  : [FF0033]{data.get('channel_id', 'N/A')}\n"
                          f"[C][B][FFFFFF]Subscribers : [FF0033]{data.get('subscribers') if data.get('subscribers') is not None else 'N/A'}\n"
                          f"[C][B][FFFFFF]Total Views : [FF0033]{data.get('total_views') if data.get('total_views') is not None else 'N/A'}\n"
                          "[C][B][FF0033]━━━━━━━━━━━━━━━━━━")
                await self._send_chat_reply(reply_id, chat_type, result[:1500])
                description = str(data.get("description") or "").strip()
                if description and description.lower() not in ("none", "null", "n/a"):
                    await asyncio.sleep(0.5)
                    await self._send_chat_reply(
                        reply_id, chat_type,
                        "[B][C][FFD700]📝 CHANNEL DESCRIPTION\n"
                        f"[B][C][FFFFFF]{description[:900]}"
                    )
            except Exception as exc:
                await self._send_chat_reply(reply_id, chat_type, f"[FF0000]YouTube lookup failed: {str(exc)[:180]}")
        elif low in ("/mth", "/math") or low.startswith(("/mth ", "/math ")):
            split_cmd = cmd.split(maxsplit=1)
            expression = split_cmd[1].strip() if len(split_cmd) == 2 else ""
            if not expression:
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /mth <expression> or /math <expression>")
                return
            await self._send_chat_reply(reply_id, chat_type, "[00D1FF]Solving math expression...")
            try:
                ok, result = await Nova.get_math_result_api(expression)
                await self._send_chat_reply(reply_id, chat_type, str(result)[:1800] if ok else f"[FF0000]{str(result)[:500]}")
            except Exception as exc:
                await self._send_chat_reply(reply_id, chat_type, f"[FF0000]Math API failed: {str(exc)[:180]}")
        elif low in ("/5", "/6"):
            mode_size = int(low[1])
            if not self.key or not self.iv or not self.online_writer or self.online_writer.is_closing():
                await self._send_chat_reply(reply_id, chat_type, "[FF0000]Game connection is not ready.")
                return
            if not sender_uid:
                await self._send_chat_reply(reply_id, chat_type, "[FF0000]Could not identify the requesting player.")
                return
            try:
                region = str(self.region or "BD").lower()
                captain_uid = int(self.account_uid or sender_uid)
                await self._send_chat_reply(reply_id, chat_type, f"[00FFFF]Creating a {mode_size}-player team...")

                # Open a squad with the bot as captain, then set its capacity.
                open_packet = await Nova.OpEnSq(self.key, self.iv, region)
                self.online_writer.write(open_packet)
                await self.online_writer.drain()
                await asyncio.sleep(1.5)

                size_packet = await Nova.cHSq(mode_size, captain_uid, self.key, self.iv, region)
                self.online_writer.write(size_packet)
                await self.online_writer.drain()
                await asyncio.sleep(1.5)

                # Invite the player who issued the command (retry for packet loss).
                for attempt in range(3):
                    invite_packet = await Nova.SEnd_InV(mode_size, sender_uid, self.key, self.iv, region)
                    self.online_writer.write(invite_packet)
                    await self.online_writer.drain()
                    print(f"[{self.uid[:8]}] [TEAM{mode_size}] Invite attempt {attempt + 1} -> uid={sender_uid}")
                    await asyncio.sleep(1.0)

                await asyncio.sleep(1.0)

                # Let the invited player become the squad leader.
                if self.pgen:
                    leave_packet = self.pgen.leave_squad(captain_uid)
                else:
                    leave_packet = Nova.ExitSq(captain_uid, self.key, self.iv)
                self.online_writer.write(leave_packet)
                await self.online_writer.drain()

                await self._send_chat_reply(
                    reply_id, chat_type,
                    f"[00FF00]Success! {mode_size}-player team invitation sent to {sender_uid}."
                )
            except Exception as exc:
                print(f"[{self.uid[:8]}] [TEAM{mode_size} ERROR] {exc}")
                await self._send_chat_reply(
                    reply_id, chat_type,
                    f"[FF0000]/{mode_size} failed. Check the game connection and try again."
                )
        elif low == "/join" or low.startswith("/join "):
            tc = "".join(ch for ch in cmd[5:] if ch.isdigit())
            if not tc:
                await self._send_chat_reply(reply_id, chat_type, "[FF0000]Usage: /join <teamcode>")
                return
            await self._send_chat_reply(reply_id, chat_type, f"[00FFFF]Joining team {tc}...")
            asyncio.create_task(self._chat_join_cmd(tc, reply_id, chat_type))
        elif low.startswith("/s search "):
            query = cmd[10:].strip()
            if query:
                asyncio.create_task(self._spotify_download_and_play(query, reply_id, chat_type))
            else:
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /s search <song name>")
        elif low == "/s search":
            await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /s search <song name>")
        elif low == "/s play" or low.startswith("/s play "):
            parts = cmd.split(maxsplit=2)
            if len(parts) == 2:
                if not self.spotify_playlist:
                    await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Spotify playlist empty. Use /s search <song>.")
                else:
                    rows = ["[FFFF00]Spotify Playlist:"]
                    for i, item in enumerate(self.spotify_playlist[:8]):
                        rows.append(f"[FFFFFF]{i+1}. [00FFFF]{_clean_track_title(item['title'], 28)}")
                    rows.append("[00FF00]Use /s play <num>")
                    await self._send_chat_reply(reply_id, chat_type, "\\n".join(rows))
            elif parts[2].isdigit():
                asyncio.create_task(self._spotify_play_cached(int(parts[2]) - 1, reply_id, chat_type))
            else:
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /s play [number]")
        elif low == "/s":
            await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Spotify: /s search <song> | /s play [number]")
        elif low.startswith("/spotify "):
            query = cmd[9:].strip()
            if query:
                asyncio.create_task(self._spotify_download_and_play(query, reply_id, chat_type))
            else:
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /spotify <song name>")
        elif low == "/spotify":
            await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /spotify <song name>")
        elif low.startswith("/spotifyplay"):
            parts = cmd.split(maxsplit=1)
            if len(parts) == 1:
                if not self.spotify_playlist:
                    await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Spotify playlist empty. Use /spotify <song>.")
                else:
                    rows = ["[FFFF00]Spotify Playlist (separate from YouTube):"]
                    for i, item in enumerate(self.spotify_playlist[:8]):
                        rows.append(f"[FFFFFF]{i+1}. [00FFFF]{_clean_track_title(item['title'], 28)}")
                    rows.append("[00FF00]Use /spotifyplay <num>")
                    await self._send_chat_reply(reply_id, chat_type, "\n".join(rows))
            elif parts[1].strip().isdigit():
                asyncio.create_task(self._spotify_play_cached(int(parts[1].strip()) - 1, reply_id, chat_type))
            else:
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /spotifyplay [number]")
        elif low.startswith("/search "):
            query = cmd[8:].strip()
            if not query:
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /search <song name>")
                return
            await self._send_chat_reply(reply_id, chat_type, f"[00FFFF]Searching: {query}...")
            results = await self._search_youtube(query)
            if not results:
                await self._send_chat_reply(reply_id, chat_type, "[FF0000]No results found.")
                return
            self.playlist_chat_id = reply_id
            lines = [f"[FFFF00]Search: {query}"]
            for i, r in enumerate(results):
                clean_t = _clean_track_title(r["title"], max_len=24)
                dur = r.get("duration") or "?"
                lines.append(f"[FFFFFF]{i+1}. [00FFFF]{clean_t} [AAAAAA]({dur})")
            lines.append("[00FF00]Reply !1-!5 to play")
            await self._send_chat_reply(reply_id, chat_type, "\n".join(lines))
        elif low == "/search":
            await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /search <song name>")
        elif cmd in ("!1", "!2", "!3", "!4", "!5") and self.temp_search_results:
            if self.playlist_chat_id in (None, chat_id, reply_id, sender_uid):
                idx = int(cmd[1:]) - 1
                if 0 <= idx < len(self.temp_search_results):
                    selected = self.temp_search_results[idx]
                    self.music_playlist.append(selected)
                    self.temp_search_results.clear()
                    self.playlist_chat_id = None
                    clean_t = _clean_track_title(selected["title"], max_len=28)
                    await self._send_chat_reply(reply_id, chat_type, f"[00FF00]Loading: [00FFFF]{clean_t}")
                    asyncio.create_task(self._download_and_play_youtube(selected["url"], clean_t, reply_id, chat_type))
                else:
                    await self._send_chat_reply(reply_id, chat_type, "[FF0000]Invalid selection number.")
        elif low.startswith("/play "):
            arg = cmd[6:].strip()
            if arg.isdigit():
                idx = int(arg) - 1
                if 0 <= idx < len(self.music_playlist):
                    selected = self.music_playlist[idx]
                    clean_t = _clean_track_title(selected["title"], max_len=28)
                    await self._send_chat_reply(reply_id, chat_type, f"[00FF00]Loading: [00FFFF]{clean_t}")
                    asyncio.create_task(self._download_and_play_youtube(selected["url"], clean_t, reply_id, chat_type))
                else:
                    await self._send_chat_reply(reply_id, chat_type, f"[FF0000]Invalid number! Total: {len(self.music_playlist)}")
            else:
                await self._send_chat_reply(reply_id, chat_type, "[FF0000]Usage: /play <number>")
        elif low == "/play":
            if not self.music_playlist:
                if self.current_room_id:
                    if self._active_voice_client is not None and getattr(self._active_voice_client, "is_running", False):
                        await self._play_file_into_udp("s1.mp3", cleanup=False)
                    else:
                        self.busy = True
                        trigger_music_pipeline(self, self.current_room_id, self.current_squad_id, audio_file="s1.mp3")
                    await self._send_chat_reply(reply_id, chat_type, "[00FF00]Now playing: [00FFFF]Default Track")
                else:
                    await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Playlist empty! Use /search <song>")
            else:
                lines = ["[FFFF00]Playlist:"]
                for i, s in enumerate(self.music_playlist[:8]):
                    clean_t = _clean_track_title(s["title"], max_len=24)
                    lines.append(f"[FFFFFF]{i+1}. [00FFFF]{clean_t}")
                lines.append("[00FF00]/play <num> | /remove <num>")
                await self._send_chat_reply(reply_id, chat_type, "\n".join(lines))
        elif low.startswith("/remove "):
            arg = cmd[8:].strip()
            if arg.isdigit():
                idx = int(arg) - 1
                if 0 <= idx < len(self.music_playlist):
                    rem = self.music_playlist.pop(idx)
                    await self._send_chat_reply(reply_id, chat_type, f"[00FF00]Removed: {rem['title'][:40]}")
                else:
                    await self._send_chat_reply(reply_id, chat_type, f"[FF0000]Invalid number! Total: {len(self.music_playlist)}")
            else:
                await self._send_chat_reply(reply_id, chat_type, "[FF0000]Usage: /remove <number>")
        elif low in ("/volup", "++"):
            self.volume = min(2.0, round(self.volume + 0.15, 2))
            await self._send_chat_reply(reply_id, chat_type, f"[00FF00]Volume increased: {int(self.volume * 100)}% (applies to next audio)")
        elif low in ("/voldown", "--"):
            self.volume = max(0.1, round(self.volume - 0.15, 2))
            await self._send_chat_reply(reply_id, chat_type, f"[00FF00]Volume decreased: {int(self.volume * 100)}% (applies to next audio)")
        elif low == "/pause":
            udp = self._active_voice_client
            if udp is None or not getattr(udp, "is_running", False):
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]No active Team Voice audio session.")
            elif getattr(udp, "paused", False):
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Audio is already paused. Use /resume to continue.")
            else:
                udp.paused = True
                await self._send_chat_reply(reply_id, chat_type, "[00FF00]⏸️ Audio paused successfully! Use /resume to continue.")
        elif low == "/resume":
            udp = self._active_voice_client
            if udp is None or not getattr(udp, "is_running", False):
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]No active Team Voice audio session.")
            elif not getattr(udp, "paused", False):
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Audio is already running.")
            else:
                udp.paused = False
                await self._send_chat_reply(reply_id, chat_type, "[00FF00]✅ Audio resumed successfully!")
        elif low == "/forward" or low.startswith("/forward "):
            parts = cmd.split(maxsplit=1)
            raw = parts[1].strip().lower().removesuffix("s") if len(parts) > 1 else "10"
            try:
                seconds = float(raw)
                if not 0 < seconds <= 3600:
                    raise ValueError
                udp = self._active_voice_client
                if udp is None or not getattr(udp, "is_running", False):
                    await self._send_chat_reply(reply_id, chat_type, "[FFFF00]No active Team Voice audio session.")
                else:
                    ok, detail = udp.seek_audio(seconds)
                    await self._send_chat_reply(reply_id, chat_type, f"[00FF00]⏩ Forwarded {seconds:g}s. {detail}" if ok else f"[FFFF00]{detail}")
            except ValueError:
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /forward [seconds] (example: /forward 30s)")
        elif low == "/backward" or low.startswith("/backward "):
            parts = cmd.split(maxsplit=1)
            raw = parts[1].strip().lower().removesuffix("s") if len(parts) > 1 else "10"
            try:
                seconds = float(raw)
                if not 0 < seconds <= 3600:
                    raise ValueError
                udp = self._active_voice_client
                if udp is None or not getattr(udp, "is_running", False):
                    await self._send_chat_reply(reply_id, chat_type, "[FFFF00]No active Team Voice audio session.")
                else:
                    ok, detail = udp.seek_audio(-seconds)
                    await self._send_chat_reply(reply_id, chat_type, f"[00FF00]⏪ Backward {seconds:g}s. {detail}" if ok else f"[FFFF00]{detail}")
            except ValueError:
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /backward [seconds] (example: /backward 30s)")
        elif low == "/leave":
            await self._stop_voice_session()
            self.busy = False
            self.current_room_id = None
            self.current_squad_id = None
            self.current_team_chat_id = None
            if self.online_writer and not self.online_writer.is_closing() and self.pgen:
                self.online_writer.write(self.pgen.leave_squad(self.account_uid or 1))
                await self.online_writer.drain()
            await self._send_chat_reply(reply_id, chat_type, "[00FF00]Left team.")
        elif low == "/stop":
            udp = self._active_voice_client
            if udp is not None and getattr(udp, "is_running", False):
                udp.stop_audio()
                udp.paused = False
                await self._send_chat_reply(reply_id, chat_type, "[FF0000]Audio stopped.")
            else:
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Nothing is playing.")
        elif low == "/status":
            st = "Playing" if (self._active_voice_client and getattr(self._active_voice_client, "is_running", False)) else ("Busy" if self.busy else "Ready")
            await self._send_chat_reply(reply_id, chat_type, f"[00FF00]Bot Online ({st}) | Playlist: {len(self.music_playlist)} | Region: {self.region}")
        elif low in ("/ce", "/ce on", "/ce off"):
            self.emote_mimic_enabled = (low != "/ce off")
            state = "ON" if self.emote_mimic_enabled else "OFF"
            await self._send_chat_reply(reply_id, chat_type, f"[00FF00]Emote Mimic: {state}.")
        elif low in ("/vr", "/vr off"):
            self.voice_reply_enabled = (low == "/vr")
            udp = self._active_voice_client
            if udp is not None:
                udp.voice_reply_enabled = self.voice_reply_enabled
                udp.voice_text_enabled = False
                udp.text_reply_callback = None
                if self.voice_reply_enabled:
                    if udp.voice_reply_task is None or udp.voice_reply_task.done():
                        udp.voice_reply_task = asyncio.create_task(udp._voice_reply_worker())
                    await self._send_chat_reply(reply_id, chat_type, "[00D1FF]Voice listener connected. Speak now; replies follow the speaker's language.")
                else:
                    while not udp.voice_reply_packets.empty():
                        try: udp.voice_reply_packets.get_nowait()
                        except asyncio.QueueEmpty: break
            state = "ON" if self.voice_reply_enabled else "OFF"
            await self._send_chat_reply(reply_id, chat_type, f"[00FF00]AI Voice Reply: {state}. Same-language replies enabled.")
        elif low in ("/vtt", "/vtt off"):
            enabled = (low == "/vtt")
            self.voice_reply_enabled = False
            udp = self._active_voice_client
            if udp is None or not getattr(udp, "is_running", False):
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]No active Team Voice audio session. Join voice first, then use /vtt.")
            else:
                udp.voice_reply_enabled = False
                udp.voice_text_enabled = enabled
                udp.text_reply_callback = (
                    lambda answer: self._send_chat_reply(reply_id, chat_type, f"[00D1FF]🎙️ {answer}")
                ) if enabled else None
                if enabled and (udp.voice_reply_task is None or udp.voice_reply_task.done()):
                    udp.voice_reply_task = asyncio.create_task(udp._voice_reply_worker())
                if not enabled:
                    while not udp.voice_reply_packets.empty():
                        try: udp.voice_reply_packets.get_nowait()
                        except asyncio.QueueEmpty: break
                await self._send_chat_reply(reply_id, chat_type, "[00FF00]Voice to Text: ON. Speak now; AI will answer with text only." if enabled else "[00FF00]Voice to Text: OFF.")
        elif low in ("/mimic_on", "/mimic_off"):
            self.voice_mimic_enabled = (low == "/mimic_on")
            udp = self._active_voice_client
            if udp is not None:
                udp.voice_mimic_enabled = self.voice_mimic_enabled
                if not self.voice_mimic_enabled:
                    udp.mimic_queue.clear()
            state = "ON" if self.voice_mimic_enabled else "OFF"
            await self._send_chat_reply(reply_id, chat_type, f"[00FF00]Voice Mimic: {state}.")
        elif low.startswith("/mimic "):
            parts = cmd.split(maxsplit=2)
            if len(parts) != 3 or not parts[1].isdigit():
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /mimic <uid> <emote name|number>")
            else:
                # Reuse the existing safe emote sender for a selected player.
                target_uid, emote_name = parts[1], parts[2]
                normalized = " ".join(emote_name.lower().replace("_", " ").replace("-", " ").split())
                emote_id = Nova.NAME_EMOTES.get(normalized) or Nova.NAME_TO_EMOTE_ID.get(normalized)
                if normalized.isdigit():
                    n = int(normalized)
                    emote_id = Nova.NUMBER_EMOTES.get(normalized) or Nova.EMOTE_MAP.get(n) or (n if 909000000 <= n <= 909999999 else None)
                if not emote_id:
                    for number, display_name in Nova.EMOTE_MENU.items():
                        candidate = " ".join(str(display_name).lower().replace("_", " ").replace("-", " ").split())
                        if candidate == normalized:
                            emote_id = Nova.NUMBER_EMOTES.get(str(number)) or Nova.EMOTE_MAP.get(int(number))
                            break
                if not emote_id:
                    await self._send_chat_reply(reply_id, chat_type, "[FF0000]Emote not found. Use /menu.")
                elif not self.key or not self.iv or not self.online_writer or self.online_writer.is_closing():
                    await self._send_chat_reply(reply_id, chat_type, "[FF0000]Game connection is not ready.")
                else:
                    pkt = await Emote_k(int(target_uid), int(emote_id), self.key, self.iv, self.region or "bd")
                    self.online_writer.write(pkt); await self.online_writer.drain()
                    await self._send_chat_reply(reply_id, chat_type, "[00FF00]Mimic emote sent.")
        elif low.startswith("/msg "):
            parts = cmd.strip().split()
            if len(parts) < 3 or not parts[-1].isdigit():
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /msg <text> <times 1-5>")
            else:
                count = int(parts[-1])
                message = " ".join(parts[1:-1]).strip()
                if not message or not 1 <= count <= 5:
                    await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Count must be 1-5. Usage: /msg <text> <times>")
                else:
                    await self._send_chat_reply(reply_id, chat_type, f"[00D1FF]Sending message {count} time(s)...")
                    for i in range(count):
                        await self._send_chat_reply(reply_id, chat_type, message)
                        if i + 1 < count:
                            await asyncio.sleep(1.0)
        elif low in ("/rashi", "/zodiac"):
            signs = [("Aries ♈","Red","9","Tuesday"),("Taurus ♉","Green","6","Friday"),("Gemini ♊","Yellow","5","Wednesday"),("Cancer ♋","White","2","Monday"),("Leo ♌","Orange","1","Sunday"),("Virgo ♍","Green","5","Wednesday"),("Libra ♎","Blue","6","Friday"),("Scorpio ♏","Maroon","9","Tuesday"),("Sagittarius ♐","Purple","3","Thursday"),("Capricorn ♑","Brown","8","Saturday"),("Aquarius ♒","Sky Blue","4","Saturday"),("Pisces ♓","Sea Blue","7","Thursday")]
            sign,color,number,day = random.choice(signs)
            await self._send_chat_reply(reply_id, chat_type, f"[00D1FF]HOROSCOPE (FOR FUN)\nSign: {sign}\nColor: {color}\nLucky Number: {number}\nDay: {day}")
        elif low.startswith("/lucky "):
            name = cmd.split(maxsplit=1)[1].strip().title()
            score = random.randint(1,100)
            await self._send_chat_reply(reply_id, chat_type, f"[00FF00]🍀 {name}'s lucky score today: {score}% (just for fun!)")
        elif low.startswith("/praisa "):
            name = cmd.split(maxsplit=1)[1].strip()
            lines = [f"🌟 {name}, your effort and hard work will pay off one day!",f"💎 {name}, be yourself—you have something special!",f"🚀 {name}, stay confident and keep moving forward!"]
            await self._send_chat_reply(reply_id, chat_type, random.choice(lines))
        elif low.startswith("/sadlater "):
            name = cmd.split(maxsplit=1)[1].strip()
            await self._send_chat_reply(reply_id, chat_type, f"💙 {name}, tough times will pass. Take care of yourself—better days are ahead.")
        elif low.startswith("/later "):
            name = cmd.split(maxsplit=1)[1].strip()
            await self._send_chat_reply(reply_id, chat_type, f"💌 Dear {name}, take care—may your coming days be filled with happiness.")
        elif low == "/wyr":
            prompts = ["Would you rather explore space or the deep ocean?","Would you rather master every instrument or every language?","Would you rather travel to the past or the future?","Would you rather have unlimited books or unlimited music?"]
            await self._send_chat_reply(reply_id, chat_type, "[00D1FF]🤔 WOULD YOU RATHER?\n" + random.choice(prompts))
        elif low == "/truth":
            prompts = ["What is one thing you are afraid to tell your friends?","What is your most embarrassing gaming moment?","Who was your first crush?","What is one habit you want to change?","What is the biggest lie you have ever told?"]
            await self._send_chat_reply(reply_id, chat_type, "[00D1FF]🧠 TRUTH QUESTION\n" + random.choice(prompts))
        elif low == "/quiz":
            questions = [
                ("Which planet is known as the Red Planet?", ["A) Venus", "B) Mars", "C) Jupiter"], "B) Mars"),
                ("What is the largest ocean on Earth?", ["A) Atlantic", "B) Indian", "C) Pacific"], "C) Pacific"),
                ("How many sides does a hexagon have?", ["A) 5", "B) 6", "C) 8"], "B) 6"),
                ("Which language is primarily used to style web pages?", ["A) HTML", "B) CSS", "C) SQL"], "B) CSS"),
            ]
            question, choices, answer = random.choice(questions)
            await self._send_chat_reply(reply_id, chat_type, "[00D1FF]❓ QUICK QUIZ\n" + question + "\n" + " | ".join(choices) + "\n[00FF00]Answer: " + answer)
        elif low == "/roll":
            a, b = random.randint(1, 6), random.randint(1, 6)
            await self._send_chat_reply(reply_id, chat_type, f"[00D1FF]🎲 Dice: {a} + {b} = {a+b}")
        elif low == "/weather":
            messages = ["☀️ The vibe is sunny today—keep smiling!", "🌧️ A little rain can't stop your shine.", "🌤️ Mixed vibes today; take it easy and stay positive."]
            await self._send_chat_reply(reply_id, chat_type, "[00D1FF]🌦️ FUN WEATHER (not live data)\n" + random.choice(messages))
        elif low.startswith("/love "):
            name = cmd.split(maxsplit=1)[1].strip()
            lines = [f"💗 {name}, you make ordinary moments feel special.", f"🌹 {name}, your smile can brighten someone's whole day.", f"✨ {name}, you deserve a love that feels safe and genuine."]
            await self._send_chat_reply(reply_id, chat_type, random.choice(lines) if name else "[FFFF00]Usage: /love <name>")
        elif low.startswith("/gali "):
            name = cmd.split(maxsplit=1)[1].strip()
            lines = [f"😂 {name}, your brain is still loading on 2G!", f"😅 {name}, even your shadow needs a GPS to follow you.", f"🤣 {name}, your plans have more bugs than a beta app!"]
            await self._send_chat_reply(reply_id, chat_type, random.choice(lines) if name else "[FFFF00]Usage: /gali <name>")
        elif low.startswith("/rt "):
            name = cmd.split(maxsplit=1)[1].strip()
            messages = [f"Hey {name}, hope your day is going great!", f"{name}, stay strong and keep smiling!", f"What's up, {name}? Sending positive vibes your way!"]
            await self._send_chat_reply(reply_id, chat_type, random.choice(messages) if name else "[FFFF00]Usage: /rt <name>")
        elif low == "/dare" or low.startswith("/dare "):
            parts = cmd.split(maxsplit=1)
            lang = parts[1].strip().lower() if len(parts) > 1 else "en"
            dares = {
                "en": ["Send a kind message to someone in the room.", "Share your funniest gaming fail.", "Say one thing you appreciate about your squad."],
                "bn": ["রুমের কাউকে একটি সুন্দর মেসেজ দাও।", "তোমার সবচেয়ে মজার গেমিং ভুলটি বলো।", "স্কোয়াডের একজনের ভালো একটি গুণ বলো।"],
                "hi": ["रूम में किसी को एक प्यारा संदेश भेजो।", "अपनी सबसे मजेदार गेमिंग गलती बताओ।", "अपनी टीम के किसी एक सदस्य की अच्छी बात बताओ।"],
            }
            if lang not in dares:
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /dare [en|bn|hi]")
            else:
                await self._send_chat_reply(reply_id, chat_type, "[00D1FF]🔥 DARE CHALLENGE\n" + random.choice(dares[lang]))
        elif low.startswith("/lag"):
            parts = cmd.strip().split()
            if len(parts) != 2 or not parts[1].isdigit():
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /lag <tc>")
                return
            if self._lag_prank_task and not self._lag_prank_task.done():
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]A lag prank is already running.")
                return
            team_code = parts[1]
            async def _run_lag_prank():
                stages = [
                    "[FF5555]⚠️ Connection unstable... (prank)",
                    f"[FFAA00]Reconnecting to team {team_code}... (fake)",
                    "[FF5555]⚠️ Network delay detected... (fake)",
                    "[00FF00]😂 Lag prank finished! No real packets were spammed.",
                ]
                for index, message in enumerate(stages):
                    if index:
                        await asyncio.sleep(15)
                    await self._send_chat_reply(reply_id, chat_type, message)
            self._lag_prank_task = asyncio.create_task(_run_lag_prank())
        elif low == "/menu" or low.startswith(("/menu ", "/emotes", "/emote-menu")):
            parts = cmd.split(maxsplit=1)
            if len(parts) > 1 and not parts[1].strip().isdigit():
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /menu [page]")
                return
            page = int(parts[1]) if len(parts) > 1 else 1
            await self._send_chat_reply(reply_id, chat_type, Nova.get_menu_page(page, per_page=8))
        elif low in ("/e", "/emote") or low.startswith(("/e ", "/emote ")):
            parts = cmd.split(maxsplit=2)
            if len(parts) < 2:
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /e <name|number> or /e <uid> <name|number>")
                return
            target = sender_uid
            emote_text = " ".join(parts[1:]).strip()
            if len(parts) == 3 and parts[1].isdigit():
                target = int(parts[1])
                emote_text = parts[2].strip()
            normalized = " ".join(emote_text.lower().replace("_", " ").replace("-", " ").split())
            emote_id = None
            if normalized.isdigit():
                # Accept menu index (0..N), legacy emote number, or a direct
                # Free Fire emote ID such as 909042007.
                numeric_value = int(normalized)
                if normalized in Nova.NUMBER_EMOTES:
                    emote_id = Nova.NUMBER_EMOTES[normalized]
                elif numeric_value in Nova.EMOTE_MAP:
                    emote_id = Nova.EMOTE_MAP[numeric_value]
                elif 909000000 <= numeric_value <= 909999999:
                    emote_id = numeric_value
            else:
                emote_id = Nova.NAME_EMOTES.get(normalized) or Nova.NAME_TO_EMOTE_ID.get(normalized)
                if not emote_id:
                    for number, display_name in Nova.EMOTE_MENU.items():
                        candidate = " ".join(str(display_name).lower().replace("_", " ").replace("-", " ").split())
                        if candidate == normalized:
                            emote_id = Nova.NUMBER_EMOTES.get(str(number))
                            if emote_id is None:
                                emote_id = Nova.EMOTE_MAP.get(int(number))
                            break
            if not emote_id:
                await self._send_chat_reply(reply_id, chat_type, "[FF0000]Emote not found. Use /menu and enter its number or full name.")
                return
            if not self.key or not self.iv or not self.online_writer or self.online_writer.is_closing():
                await self._send_chat_reply(reply_id, chat_type, "[FF0000]Game connection is offline or not ready.")
                return
            await self._send_chat_reply(reply_id, chat_type, "[00D1FF]Sending emote...")
            try:
                pkt = await Emote_k(int(target), int(emote_id), self.key, self.iv, self.region or "bd")
                self.online_writer.write(pkt)
                await self.online_writer.drain()
                await self._send_chat_reply(reply_id, chat_type, f"[00FF00]Emote sent: {emote_text}")
            except Exception as exc:
                await self._send_chat_reply(reply_id, chat_type, f"[FF0000]Emote error: {str(exc)[:100]}")
        elif low.startswith("/evo "):
            parts = cmd.split()
            if len(parts) != 3 or not parts[1].isdigit() or not parts[2].isdigit() or int(parts[2]) not in Nova.EMOTE_MAP:
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /evo <uid> <1-21>")
                return
            await self._send_chat_reply(reply_id, chat_type, "[00D1FF]Sending evolution emote...")
            try:
                pkt = await Emote_k(int(parts[1]), int(Nova.EMOTE_MAP[int(parts[2])]), self.key, self.iv, self.region or "bd")
                self.online_writer.write(pkt); await self.online_writer.drain()
                await self._send_chat_reply(reply_id, chat_type, f"[00FF00]Evolution emote {parts[2]} sent.")
            except Exception as exc:
                await self._send_chat_reply(reply_id, chat_type, f"[FF0000]Evo error: {str(exc)[:100]}")
        elif low == "/evos" or low.startswith("/evos "):
            if not self.key or not self.iv or not self.online_writer or self.online_writer.is_closing():
                await self._send_chat_reply(reply_id, chat_type, "[FF0000]Game connection is not ready.")
                return
            targets = [str(sender_uid)]
            for token in cmd.split()[1:]:
                if token.isdigit() and len(token) >= 7 and token not in targets:
                    targets.append(token)
            if self._evo_cycle_task and not self._evo_cycle_task.done():
                self._evo_cycle_task.cancel()
                try:
                    await self._evo_cycle_task
                except asyncio.CancelledError:
                    pass
            async def _run_evo_cycle():
                sent = 0
                try:
                    for emote_id in Nova.EVO_IDS:
                        if not self.online_writer or self.online_writer.is_closing():
                            raise ConnectionError("Game connection closed during evo cycle")
                        for target_uid in targets:
                            packet = await Emote_k(int(target_uid), int(emote_id), self.key, self.iv, self.region or "bd")
                            if not self.online_writer or self.online_writer.is_closing():
                                raise ConnectionError("Game connection closed before packet send")
                            self.online_writer.write(packet)
                            await self.online_writer.drain()
                            sent += 1
                        await asyncio.sleep(1.0)
                    await self._send_chat_reply(reply_id, chat_type, f"[00FF00]SUCCESS: Evo cycle completed. {sent} emote packet(s) sent.")
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    await self._send_chat_reply(reply_id, chat_type, f"[FF0000]FAILED: Evo cycle stopped after {sent} packet(s). {str(exc)[:100]}")
                    raise
            await self._send_chat_reply(reply_id, chat_type, "[00D1FF]Starting evo cycle...")
            self._evo_cycle_task = asyncio.create_task(_run_evo_cycle())
            await self._send_chat_reply(reply_id, chat_type, "[00FF00]Evo cycle started (one pass). Use /sevos to stop.")
        elif low == "/sevos":
            if self._evo_cycle_task and not self._evo_cycle_task.done():
                self._evo_cycle_task.cancel()
                try:
                    await self._evo_cycle_task
                except asyncio.CancelledError:
                    pass
                await self._send_chat_reply(reply_id, chat_type, "[00FF00]Evo cycle stopped.")
            else:
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]No evo cycle is running.")
        elif low.startswith("/animation"):
            anim_ids = {"1":914000002,"2":914000003,"3":914038001,"4":914039001,"5":914042001,"6":914044001,"7":914047001,"8":914047002,"9":914048001,"10":914050001,"11":914051001,"12":914053001}
            parts = cmd.split()
            if len(parts) != 2 or parts[1] not in anim_ids:
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /animation <1-12>")
                return
            await self._send_chat_reply(reply_id, chat_type, "[00D1FF]Sending animation...")
            pkt = await Nova.animation_packet(anim_ids[parts[1]], self.key, self.iv)
            self.online_writer.write(pkt); await self.online_writer.drain()
            await self._send_chat_reply(reply_id, chat_type, "[00FF00]Animation sent.")
        elif low.startswith("/b "):
            bundle_ids = {"1":914000002,"2":914000003,"3":914038001,"4":914039001,"5":914042001,"6":914044001,"7":914047001,"8":914047002,"9":914048001,"10":914050001,"11":914051001,"12":914053001,"13":914055001}
            parts = cmd.split()
            if len(parts) != 2 or parts[1] not in bundle_ids:
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /b <1-13>")
                return
            bid = bundle_ids[parts[1]]
            await self._send_chat_reply(reply_id, chat_type, "[00D1FF]Sending bundle...")
            for pkt in (await Nova.animation_packet(bid, self.key, self.iv), await Nova.Look_Changer(bid, self.key, self.iv, look_type=1, region=self.region or "bd")):
                self.online_writer.write(pkt); await self.online_writer.drain()
            await self._send_chat_reply(reply_id, chat_type, "[00FF00]Bundle packet sent.")
        elif low == "/sticker":
            pkt = await Nova.send_sticker_packet(sender_uid, reply_id, self.key, self.iv, nickname="MusicBot")
            if pkt and self.chat_writer and not self.chat_writer.is_closing():
                self.chat_writer.write(pkt); await self.chat_writer.drain()
            else:
                await self._send_chat_reply(reply_id, chat_type, "[FF0000]Sticker packet could not be sent.")
        elif low.startswith("/title") or low.startswith("/alltitles"):
            title_ids = [905090075,904990072,904990069,905190079,904090014,904090015,904090024,904090025,904090026,904090027,904990070,904990071]
            await self._send_chat_reply(reply_id, chat_type, "[00FFFF]Sending titles...")
            for tid in title_ids:
                pkt = await Nova.convert_kyro_to_your_system(sender_uid, reply_id, self.key, self.iv, nickname="MusicBot", title_id=tid)
                if pkt and self.chat_writer and not self.chat_writer.is_closing():
                    self.chat_writer.write(pkt); await self.chat_writer.drain()
                await asyncio.sleep(0.4)
            await self._send_chat_reply(reply_id, chat_type, "[00FF00]Title packets sent.")
        elif low == "/info" or low.startswith("/info "):
            parts = cmd.split()
            if len(parts) != 2 or not parts[1].isdigit():
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /info <uid>\\nExample: /info 2565553713")
                return
            target_uid = parts[1]
            await self._send_chat_reply(reply_id, chat_type, "[00F2EA]Fetching player information... Please wait.")
            try:
                ok, data = await Nova.get_player_info(target_uid)
                if not ok:
                    await self._send_chat_reply(reply_id, chat_type, f"[FF0000]Info API: {str(data)[:220]}")
                    return
                pages = Nova.format_player_info(data)
                if not pages:
                    await self._send_chat_reply(reply_id, chat_type, "[FF0000]Player info API returned empty data.")
                    return
                for index, page in enumerate(pages[:3]):
                    if index:
                        await asyncio.sleep(0.5)
                    await self._send_chat_reply(reply_id, chat_type, page)
            except Exception as exc:
                print(f"[DIABLO /info] UID {target_uid}: {exc}")
                await self._send_chat_reply(reply_id, chat_type, "[FF0000]Unable to fetch player information. Please try again.")
        elif low.startswith(("/check ", "/ban ")):
            parts = cmd.split()
            if len(parts) != 2 or not parts[1].isdigit():
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /check <uid>")
                return
            ok, data = await Nova.get_player_ban_status_api(parts[1])
            await self._send_chat_reply(reply_id, chat_type, str(data)[:900] if ok else f"[FF0000]{data}")
        elif low.startswith("/guild "):
            parts = cmd.split()
            if len(parts) not in (2,3) or not parts[1].isdigit():
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /guild <id> [region]")
                return
            ok, data = await Nova.get_guild_info_api(parts[1], parts[2] if len(parts)==3 else (self.region or "BD"))
            await self._send_chat_reply(reply_id, chat_type, str(data)[:900] if ok else f"[FF0000]{data}")
        elif low.startswith("/region "):
            parts = cmd.split()
            if len(parts) != 2 or not parts[1].isdigit():
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /region <uid>")
                return
            ok, data = await Nova.get_region_info_api(parts[1])
            await self._send_chat_reply(reply_id, chat_type, str(data)[:900] if ok else f"[FF0000]{data}")
        elif low.startswith("/status "):
            parts = cmd.split()
            if len(parts) == 2 and parts[1].isdigit():
                ok, data = await Nova.get_level_info_api(parts[1])
                await self._send_chat_reply(reply_id, chat_type, str(data)[:900] if ok else f"[FF0000]{data}")
            else:
                await self._send_chat_reply(reply_id, chat_type, "[FFFF00]Usage: /status <uid>")
        elif low.startswith(("/s1 ", "/s2 ", "/s3 ", "/s4 ", "/s5 ")) or low in ("/s1", "/s2", "/s3", "/s4", "/s5"):
            if not self.key or not self.iv:
                await self._send_chat_reply(reply_id, chat_type, "[FF0000]Game session is not ready.")
                return
            if not self.chat_writer or self.chat_writer.is_closing() or not self.online_writer or self.online_writer.is_closing():
                await self._send_chat_reply(reply_id, chat_type, "[FF0000]Game connection is offline.")
                return
            Nova.whisper_writer = self.chat_writer
            Nova.online_writer = self.online_writer
            Nova.bot_uid = int(self.account_uid or sender_uid)
            Nova.region = self.region or "bd"
            await Nova.handle_badge_command(
                low.split()[0][1:], cmd, sender_uid, reply_id,
                self.key, self.iv, self.region or "bd", chat_type
            )
        elif low == "/spm" or low.startswith("/spm "):
            parts = cmd.strip().split()
            if len(parts) != 2 or not parts[1].isdigit():
                await self._send_chat_reply(reply_id, chat_type, "[FF0000]Usage: /spm <uid>")
                return
            if not self.key or not self.iv or not self.online_writer or self.online_writer.is_closing():
                await self._send_chat_reply(reply_id, chat_type, "[FF0000]Game connection is not ready.")
                return
            Nova.whisper_writer = self.chat_writer
            Nova.online_writer = self.online_writer
            Nova.bot_uid = int(self.account_uid or sender_uid)
            target_uid = parts[1]
            await self._send_chat_reply(reply_id, chat_type, f"[00D1FF]Sending Player Request: {target_uid}...")
            try:
                packet = await Nova.SPamSqForSpm(target_uid, self.key, self.iv)
                if not packet:
                    raise RuntimeError("Request packet could not be created")
                await Nova.SEndPacKeT(self.chat_writer, self.online_writer, "OnLine", packet)
                await self._send_chat_reply(reply_id, chat_type, f"[00FF00]Player Request Sent Successfully! Target: {target_uid}")
            except Exception as exc:
                print(f"DIABLO /spm request error for {target_uid}: {exc}")
                await self._send_chat_reply(reply_id, chat_type, "[FF0000]Player Request Failed. Please try again.")
        elif cmd.startswith("/"):
            await self._send_chat_reply(reply_id, chat_type, "[FF0000]Unknown command! Use /help")

    async def _chat_keep_alive(self):
        ka_pkt = bytes.fromhex(f"02{self.region_code:02X}")
        while self.is_online and self.chat_writer and not self.chat_writer.is_closing():
            try:
                await asyncio.sleep(10)
                if self.chat_writer and not self.chat_writer.is_closing():
                    self.chat_writer.write(ka_pkt)
                    await asyncio.wait_for(self.chat_writer.drain(), timeout=3.0)
            except asyncio.CancelledError:
                break
            except Exception:
                break

    async def _read_chat_responses(self):
        try:
            while self.is_online and self.chat_reader:
                try:
                    header = await self.chat_reader.readexactly(5)
                    length = int.from_bytes(header[1:5], "big")
                    if length > 5_000_000:
                        break
                    body = await self.chat_reader.readexactly(length) if length else b""
                    if header[:2] == b"\x12\x00":
                        await self._handle_chat_packet(body)
                except asyncio.IncompleteReadError:
                    break
                except asyncio.CancelledError:
                    raise
                except Exception:
                    break
        except asyncio.CancelledError:
            pass

    def _handle_incoming_squad_packet(self, payload: bytes) -> bool:
        """Auto-accept incoming 0500 squad invites and play music when invited."""
        if not payload or not self.pgen:
            return False
        try:
            decoded = ProtoBuf(payload).protobuf()
        except Exception:
            return False
        if not isinstance(decoded, dict):
            return False
        f2 = decoded.get("2")
        f4 = decoded.get("4")
        f5 = decoded.get("5")
        if f2 == 5 and f4 == 3 and isinstance(f5, dict):
            owner_uid = f5.get("1")
            group_id = f5.get("8")
            if owner_uid and group_id:
                self._last_invite_owner = owner_uid
                print(f"[{self.uid[:8]}] [ONLINE] Squad invite from uid={owner_uid} group={group_id} -> accepting...")
                async def _accept():
                    try:
                        # Close the old UDP/voice client first so it cannot remain
                        # attached to the previous squad after accepting this invite.
                        await self._stop_voice_session()
                        old_udp = self._active_voice_client
                        if old_udp is not None:
                            try:
                                await old_udp.stop()
                            except Exception:
                                pass
                            self._active_voice_client = None
                        if self.online_writer and not self.online_writer.is_closing():
                            try:
                                self.online_writer.write(self.pgen.leave_squad(self.account_uid or 1))
                                await self.online_writer.drain()
                                await asyncio.sleep(0.15)
                            except Exception:
                                pass
                            self.online_writer.write(self.pgen.accept_squad(owner_uid, group_id))
                            await self.online_writer.drain()
                        self.busy = False
                        self.current_room_id = None
                        self.current_squad_id = None
                        self.current_squad_owner = None
                        self.current_team_chat_id = None
                    except Exception as e:
                        print(f"[{self.uid[:8]}] [INVITE ACCEPT ERROR] {e}")
                asyncio.create_task(_accept())
                return True
        if not self.busy and f2 == 5 and f4 != 3 and isinstance(f5, dict):
            sq = f5.get("1")
            owner_uid = self._last_invite_owner or sq or self.account_uid
            print(f"[{self.uid[:8]}] [TEAM F5] f4={f4} fields={ {k: f5.get(k) for k in ('1','14','16','17','31','33') if f5.get(k) is not None} }")
            for rk in ("17", "14", "31", "33"):
                rv = f5.get(rk)
                if rv:
                    raw_team_id = str(rv)
                    rv_str = raw_team_id
                    for _pfx in ("VN_", "BB_", "IDC1_"):
                        if rv_str.startswith(_pfx):
                            rv_str = rv_str[len(_pfx):]
                            break
                    if rv_str.isdigit() or "_" in rv_str:
                        print(f"[{self.uid[:8]}] [INVITE] Joined squad -> room={rv_str} (playing music)")
                        self.current_room_id = rv_str
                        self.current_squad_id = sq
                        self.current_squad_owner = owner_uid
                        asyncio.create_task(self._subscribe_team_chat(owner_uid, raw_team_id))
                        self.busy = True
                        trigger_music_pipeline(self, rv_str, sq)
                        return True
        return False

    async def _read_responses(self):
        try:
            while self.is_online:
                try:
                    header = await self.online_reader.readexactly(5)
                    length = int.from_bytes(header[1:5], "big")
                    if length > 5_000_000:
                        self.is_online = False
                        break
                    body = await self.online_reader.readexactly(length) if length else b""
                    if header[:2] == b"\x06\x00" and self._handle_incoming_friend_packet(body):
                        continue
                    if header[:2] == b"\x05\x00" and self._handle_incoming_squad_packet(body):
                        continue
                    await self.packet_queue.put(header + body)
                except asyncio.IncompleteReadError:
                    self.is_online = False
                    break
                except asyncio.CancelledError:
                    raise
                except Exception:
                    self.is_online = False
                    break
        except asyncio.CancelledError:
            pass

    async def _reconnect_loop(self):
        backoff = 15
        while not self._stop_reconnect:
            if not self.is_online and not self.busy:
                await asyncio.sleep(backoff)
                if self.busy:
                    continue
                try:
                    await self.login_and_connect()
                    backoff = 15
                except Exception as e:
                    print(f"[{self.uid[:8]}] Reconnect failed: {e} (retry in {backoff}s)")
                    backoff = min(backoff * 2, 120)
            await asyncio.sleep(5)

    async def start(self):
        await self.login_and_connect()
        self._stop_reconnect = False
        self.reconnect_task = asyncio.create_task(self._reconnect_loop())

    async def close(self):
        self._stop_reconnect = True
        self.is_online = False
        if self.keepalive_task: self.keepalive_task.cancel()
        if self.reconnect_task: self.reconnect_task.cancel()
        await self._safe_close_connection()

    def is_available(self) -> bool:
        # 10-minute safety timeout
        if self.busy and hasattr(self, '_busy_start_time') and time.time() - self._busy_start_time > 600:
            self.busy = False
        return self.is_online and not self.busy and time.time() >= self.cooldown_until

    async def run_host_bot(self, team_code: str, stay_in_team: bool = False) -> Tuple[bool, str]:
        async with self.lock:
            if self.busy: return False, "Bot is busy playing music in another team"
            self.busy = True
            self._busy_start_time = time.time()
        try:
            success, msg = await host_and_invite_once(self, team_code, stay_in_team=stay_in_team)
            if not success:
                self.busy = False
            return success, msg
        except Exception as e:
            self.busy = False
            return False, str(e)


#AccountManager
class AccountManager:
    def __init__(self, accounts_file: str = "bot.txt"):
        self.bots: List[BotInstance] = []
        self._rr_index = 0  # round-robin index
        self.load_accounts(accounts_file)

    def load_accounts(self, filename: str):
        """Load bot accounts from bot.txt.

        Supported formats:
          UID:PASSWORD                 (one account per line)
          bot_uid=UID                  (single-account config)
          bot_password=PASSWORD
        Environment variables BOT_UID/BOT_PASSWORD take precedence over
        the matching bot.txt key/value settings. Keep bot.txt private and
        out of public version control when it contains real credentials.
        """
        if not os.path.exists(filename):
            print(f"[Manager] Account file not found: {filename}")
            return

        file_uid = ""
        file_password = ""
        pairs = []
        with open(filename, "r", encoding="utf-8") as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                if line.lower().startswith("bot_uid="):
                    file_uid = line.split("=", 1)[1].strip()
                    continue
                if line.lower().startswith("bot_password="):
                    file_password = line.split("=", 1)[1].strip()
                    continue
                if ":" in line:
                    uid, password = line.split(":", 1)
                    uid, password = uid.strip(), password.strip()
                    if uid and password:
                        pairs.append((uid, password))

        env_uid = os.getenv("BOT_UID", "").strip()
        env_password = os.getenv("BOT_PASSWORD", "").strip()
        config_uid = env_uid or file_uid
        config_password = env_password or file_password
        if config_uid and config_password:
            pairs.append((config_uid, config_password))

        seen = set()
        for uid, password in pairs:
            if uid not in seen:
                self.bots.append(BotInstance(uid, password))
                seen.add(uid)
        print(f"[Manager] Loaded {len(self.bots)} account(s) from {filename}")

    async def start_all(self):
        tasks = [bot.start() for bot in self.bots]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        online = sum(1 for b in self.bots if b.is_online)
        print(f"[Manager] {online}/{len(self.bots)} bot online")

    async def get_available_bot(self) -> Optional[BotInstance]:
        n = len(self.bots)
        for i in range(n):
            bot = self.bots[(self._rr_index + i) % n]
            if bot.is_available():
                self._rr_index = (self._rr_index + i + 1) % n
                return bot
        return None

    def status(self) -> Dict:
        total   = len(self.bots)
        online  = sum(1 for b in self.bots if b.is_online)
        busy    = sum(1 for b in self.bots if b.busy)
        free    = sum(1 for b in self.bots if b.is_available())
        return {"total": total, "online": online, "busy": busy, "free": free}

    async def invite_and_host(self, team_code: str) -> Dict:
        bot = await self.get_available_bot()
        if not bot:
            st = self.status()
            if st["online"] == 0:
                return {"success": False, "message": "No bots online"}
            return {
                "success": False,
                "message": f"All bots busy ({st['busy']}/{st['online']} active)"
            }
        success, msg = await bot.run_host_bot(team_code)
        return {"success": success, "message": msg}


# Engine entry point. The Flask web application lives in app.py.
def run_engine():
    global loop, manager
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    manager = AccountManager(os.getenv("BOT_ACCOUNTS_FILE", "bot.txt"))
    loop.run_until_complete(manager.start_all())
    try:
        loop.run_forever()
    except KeyboardInterrupt:
        for bot in manager.bots:
            loop.run_until_complete(bot.close())


if __name__ == "__main__":
    run_engine()
