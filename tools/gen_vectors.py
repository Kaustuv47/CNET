#!/usr/bin/env python3
"""
CNET reference implementation of the wire format, handshake math and golden vectors.

This script is the executable definition of SDS section 5. It is NOT production code: it exists so that the C
implementation can be checked byte-for-byte. Run:  python3 tools/gen_vectors.py > test/golden/vectors.txt
Requires: pip install cryptography   (only for AES-128-GCM)
"""
import hashlib, hmac, struct, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

# ------------------------------------------------------------------ CBOR (definite lengths, shortest ints)
def _hdr(major, n):
    if n < 24:        return bytes([(major << 5) | n])
    if n < 0x100:     return bytes([(major << 5) | 24, n])
    if n < 0x10000:   return bytes([(major << 5) | 25]) + struct.pack(">H", n)
    if n < 2**32:     return bytes([(major << 5) | 26]) + struct.pack(">I", n)
    return bytes([(major << 5) | 27]) + struct.pack(">Q", n)

def c_uint(n):  assert n >= 0; return _hdr(0, n)
def c_int(n):   return _hdr(0, n) if n >= 0 else _hdr(1, -1 - n)
def c_bool(b):  return b"\xf5" if b else b"\xf4"
def c_bstr(b):  return _hdr(2, len(b)) + bytes(b)
def c_tstr(s):  e = s.encode(); return _hdr(3, len(e)) + e
def c_array(items):  return _hdr(4, len(items)) + b"".join(items)
def c_map(pairs):    return _hdr(5, len(pairs)) + b"".join(k + v for k, v in pairs)
def c_imap(d):       # unsigned-int keys, ASCENDING order
    return c_map([(c_uint(k), d[k]) for k in sorted(d)])

# ------------------------------------------------------------------ constants
HDR = 10
T = dict(HELLO=1, HELLO_R=2, AUTH=3, AUTH_OK=4, OFFER=5, OFFER_ACK=6, READY=7, UPDATE=8,
         CALL=0x10, REPLY=0x11, EVENT=0x12, CANCEL=0x13, SREL=0x14, SACK=0x15, BULK=0x16,
         PING=0x20, PONG=0x21, CLOSE=0x30, ERROR=0x7F)
FLAG_ENC = 1
QOS_REL0 = 0x40
QOS_EVT0 = 0xC0
AUTH_NONE, AUTH_PSK = 1, 2

def header(type_, flags, qos, sid, seq, ln):
    return struct.pack("<BBBBHHH", 3, type_, flags, qos, sid, seq & 0xFFFF, ln)

# ------------------------------------------------------------------ descriptors and hashing
def op(id_, name, args, ret):  return c_imap({1: c_uint(id_), 2: c_tstr(name), 3: c_tstr(args), 4: c_tstr(ret)})
def ev(id_, name, fields):     return c_imap({1: c_uint(id_), 2: c_tstr(name), 3: c_tstr(fields)})

def _enc_attrs(attrs):
    pairs = sorted(attrs, key=lambda kv: kv[0].encode())
    return c_map([(c_tstr(k), v) for k, v in pairs])

def descriptor(aid, name, ver, desc, ops, evs=(), attrs=()):
    ver_b = bytes(ver)
    assert len(ver_b) == 4 and 1 <= len(desc.encode()) <= 128
    d = {0: c_uint(1), 1: c_uint(aid), 2: c_tstr(name), 3: c_bstr(ver_b), 4: c_tstr(desc)}
    d[5] = c_array([op(*o) for o in ops])
    if evs:   d[6] = c_array([ev(*e) for e in evs])
    if attrs: d[7] = _enc_attrs(attrs)
    return c_imap(d)

def inst_descriptor(iid, name, aids, attrs=()):
    d = {0: c_uint(2), 1: c_uint(iid), 3: c_array([c_uint(a) for a in sorted(aids)])}
    if name:  d[2] = c_tstr(name)
    if attrs: d[4] = _enc_attrs(attrs)
    return c_imap(d)

def abil_hash(descs):   # descs: list of encoded Kind-1 + Kind-2 descriptors in canonical order
    return hashlib.sha256(_hdr(4, len(descs)) + b"".join(descs)).digest()[:8]

# Fixture abilities (also implemented by the C test plugin "testfix"). aids = alphabetical position among
# the node's local abilities, starting at 1. Attrs values: c_uint / c_tstr / c_bool.
BLUETOOTH = lambda aid: descriptor(aid, "cnet.bluetooth", (1, 0, 0, 0), "BLE device scan", [
    (1, "scan", "duration_ms:u16", "addr:str,rssi:i8,name:str")])
WIFI = lambda aid: descriptor(aid, "cnet.wifi", (1, 0, 0, 0), "Wi-Fi scan and status", [
    (1, "scan", "", "ssid:str,rssi:i8,chan:u8"),
    (2, "status", "", "connected:bool,ssid:str,ip:str")])
GPIO = lambda aid: descriptor(aid, "cnet.gpio", (1, 0, 0, 0), "GPIO pin I/O and edges", [
    (1, "write", "level:u8,hold_ms:u32?", ""),
    (2, "read", "", "level:u8")],
    evs=[(1, "edge", "level:u8,ts_us:u64")], attrs=[("voltage_mv", c_uint(3300))])
FS = lambda aid: descriptor(aid, "cnet.fs", (1, 0, 0, 0), "Filesystem directory and file read", [
    (1, "list", "path:str,start:u32", "count:u32"),
    (2, "read", "path:str,offset:u64,len:u32", "data:bytes")])

ESP32_DESCS = [
    BLUETOOTH(1), GPIO(2), WIFI(3),
    inst_descriptor(0, "node", [1, 3]),
    inst_descriptor(1, "gpio1", [2]),
    inst_descriptor(2, "gpio2", [2]),
    inst_descriptor(4, "gpio4", [2]),
    inst_descriptor(5, "gpio5", [2]),
    inst_descriptor(18, "gpio18", [2]),
    inst_descriptor(19, "gpio19", [2]),
]
MAC_DESCS = [
    BLUETOOTH(1), FS(2), WIFI(3),
    inst_descriptor(0, "node", [1, 2, 3]),
    inst_descriptor(1, "root1", [2]),
]

def plan_chunks(descs, peer_max_frame):
    """Greedy: pack descriptors in order while the OFFER payload fits peer_max_frame - HDR - TAG."""
    limit = peer_max_frame - HDR - 16
    def size(group):
        return len(offer_payload(b"\0" * 8, True, 0, 1, group))
    chunks, cur = [], []
    for d in descs:
        if cur and size(cur + [d]) > limit:
            chunks.append(cur); cur = []
        cur.append(d)
        assert size(cur) <= limit, "single descriptor does not fit the peer's max_frame"
    chunks.append(cur)
    return chunks

def offer_payload(h, full, idx, count, descs):
    d = {1: c_bstr(h), 2: c_bool(full), 3: c_uint(idx), 4: c_uint(count)}
    if full: d[5] = c_array(descs)
    return c_imap(d)

# ------------------------------------------------------------------ handshake math
def mac(psk, who, n_i, n_r, id_i, id_r):
    return hmac.new(psk, b"cnet-auth-" + who + n_i + n_r + id_i + id_r, hashlib.sha256).digest()

def hkdf_extract(salt, ikm): return hmac.new(salt, ikm, hashlib.sha256).digest()
def hkdf_expand(prk, info, n):
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest(); out += t; i += 1
    return out[:n]

def derive(psk, n_i, n_r, sid=3):
    master = hkdf_extract(n_i + n_r, psk)
    k_bind = hkdf_expand(master, b"cnet-bind", 32)
    ep = hkdf_expand(master, b"cnet-epoch", 4)
    prk = hkdf_extract(n_i + n_r, master)
    sid_le = struct.pack("<H", sid)
    return dict(master=master, k_bind=k_bind, epoch=ep, prk=prk,
                k_i2r=hkdf_expand(prk, b"cnet-p-key-i2r" + sid_le, 16),
                k_r2i=hkdf_expand(prk, b"cnet-p-key-r2i" + sid_le, 16),
                iv_i2r=hkdf_expand(prk, b"cnet-p-iv-i2r" + sid_le, 4),
                iv_r2i=hkdf_expand(prk, b"cnet-p-iv-r2i" + sid_le, 4))

class Tx:
    """One direction of a session: counts EVERY frame; encrypts when key is set."""
    def __init__(self, sid_fn, key=None, iv=None):
        self.ctr, self.key, self.iv, self.sid_fn, self.log = 0, key, iv, sid_fn, []
    def send(self, name, payload, qos=QOS_REL0, encrypt=False):
        t = T[name]; sid = self.sid_fn(name)
        flags = FLAG_ENC if encrypt else 0
        h = header(t, flags, qos, sid, self.ctr, len(payload))
        if encrypt:
            nonce = self.iv + struct.pack(">Q", self.ctr)
            body = AESGCM(self.key).encrypt(nonce, payload, h)       # ciphertext || tag
        else:
            body = payload
        frame = h + body
        self.log.append((name, self.ctr, frame, payload)); self.ctr += 1
        return frame

def hello_payload(node_id, name, profile, max_frame, features, h, auth_modes, nonce, reply=None):
    d = {1: c_uint(6), 2: c_bstr(node_id), 3: c_tstr(name), 4: c_uint(profile), 5: c_uint(max_frame),
         6: c_uint(features), 7: c_bstr(h), 8: c_uint(auth_modes), 9: c_bstr(nonce)}
    if reply is not None:
        d[10] = c_bool(reply[0]); d[11] = c_uint(reply[1])
    return c_imap(d)

def hx(b): return b.hex()

def main():
    out = []
    def emit(name, data, note=None):
        if note: out.append("# " + note)
        out.append(f"{name} = {hx(data)}")
    def sec(title): out.append(""); out.append("# " + "=" * 70); out.append("# " + title); out.append("# " + "=" * 70)

    sec("SELF-CHECKS (primitives vs. published vectors)")
    # RFC 5869 A.1
    ikm = bytes([0x0b] * 22); salt = bytes(range(13)); info = bytes(range(0xf0, 0xfa))
    okm = hkdf_expand(hkdf_extract(salt, ikm), info, 42)
    lib = HKDF(algorithm=hashes.SHA256(), length=42, salt=salt, info=info).derive(ikm)
    assert okm == lib
    emit("rfc5869_a1_okm", okm, "RFC 5869 A.1: IKM=0x0b*22 salt=00..0c info=f0..f9 L=42")
    # RFC 4231 test case 1
    m = hmac.new(bytes([0x0b] * 20), b"Hi There", hashlib.sha256).digest()
    assert m.hex() == "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    emit("rfc4231_tc1_hmac", m, "RFC 4231 test case 1: key=0x0b*20 data='Hi There'")
    # GCM test case 2 (McGrew & Viega)
    ct = AESGCM(bytes(16)).encrypt(bytes(12), bytes(16), b"")
    assert ct.hex() == "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf"
    emit("gcm_tc2_ct_tag", ct, "AES-128-GCM: key=0*16 iv=0*12 pt=0*16 aad=empty -> ct||tag")

    sec("CBOR + FRAME: the 'turn on GPIO 1' example (plaintext view; seq follows the counter rule)")
    call = c_array([c_uint(7), c_uint(2), c_uint(1), c_uint(1), c_imap({1: c_uint(1)}), c_uint(100)])
    assert call.hex() == "8607020101a101011864"
    reply = c_array([c_uint(7), c_int(0), c_array([])])
    assert reply.hex() == "83070080"
    emit("call_payload", call, "CALL [call_id=7, aid=2, inst=1, op=1(write), args={1: 1}, op_timeout=100ms]")
    emit("reply_payload", reply, "REPLY [call_id=7, status=0, results=[]]")
    emit("call_frame_plain",  header(T["CALL"], 0, QOS_REL0, 3, 5, len(call)) + call, "CALL frame, sid=3, seq=5, no ENC")
    emit("reply_frame_plain", header(T["REPLY"], 0, QOS_REL0, 3, 5, len(reply)) + reply, "REPLY frame, sid=3, seq=5, no ENC")
    emit("ping_payload", c_array([c_uint(1), c_uint(0), c_uint(0)]), "PING [token=1, rx_high_seq=0, hold_gen=0]")
    emit("event_payload", c_array([c_uint(2), c_uint(4), c_uint(1), c_array([c_uint(1), c_uint(123456)]), c_uint(1000000)]),
         "EVENT [aid=2, inst=4, ev=1(edge), fields=[level=1, ts_us=123456], ts_us=1000000]")

    sec("DESCRIPTORS and HASHES (fixture abilities; see SDS section 8.2 for the C definitions)")
    for nm, d in (("desc_bluetooth_aid1", BLUETOOTH(1)), ("desc_gpio_aid2", GPIO(2)), ("desc_wifi_aid3", WIFI(3)),
                  ("desc_fs_aid2", FS(2)), ("desc_inst_gpio2", inst_descriptor(2, "gpio2", [2]))):
        emit(nm, d)
    h_esp = abil_hash(ESP32_DESCS); h_mac = abil_hash(MAC_DESCS)
    emit("hash_esp32_all", h_esp, "SHA-256(array(3) || bluetooth || gpio || wifi)[0:8]")
    emit("hash_mac_all", h_mac, "SHA-256(array(3) || bluetooth || fs || wifi)[0:8]")
    emit("hash_empty", abil_hash([]), "SHA-256(0x80)[0:8]  (nothing exported, e.g. unpaired peer)")

    sec("HANDSHAKE TRANSCRIPT: Mac (initiator, FULL) <-> ESP32 (responder, LITE), PSK auth")
    psk = bytes(range(32))
    id_i = bytes.fromhex("0102030405060708"); id_r = bytes.fromhex("a1a2a3a4a5a6a7a8")
    n_i = bytes(range(0x00, 0x100, 0x11))[:16];  n_i = bytes(0x11 * i for i in range(16))
    n_r = bytes(0xff - 0x11 * i for i in range(16))
    SID = 3
    emit("psk", psk); emit("node_id_initiator", id_i, "name=mac-dev, FULL, max_frame=16384")
    emit("node_id_responder", id_r, "name=esp32-a1b2, LITE, max_frame=512, responder assigns sid=3")
    emit("nonce_initiator", n_i); emit("nonce_responder", n_r)

    k = derive(psk, n_i, n_r, SID)
    for kk in ("master", "k_bind", "epoch", "prk", "k_i2r", "k_r2i", "iv_i2r", "iv_r2i"): emit("derived_" + kk, k[kk])
    mac_i = mac(psk, b"i", n_i, n_r, id_i, id_r); mac_r = mac(psk, b"r", n_i, n_r, id_i, id_r)
    emit("mac_initiator", mac_i, "HMAC(psk, 'cnet-auth-i' || n_i || n_r || id_i || id_r)")
    emit("mac_responder", mac_r, "HMAC(psk, 'cnet-auth-r' || n_i || n_r || id_i || id_r)")

    feats = 0x07
    sid_i = lambda name: 0 if name in ("HELLO",) else SID
    sid_r = lambda name: 0 if name in ("HELLO_R",) else SID
    I = Tx(sid_i, k["k_i2r"], k["iv_i2r"]); R = Tx(sid_r, k["k_r2i"], k["iv_r2i"])

    # --- frames in per-direction order. Plain: HELLO, AUTH | HELLO_R, AUTH_OK. Encrypted afterwards.
    I.send("HELLO", hello_payload(id_i, "mac-dev", 1, 16384, feats, h_mac, AUTH_NONE | AUTH_PSK, n_i))
    R.send("HELLO_R", hello_payload(id_r, "esp32-a1b2", 0, 512, feats, h_esp, AUTH_NONE | AUTH_PSK, n_r, reply=(False, SID)))
    I.send("AUTH", c_imap({1: c_uint(AUTH_PSK), 2: c_bstr(mac_i), 3: c_bool(False)}))
    R.send("AUTH_OK", c_imap({1: c_uint(AUTH_PSK), 2: c_bstr(mac_r), 3: c_uint(1)}))

    ch_i = plan_chunks(MAC_DESCS, min(16384, 512)); ch_r = plan_chunks(ESP32_DESCS, min(512, 16384))
    assert len(ch_i) == 1 and len(ch_r) == 2, (len(ch_i), len(ch_r))
    I.send("OFFER", offer_payload(h_mac, True, 0, len(ch_i), ch_i[0]), encrypt=True)
    for ci, ch in enumerate(ch_r):
        R.send("OFFER", offer_payload(h_esp, True, ci, len(ch_r), ch), encrypt=True)
    I.send("OFFER_ACK", c_imap({1: c_bstr(h_esp), 2: c_int(0)}), encrypt=True)
    R.send("OFFER_ACK", c_imap({1: c_bstr(h_mac), 2: c_int(0)}), encrypt=True)
    I.send("READY", b"", encrypt=True); R.send("READY", b"", encrypt=True)
    I.send("CALL", call, encrypt=True)
    R.send("REPLY", reply, encrypt=True)

    for tag, X in (("I", I), ("R", R)):
        for name, ctr, frame, payload in X.log:
            emit(f"frame_{tag}_{ctr}_{name}", frame, f"{'initiator (Mac)' if tag=='I' else 'responder (ESP32)'} sends {name}, counter {ctr}, payload {len(payload)} B")
    # offer chunk-planning example: force a tiny peer so the planner splits (max_frame = 200)
    small = plan_chunks(ESP32_DESCS, 200)
    emit("plan_chunks_peer200_counts", bytes(len(c) for c in small), "descriptors per OFFER chunk when the peer max_frame is 200 (one byte per chunk)")
    return "\n".join(out)

if __name__ == "__main__":
    sys.stdout.write("# CNET golden vectors - generated by tools/gen_vectors.py (reference implementation). All values hex.\n")
    sys.stdout.write(main() + "\n")
