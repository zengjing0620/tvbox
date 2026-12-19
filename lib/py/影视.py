# -*- coding: utf-8 -*-
"""
4K影视 TVBox Python 源
目标 App : com.kaiyu.guangying  v6.0.5 (Flutter)
通信协议 : 明文 HTTP 网关 + P-256 ECDH 握手 + AES-256-GCM 数据帧 + protobuf 信封

同源说明（已实测验证）：
  4K影视(com.kaiyu.guangying) 与 影汇视频(com.jz.szsxj.er) 共用同一套网关后端：
    - 4K影视 6.0.5 的 libapp.so 内含 X-Handshake-Key / X-Session-Id / /app/bn/ 路径
    - 两个包名在同一网关上均能握手成功，boot 返回体仅差 1 字节（App 名长度）
    - 网关不校验包名，故本协议实现可直接复用于该系列任一 App

设计原则：
  1. 零第三方依赖 —— 只用 Python 标准库；AES / GCM / P-256 ECDH / protobuf 全部内置实现
     （TVBox 的 Chaquopy 环境装不上 pycryptodome，必须自带）
  2. 会话 12 小时内存复用，失效码 10005/10006 自动重握手重试一次
  3. 播放优先走网关服务端解析 (3,69)，绕过解析器 IP 白名单限制

作者：逆向自 影汇视频 1.2.0
"""

import base64
import gzip
import hashlib
import hmac
import json
import os
import random
import re
import struct
import threading
import time
import zlib

try:
    import urllib.request as _urq
    import urllib.error as _ure
    import urllib.parse as _urp
except Exception:
    import urllib2 as _urq
    _ure = None
    import urllib as _urp

try:
    from base.spider import Spider as BaseSpider
except Exception:
    class BaseSpider(object):
        pass


# ============================================================================
#                              常量 / 配置
# ============================================================================

GW = os.environ.get('YINGHUI_GW') or 'http://103.236.63.252:19987/app/bn/v2'

UA_DART = 'Dart/3.12 (dart:io)'
UA_PC = ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
         '(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36')

PKG_NAME = 'com.kaiyu.guangying'
APP_NAME = '4K影视'
APP_VER = '6.0.5'
APP_VER_CODE = '605'

SESSION_MAX_AGE = 12 * 3600
HTTP_TIMEOUT = 25

# boot 失败时的兜底分类（与线上实测下发一致）
FALLBACK_CLASSES = [
    {'type_id': '1', 'type_name': '电影'},
    {'type_id': '2', 'type_name': '剧集'},
    {'type_id': '3', 'type_name': '综艺'},
    {'type_id': '4', 'type_name': '动漫'},
    {'type_id': '5', 'type_name': '记录'},
    {'type_id': '20', 'type_name': '直播'},
]

# 4K影视网关下发的真实线路表（boot 未下发时用这套兜底，与 App 显示一致）
FALLBACK_SRC_NAMES = {
    'bba': '蓝光1', 'co': '蓝光2', 'zijianm3u8': '4K', 'jplink': '金牌',
    'qq': '蓝光①', 'qiyi': '蓝光②', 'mgtv': '蓝光③', 'youku': '蓝光④',
    'bilibili': '蓝光⑤',
    'xiguam3u8': '西瓜', '1080zyk': '柚子', 'ffm3u8': '非凡',
    'rose': '超清', 'live': '直播',
}

# 解析器兜底（id -> api）；真实值由 boot 的 f7 下发覆盖
FALLBACK_PARSERS = [
    {'id': 3, 'name': '官解4K', 'api': 'http://43.248.185.60:9993/api/?key=R4zayG5ckYACxAwVRd&url=',
     'supports': set(['qq'])},
    {'id': 4, 'name': '官方解析',
     'api': 'http://123.99.198.141:31000/api/?key=d3a2222e-4b61-4cdd-a70a-473276f0f8b7&url=',
     'supports': set(['qq', 'qiyi', 'youku', 'mgtv', 'bilibili'])},
    {'id': 6, 'name': '咖啡专线',
     'api': 'http://123.99.198.141:31000/api/?key=d3a2222e-4b61-4cdd-a70a-473276f0f8b7&url=',
     'supports': set(['covip'])},
    {'id': 7, 'name': '山海4K',
     'api': 'https://vip.xophp.com/api/?key=9dbca34973b44ef2b90760626895500f&url=',
     'supports': set(['shvip', 'sh4k'])},
]


# ============================================================================
#                          第一部分：AES-256 纯实现
# ============================================================================

_SBOX = bytes([
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
])

_INV_SBOX = bytearray(256)
for _i in range(256):
    _INV_SBOX[_SBOX[_i]] = _i
_INV_SBOX = bytes(_INV_SBOX)

_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c]


def _xtime(a):
    a <<= 1
    if a & 0x100:
        a = (a ^ 0x1b) & 0xff
    return a


def _mul(a, b):
    """GF(2^8) 乘法"""
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        b >>= 1
        a = _xtime(a)
    return p & 0xff


_M2 = [_mul(i, 2) for i in range(256)]
_M3 = [_mul(i, 3) for i in range(256)]
_M9 = [_mul(i, 9) for i in range(256)]
_M11 = [_mul(i, 11) for i in range(256)]
_M13 = [_mul(i, 13) for i in range(256)]
_M14 = [_mul(i, 14) for i in range(256)]


class AES(object):
    """AES-128/192/256 分组密码（列主序状态，支持 CBC / CTR）"""

    def __init__(self, key):
        self.nk = len(key) // 4
        self.nr = self.nk + 6
        self._expand(key)

    def _expand(self, key):
        nk, nr = self.nk, self.nr
        sbox = _SBOX
        w = []
        for i in range(nk):
            w.append(list(key[4 * i:4 * i + 4]))
        for i in range(nk, 4 * (nr + 1)):
            t = list(w[i - 1])
            if i % nk == 0:
                t = t[1:] + t[:1]
                t = [sbox[x] for x in t]
                t[0] ^= _RCON[i // nk - 1]
            elif nk > 6 and i % nk == 4:
                t = [sbox[x] for x in t]
            w.append([w[i - nk][j] ^ t[j] for j in range(4)])
        # 压平成轮密钥
        self.rk = []
        for r in range(nr + 1):
            rk = []
            for c in range(4):
                rk.extend(w[4 * r + c])
            self.rk.append(rk)

    def enc_block(self, block):
        s = list(block)
        rk = self.rk
        s = [s[i] ^ rk[0][i] for i in range(16)]
        sbox = _SBOX
        for r in range(1, self.nr):
            # SubBytes + ShiftRows
            t = [0] * 16
            for c in range(4):
                b = 4 * c
                t[b + 0] = sbox[s[b + 0]]
                t[b + 1] = sbox[s[4 * ((c + 1) & 3) + 1]]
                t[b + 2] = sbox[s[4 * ((c + 2) & 3) + 2]]
                t[b + 3] = sbox[s[4 * ((c + 3) & 3) + 3]]
            # MixColumns
            k = rk[r]
            for c in range(4):
                b = 4 * c
                a0, a1, a2, a3 = t[b], t[b + 1], t[b + 2], t[b + 3]
                s[b + 0] = _M2[a0] ^ _M3[a1] ^ a2 ^ a3 ^ k[b + 0]
                s[b + 1] = a0 ^ _M2[a1] ^ _M3[a2] ^ a3 ^ k[b + 1]
                s[b + 2] = a0 ^ a1 ^ _M2[a2] ^ _M3[a3] ^ k[b + 2]
                s[b + 3] = _M3[a0] ^ a1 ^ a2 ^ _M2[a3] ^ k[b + 3]
        # 末轮
        t = [0] * 16
        for c in range(4):
            b = 4 * c
            t[b + 0] = sbox[s[b + 0]]
            t[b + 1] = sbox[s[4 * ((c + 1) & 3) + 1]]
            t[b + 2] = sbox[s[4 * ((c + 2) & 3) + 2]]
            t[b + 3] = sbox[s[4 * ((c + 3) & 3) + 3]]
        k = rk[self.nr]
        return bytes([t[i] ^ k[i] for i in range(16)])

    def dec_block(self, block):
        s = list(block)
        rk = self.rk
        isb = _INV_SBOX
        nr = self.nr
        s = [s[i] ^ rk[nr][i] for i in range(16)]
        for r in range(nr - 1, 0, -1):
            # InvShiftRows + InvSubBytes
            t = [0] * 16
            for c in range(4):
                b = 4 * c
                t[b + 0] = isb[s[b + 0]]
                t[b + 1] = isb[s[4 * ((c - 1) & 3) + 1]]
                t[b + 2] = isb[s[4 * ((c - 2) & 3) + 2]]
                t[b + 3] = isb[s[4 * ((c - 3) & 3) + 3]]
            # AddRoundKey 必须在 InvMixColumns 之前
            k = rk[r]
            for c in range(4):
                b = 4 * c
                a0 = t[b] ^ k[b]
                a1 = t[b + 1] ^ k[b + 1]
                a2 = t[b + 2] ^ k[b + 2]
                a3 = t[b + 3] ^ k[b + 3]
                s[b + 0] = _M14[a0] ^ _M11[a1] ^ _M13[a2] ^ _M9[a3]
                s[b + 1] = _M9[a0] ^ _M14[a1] ^ _M11[a2] ^ _M13[a3]
                s[b + 2] = _M13[a0] ^ _M9[a1] ^ _M14[a2] ^ _M11[a3]
                s[b + 3] = _M11[a0] ^ _M13[a1] ^ _M9[a2] ^ _M14[a3]
        t = [0] * 16
        for c in range(4):
            b = 4 * c
            t[b + 0] = isb[s[b + 0]]
            t[b + 1] = isb[s[4 * ((c - 1) & 3) + 1]]
            t[b + 2] = isb[s[4 * ((c - 2) & 3) + 2]]
            t[b + 3] = isb[s[4 * ((c - 3) & 3) + 3]]
        k = rk[0]
        return bytes([t[i] ^ k[i] for i in range(16)])

    # ---------------- CBC ----------------

    def cbc_encrypt(self, data, iv):
        out = bytearray()
        prev = bytes(iv)
        for i in range(0, len(data), 16):
            blk = data[i:i + 16]
            x = bytes([blk[j] ^ prev[j] for j in range(16)])
            prev = self.enc_block(x)
            out += prev
        return bytes(out)

    def cbc_decrypt(self, data, iv, unpad=False):
        out = bytearray()
        prev = bytes(iv)
        for i in range(0, len(data), 16):
            blk = data[i:i + 16]
            if len(blk) < 16:
                break
            p = self.dec_block(blk)
            out += bytes([p[j] ^ prev[j] for j in range(16)])
            prev = blk
        r = bytes(out)
        return _pkcs7_unpad(r) if unpad else r

    # ---------------- CTR (GCM 用) ----------------

    def ctr(self, data, counter0):
        """counter0: 16 字节初始计数器；每块 inc32"""
        out = bytearray()
        ctr = bytearray(counter0)
        for i in range(0, len(data), 16):
            ks = self.enc_block(bytes(ctr))
            chunk = data[i:i + 16]
            out += bytes([chunk[j] ^ ks[j] for j in range(len(chunk))])
            # inc32：只递增最后 4 字节
            n = (ctr[12] << 24) | (ctr[13] << 16) | (ctr[14] << 8) | ctr[15]
            n = (n + 1) & 0xffffffff
            ctr[12] = (n >> 24) & 0xff
            ctr[13] = (n >> 16) & 0xff
            ctr[14] = (n >> 8) & 0xff
            ctr[15] = n & 0xff
        return bytes(out)


def _pkcs7_pad(data, bs=16):
    n = bs - (len(data) % bs)
    return data + bytes([n]) * n


def _pkcs7_unpad(data):
    if not data:
        return data
    n = data[-1]
    if 1 <= n <= 16 and n <= len(data):
        return data[:-n]
    return data


# ============================================================================
#                        第二部分：AES-GCM 纯实现
# ============================================================================

_GCM_R = 0xE1000000000000000000000000000000


def _gf128_mul(x, y):
    """GF(2^128) 无进位乘法（GCM 规范）"""
    z = 0
    v = x
    for i in range(128):
        if (y >> (127 - i)) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ _GCM_R
        else:
            v >>= 1
    return z


def _ghash(h, a, c):
    """h: 16B int；a: AAD bytes；c: 密文 bytes"""
    x = 0
    for buf in (a, c):
        for i in range(0, len(buf), 16):
            blk = buf[i:i + 16]
            if len(blk) < 16:
                blk = blk + b'\x00' * (16 - len(blk))
            x = _gf128_mul(x ^ int.from_bytes(blk, 'big'), h)
    lens = (len(a) * 8) << 64 | (len(c) * 8)
    x = _gf128_mul(x ^ lens, h)
    return x


class GCM(object):
    def __init__(self, key, nonce):
        self.aes = AES(key)
        self.h = int.from_bytes(self.aes.enc_block(b'\x00' * 16), 'big')
        if len(nonce) == 12:
            self.j0 = nonce + b'\x00\x00\x00\x01'
        else:
            self.j0 = _ghash(self.h, b'', nonce).to_bytes(16, 'big')

    def encrypt(self, plaintext, aad=b''):
        ctr0 = bytearray(self.j0)
        n = (ctr0[12] << 24) | (ctr0[13] << 16) | (ctr0[14] << 8) | ctr0[15]
        n = (n + 1) & 0xffffffff
        ctr0[12] = (n >> 24) & 0xff
        ctr0[13] = (n >> 16) & 0xff
        ctr0[14] = (n >> 8) & 0xff
        ctr0[15] = n & 0xff
        ct = self.aes.ctr(plaintext, bytes(ctr0))
        s = _ghash(self.h, aad, ct)
        ekj0 = int.from_bytes(self.aes.enc_block(self.j0), 'big')
        tag = (s ^ ekj0).to_bytes(16, 'big')
        return ct, tag

    def decrypt(self, ct, tag, aad=b''):
        s = _ghash(self.h, aad, ct)
        ekj0 = int.from_bytes(self.aes.enc_block(self.j0), 'big')
        exp = (s ^ ekj0).to_bytes(16, 'big')
        if tag != exp:
            raise ValueError('gcm tag mismatch')
        ctr0 = bytearray(self.j0)
        n = (ctr0[12] << 24) | (ctr0[13] << 16) | (ctr0[14] << 8) | ctr0[15]
        n = (n + 1) & 0xffffffff
        ctr0[12] = (n >> 24) & 0xff
        ctr0[13] = (n >> 16) & 0xff
        ctr0[14] = (n >> 8) & 0xff
        ctr0[15] = n & 0xff
        return self.aes.ctr(ct, bytes(ctr0))


# ============================================================================
#                      第三部分：P-256 椭圆曲线 ECDH
# ============================================================================

_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = _P256_P - 3
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def _jac_double(P):
    """Jacobian 坐标倍点"""
    if P is None:
        return None
    X1, Y1, Z1 = P
    if Y1 == 0:
        return None
    p = _P256_P
    YY = (Y1 * Y1) % p
    S = (4 * X1 * YY) % p
    M = (3 * X1 * X1 + _P256_A * pow(Z1, 4, p)) % p
    X3 = (M * M - 2 * S) % p
    Y3 = (M * (S - X3) - 8 * YY * YY) % p
    Z3 = (2 * Y1 * Z1) % p
    return (X3, Y3, Z3)


def _jac_add(P, Q):
    if P is None:
        return Q
    if Q is None:
        return P
    p = _P256_P
    X1, Y1, Z1 = P
    X2, Y2, Z2 = Q
    Z1Z1 = (Z1 * Z1) % p
    Z2Z2 = (Z2 * Z2) % p
    U1 = (X1 * Z2Z2) % p
    U2 = (X2 * Z1Z1) % p
    S1 = (Y1 * Z2 * Z2Z2) % p
    S2 = (Y2 * Z1 * Z1Z1) % p
    if U1 == U2:
        if S1 != S2:
            return None
        return _jac_double(P)
    H = (U2 - U1) % p
    R = (S2 - S1) % p
    HH = (H * H) % p
    HHH = (H * HH) % p
    V = (U1 * HH) % p
    X3 = (R * R - HHH - 2 * V) % p
    Y3 = (R * (V - X3) - S1 * HHH) % p
    Z3 = (H * Z1 * Z2) % p
    return (X3, Y3, Z3)


def _jac_to_affine(P):
    if P is None:
        return None
    p = _P256_P
    X, Y, Z = P
    zi = pow(Z, p - 2, p)
    zi2 = (zi * zi) % p
    return ((X * zi2) % p, (Y * zi2 * zi) % p)


def _scalar_mul(k, P):
    """Montgomery ladder，抗简单侧信道，也避免分支错误"""
    if k % _P256_N == 0 or P is None:
        return None
    R0 = None
    R1 = (P[0], P[1], 1)
    for i in range(255, -1, -1):
        bit = (k >> i) & 1
        if bit:
            R0 = _jac_add(R0, R1)
            R1 = _jac_double(R1)
        else:
            R1 = _jac_add(R0, R1)
            R0 = _jac_double(R0)
    return _jac_to_affine(R0)


def _p256_gen_keypair():
    d = random.SystemRandom().randint(1, _P256_N - 1)
    Q = _scalar_mul(d, (_P256_GX, _P256_GY))
    return d, Q


def _p256_pub_bytes(Q):
    return b'\x04' + Q[0].to_bytes(32, 'big') + Q[1].to_bytes(32, 'big')


def _p256_ecdh(d, peer_bytes):
    """返回共享密钥的 X 坐标 32 字节（大端），与 Node computeSecret 一致"""
    if len(peer_bytes) == 65 and peer_bytes[0] == 0x04:
        x = int.from_bytes(peer_bytes[1:33], 'big')
        y = int.from_bytes(peer_bytes[33:65], 'big')
    elif len(peer_bytes) == 33 and peer_bytes[0] in (2, 3):
        x = int.from_bytes(peer_bytes[1:33], 'big')
        # 解出 y：y^2 = x^3 + ax + b
        p = _P256_P
        rhs = (pow(x, 3, p) + _P256_A * x + _P256_B) % p
        y = pow(rhs, (p + 1) // 4, p)
        if (y & 1) != (peer_bytes[0] & 1):
            y = p - y
    else:
        raise ValueError('bad peer public key')
    S = _scalar_mul(d, (x, y))
    if S is None:
        raise ValueError('ecdh infinity')
    return S[0].to_bytes(32, 'big')


# ============================================================================
#                        第四部分：protobuf 手工编解码
# ============================================================================


def _varint(n):
    if n is None:
        n = 0
    n = int(n)
    if n < 0:
        n = 0
    out = bytearray()
    while True:
        b = n & 0x7f
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def fv(field, num):
    """varint 字段"""
    return _varint(field << 3) + _varint(num)


def fb(field, data):
    """length-delimited 字段"""
    if isinstance(data, str):
        data = data.encode('utf-8')
    return _varint((field << 3) | 2) + _varint(len(data)) + data


def fs(field, s):
    """string 字段"""
    if isinstance(s, bytes):
        return fb(field, s)
    return fb(field, str(s).encode('utf-8'))


def _read_varint(buf, i):
    result = 0
    shift = 0
    while True:
        if i >= len(buf):
            raise ValueError('truncated varint')
        b = buf[i]
        i += 1
        result |= (b & 0x7f) << shift
        shift += 7
        if not (b & 0x80):
            break
        if shift > 63:
            raise ValueError('varint too long')
    return result, i


def pb_parse(buf):
    """-> {field: [value]}；wt0 为 int，wt2/1/5 为 bytes"""
    out = {}
    i = 0
    n = len(buf)
    while i < n:
        tag, i = _read_varint(buf, i)
        field = tag >> 3
        wt = tag & 7
        if not field:
            break
        if wt == 0:
            v, i = _read_varint(buf, i)
        elif wt == 2:
            ln, i = _read_varint(buf, i)
            if i + ln > n:
                break
            v = buf[i:i + ln]
            i += ln
        elif wt == 5:
            if i + 4 > n:
                break
            v = buf[i:i + 4]
            i += 4
        elif wt == 1:
            if i + 8 > n:
                break
            v = buf[i:i + 8]
            i += 8
        else:
            break
        out.setdefault(field, []).append(v)
    return out


def pb_str(v):
    if isinstance(v, bytes):
        try:
            return v.decode('utf-8')
        except Exception:
            return ''
    if v is None:
        return ''
    return str(v)


def first_of(d, field, default=None):
    arr = d.get(field)
    if arr:
        return arr[0]
    return default


def pb_strs(d, field):
    return [pb_str(x) for x in d.get(field, []) if isinstance(x, bytes)]


def pb_float32(v):
    if isinstance(v, bytes) and len(v) == 4:
        try:
            return struct.unpack('<f', v)[0]
        except Exception:
            return 0.0
    return 0.0


def e64(s):
    if not isinstance(s, bytes):
        s = str(s).encode('utf-8')
    return base64.b64encode(s).decode('ascii')


def d64(s):
    """兼容标准 / URL-safe base64，以及查询串把 + 还原成空格的情况"""
    s = (s or '').strip()
    s = s.replace(' ', '+').replace('-', '+').replace('_', '/')
    s = re.sub(r'[^A-Za-z0-9+/=]', '', s)
    while len(s) % 4:
        s += '='
    try:
        return base64.b64decode(s).decode('utf-8', 'replace')
    except Exception:
        return ''


# ============================================================================
#                           第五部分：HTTP
# ============================================================================


def _http_post(url, body, headers, timeout=HTTP_TIMEOUT):
    req = _urq.Request(url, data=body, method='POST')
    req.add_header('User-Agent', UA_DART)
    for k, v in headers.items():
        req.add_header(k, v)
    resp = _urq.urlopen(req, timeout=timeout)
    data = resp.read()
    enc = (resp.headers.get('Content-Encoding') or '').lower()
    if enc == 'gzip':
        try:
            data = gzip.decompress(data)
        except Exception:
            pass
    elif enc == 'deflate':
        try:
            data = zlib.decompress(data)
        except Exception:
            pass
    return data


def _http_get(url, headers=None, timeout=HTTP_TIMEOUT):
    req = _urq.Request(url)
    req.add_header('User-Agent', UA_PC)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    resp = _urq.urlopen(req, timeout=timeout)
    data = resp.read()
    enc = (resp.headers.get('Content-Encoding') or '').lower()
    if enc == 'gzip':
        try:
            data = gzip.decompress(data)
        except Exception:
            pass
    return data


def _b64_loose(text):
    s = re.sub(r'[^A-Za-z0-9+/=]', '', text)
    while len(s) % 4:
        s += '='
    return base64.b64decode(s)


# ============================================================================
#                        第六部分：网关客户端
# ============================================================================


class Gateway(object):
    """P-256 握手 + AES-256-GCM 数据帧"""

    def __init__(self):
        self.sid = ''
        self.skey = b''
        self.created = 0
        self.ttl = 43200
        self.did = ''
        self.seq = int(time.time() * 1000) % 1000000000
        self._lock = threading.RLock()
        # boot 下发物
        self.classes = [dict(c) for c in FALLBACK_CLASSES]
        self.filters = {}
        self.parsers = [dict(p) for p in FALLBACK_PARSERS]
        self.src_names = dict(FALLBACK_SRC_NAMES)
        self.booted = False
        self.boot_failed_at = 0

    # ---------------- 会话 ----------------

    def _fresh(self):
        if not self.sid or not self.skey:
            return False
        age = time.time() - self.created
        return 0 <= age < SESSION_MAX_AGE

    def ensure_session(self, force=False):
        with self._lock:
            if not force and self._fresh():
                return self.sid
            return self._handshake()

    def _handshake(self):
        d, Q = _p256_gen_keypair()
        pub = _p256_pub_bytes(Q)
        hk = ''.join(random.SystemRandom().choice('0123456789abcdef') for _ in range(32))
        key = hk.encode('ascii')

        caps = fv(1, 1) + fv(2, 0) + fv(3, 1)
        plain = fb(1, pub) + fs(2, '1.0.0') + fb(3, caps)
        comp = zlib.compress(plain, 5)

        iv = bytes(random.SystemRandom().getrandbits(8) for _ in range(16))
        aes = AES(key)
        ct = aes.cbc_encrypt(_pkcs7_pad(comp), iv)
        body = base64.b64encode(iv + ct)

        raw_resp = _http_post(GW, body, {
            'X-Handshake-Key': hk,
            'Content-Type': 'application/x-protobuf',
            'Accept-Encoding': 'gzip',
        })
        raw = _b64_loose(raw_resp.decode('latin-1').strip())
        if len(raw) <= 16:
            raise ValueError('handshake: empty response')
        iv2 = raw[:16]
        ct2 = raw[16:]
        pt = aes.cbc_decrypt(ct2, iv2, unpad=False)
        pt = _pkcs7_unpad(pt)
        f = pb_parse(zlib.decompress(pt))

        sid = pb_str(first_of(f, 1))
        server_pub = first_of(f, 2)
        if not sid or not isinstance(server_pub, bytes) or len(server_pub) < 65:
            raise ValueError('handshake: bad payload')

        shared = _p256_ecdh(d, server_pub)
        prk = hmac.new(sid.encode('utf-8'), shared, hashlib.sha256).digest()
        skey = hmac.new(prk, b'v2-session' + b'\x01', hashlib.sha256).digest()[:32]

        self.sid = sid
        self.skey = skey
        self.created = time.time()
        try:
            self.ttl = int(first_of(f, 4, 43200) or 43200)
        except Exception:
            self.ttl = 43200
        return sid

    def _next_seq(self):
        self.seq += 1
        if self.seq > 1000000000:
            self.seq = 1
        return self.seq

    # ---------------- 数据帧 ----------------

    def _call_raw(self, module, action, payload):
        self.ensure_session()
        seq = self._next_seq()
        parts = fv(1, seq) + fv(2, module) + fv(3, action)
        if payload:
            parts += fb(6, payload)
        parts += fv(7, int(time.time() * 1000))

        # raw deflate（无 zlib 头），与 JS deflateRawSync 对齐
        co = zlib.compressobj(6, zlib.DEFLATED, -15)
        comp = co.compress(parts) + co.flush()

        nonce = bytes(random.SystemRandom().getrandbits(8) for _ in range(12))
        gcm = GCM(self.skey, nonce)
        ct, tag = gcm.encrypt(comp)

        body = fv(1, seq) + fb(2, nonce + ct + tag)
        data = _http_post(GW, body, {
            'x-session-id': self.sid,
            'Content-Type': 'application/x-protobuf',
        })

        outer = pb_parse(data)
        blob = first_of(outer, 2)
        if not isinstance(blob, bytes) or len(blob) <= 28:
            raise ValueError('bad frame')
        n2 = blob[:12]
        rest = blob[12:]
        pt = GCM(self.skey, n2).decrypt(rest[:-16], rest[-16:])
        do = zlib.decompressobj(-15)
        return pb_parse(do.decompress(pt) + do.flush())

    def call(self, module, action, payload):
        """-> (payload_bytes, code, msg)；会话失效自动重握手一次"""
        last = None
        for attempt in range(2):
            try:
                if attempt:
                    self.sid = ''
                    self.skey = b''
                resp = self._call_raw(module, action, payload)
                code = first_of(resp, 2, 0)
                msg = pb_str(first_of(resp, 3))
                if isinstance(code, int) and code in (10005, 10006) and attempt == 0:
                    self.sid = ''
                    self.skey = b''
                    continue
                pl = first_of(resp, 4, b'')
                if not isinstance(pl, bytes):
                    pl = b''
                return pl, code, msg
            except Exception as e:
                last = e
                self.sid = ''
                self.skey = b''
        raise last if last else ValueError('call failed')

    # ---------------- 设备号 ----------------

    def device_id(self):
        if self.did:
            return self.did
        self.did = ''.join(random.SystemRandom().choice('0123456789abcdef') for _ in range(16))
        return self.did

    # ---------------- boot ----------------

    def boot(self, force=False):
        if self.booted and not force:
            return
        if not force and self.boot_failed_at and (time.time() - self.boot_failed_at) < 60:
            return
        try:
            appinfo = (fs(1, APP_NAME) + fs(2, APP_VER) +
                       fs(3, PKG_NAME) + fs(5, APP_VER_CODE))
            devinfo = (fs(1, self.device_id()) + fv(2, 1) + fs(3, '14') +
                       fs(4, 'HONOR AGT-AN00') + fs(6, 'HONOR') + fv(12, 34))
            req = fs(1, '1.0.0') + fb(4, appinfo) + fb(5, devinfo)

            payload, code, msg = self.call(1, 0, req)
            if not payload:
                self.boot_failed_at = time.time()
                return

            data = pb_parse(payload)

            # 分类 f12: [{1: [cat]}], cat{1:id, 3:name, 6:filterdef}
            classes = []
            filters = {}
            for wrap in data.get(12, []):
                if not isinstance(wrap, bytes):
                    continue
                for catb in pb_parse(wrap).get(1, []):
                    if not isinstance(catb, bytes):
                        continue
                    cat = pb_parse(catb)
                    cid = first_of(cat, 1)
                    name = pb_str(first_of(cat, 3))
                    if cid is None or not name:
                        continue
                    cid = str(cid)
                    classes.append({'type_id': cid, 'type_name': name})

                    fl = []
                    fdef = first_of(cat, 6)
                    if isinstance(fdef, bytes):
                        fd = pb_parse(fdef)
                        for key, label, ff in (('class', u'类型', 1),
                                               ('year', u'年份', 3),
                                               ('area', u'地区', 6)):
                            vals = [x for x in pb_strs(fd, ff) if x]
                            if not vals:
                                continue
                            item = [{'n': u'全部', 'v': ''}]
                            item += [{'n': v, 'v': v} for v in vals]
                            fl.append({'key': key, 'name': label, 'value': item})
                    if fl:
                        filters[cid] = fl
            if classes:
                self.classes = classes
                self.filters = filters

            # 解析器 f7: {1:id, 2:name, 3:api, 6/7:supports}
            parsers = []
            for pb_item in data.get(7, []):
                if not isinstance(pb_item, bytes):
                    continue
                p = pb_parse(pb_item)
                api = pb_str(first_of(p, 3))
                if not api:
                    continue
                sup = pb_strs(p, 6) + pb_strs(p, 7)
                parsers.append({
                    'id': int(first_of(p, 1, 0) or 0),
                    'name': pb_str(first_of(p, 2)),
                    'api': api,
                    'supports': set(x.lower() for x in sup if x),
                })
            if parsers:
                self.parsers = parsers

            # 线路名 f4: AppPlayerItem{2:sourceName, 3:code, 4:name}
            names = {}
            for itb in data.get(4, []):
                if not isinstance(itb, bytes):
                    continue
                it = pb_parse(itb)
                code = (pb_str(first_of(it, 3)) or pb_str(first_of(it, 2))).lower()
                n2 = pb_str(first_of(it, 2))
                n4 = pb_str(first_of(it, 4))
                # 显示名：优先取"与 code 不同"的那个字段
                # （4K影视 网关把中文名放在 f4，f2 只是 code 本身；影汇网关相反）
                if n4 and n4.strip().lower() != code:
                    label = n4
                elif n2 and n2.strip().lower() != code:
                    label = n2
                else:
                    label = n4 or n2 or code
                if code and label:
                    names[code] = label
            if names:
                self.src_names.update(names)

            self.booted = True
            self.boot_failed_at = 0
        except Exception:
            self.boot_failed_at = time.time()

    def src_label(self, code):
        c = (code or '').lower()
        return self.src_names.get(c, code or '')

    def src_code(self, flag):
        raw = str(flag or '')
        m = re.search(r'\(([^)]*)\)\s*$', raw)
        label = (m.group(1) if m else raw).strip()
        if label.lower() in self.src_names:
            return label.lower()
        for code, name in self.src_names.items():
            if name == label:
                return code
        return label.lower()


_GW = Gateway()


# ============================================================================
#                        第七部分：响应转换
# ============================================================================


def lite2vod(item):
    """VodLite{1:id, 2:year, 3:name, 6/7:pic, 11:remarks} -> dict"""
    d = pb_parse(item)
    vid = first_of(d, 1)
    if vid is None:
        return None
    vod = {
        'vod_id': str(vid),
        'vod_name': pb_str(first_of(d, 3)),
        'vod_pic': pb_str(first_of(d, 6)) or pb_str(first_of(d, 7)),
        'vod_remarks': pb_str(first_of(d, 11)),
    }
    year = first_of(d, 2)
    if year:
        vod['vod_year'] = str(year)
    return vod


def list_resp(payload, page):
    d = pb_parse(payload)
    lst = []
    for x in d.get(1, []):
        if isinstance(x, bytes):
            v = lite2vod(x)
            if v:
                lst.append(v)

    pagecount = 9999
    total = 0
    pageb = first_of(d, 2)
    if isinstance(pageb, bytes):
        pd = pb_parse(pageb)
        tp = first_of(pd, 3)
        tt = first_of(pd, 4)
        if isinstance(tp, int) and tp > 0:
            pagecount = tp
        if isinstance(tt, int) and tt:
            total = tt
    if not total:
        total = len(lst)
    if pagecount == 9999:
        if not lst:
            pagecount = page
        else:
            pagecount = page + (1 if len(lst) >= 20 else 0)
    return {'list': lst, 'page': page, 'pagecount': pagecount,
            'limit': 20, 'total': total}


# ============================================================================
#                        第八部分：TVBox Spider
# ============================================================================


class Spider(BaseSpider):

    def __init__(self):
        self.gw = _GW
        self.inited = False
        self._parser_cache = {}   # code -> 历史成功的网关解析器 id（减少试错请求）

    def getName(self):
        return u'4K影视'

    def init(self, extend=''):
        if not self.inited:
            self.inited = True
            try:
                self.gw.boot()
            except Exception:
                pass

    # ---------------- 首页 ----------------

    def homeContent(self, filter):
        self.init()
        result = {
            'class': [dict(c) for c in self.gw.classes],
            'filters': self.gw.filters,
            'list': [],
        }
        try:
            payload, code, msg = self.gw.call(3, 65, fv(1, 1) + fv(2, 1) + fv(3, 12) + fv(4, 1))
            if payload:
                d = pb_parse(payload)
                lst = []
                seen = set()
                for card in d.get(1, []):
                    if not isinstance(card, bytes):
                        continue
                    for it in pb_parse(card).get(66, []):
                        if not isinstance(it, bytes):
                            continue
                        v = lite2vod(it)
                        if v and v['vod_id'] not in seen:
                            seen.add(v['vod_id'])
                            lst.append(v)
                result['list'] = lst[:36]
        except Exception:
            pass
        return result

    def homeVideoContent(self):
        try:
            return {'list': self.homeContent(False).get('list', [])}
        except Exception:
            return {'list': []}

    # ---------------- 分类 ----------------

    def categoryContent(self, tid, pg, filter, extend):
        self.init()
        try:
            pg = int(pg or 1)
        except Exception:
            pg = 1
        tid = str(tid or '')

        empty = {'list': [], 'page': pg, 'pagecount': 1, 'limit': 20, 'total': 0}

        # 直播分类走 (3,76)
        if tid == '20':
            if pg > 1:
                return empty
            try:
                lst = self._live_groups()
                return {'list': lst, 'page': 1, 'pagecount': 1,
                        'limit': 20, 'total': len(lst)}
            except Exception:
                return empty

        ext = extend if isinstance(extend, dict) else {}
        flt = fs(3, tid)
        if ext.get('class'):
            flt += fs(8, str(ext.get('class')))
        if ext.get('area'):
            flt += fs(6, str(ext.get('area')))
        if ext.get('year'):
            flt += fs(12, str(ext.get('year')))

        req = fv(2, pg) + fv(3, 20) + fb(5, flt)
        try:
            payload, code, msg = self.gw.call(3, 61, req)
            if payload:
                return list_resp(payload, pg)
        except Exception:
            pass
        return empty

    def _live_groups(self):
        payload, code, msg = self.gw.call(3, 76, fv(1, 1) + fv(2, 1) + fv(3, 20) + fv(4, 1))
        if not payload:
            return []
        d = pb_parse(payload)
        out = []
        for wrap in d.get(2, []):
            if not isinstance(wrap, bytes):
                continue
            inner = first_of(pb_parse(wrap), 1)
            if not isinstance(inner, bytes):
                continue
            g = pb_parse(inner)
            vid = first_of(g, 1)
            if vid is None:
                continue
            n_eps = 0
            srcb = first_of(g, 75)
            if isinstance(srcb, bytes):
                n_eps = len(pb_parse(srcb).get(2, []))
            out.append({
                'vod_id': str(vid),
                'vod_name': pb_str(first_of(g, 5)),
                'vod_pic': pb_str(first_of(g, 13)) or pb_str(first_of(g, 15)),
                'vod_remarks': (u'%d 个频道' % n_eps) if n_eps else u'直播',
            })
        return out

    # ---------------- 搜索 ----------------

    def searchContent(self, key, quick, pg='1'):
        self.init()
        try:
            pg = int(pg or 1)
        except Exception:
            pg = 1
        kw = (key or '').strip()
        if not kw:
            return {'list': [], 'page': 1, 'pagecount': 0, 'limit': 0, 'total': 0}
        req = fv(2, pg) + fv(3, 20) + fb(5, fs(15, kw))
        try:
            payload, code, msg = self.gw.call(3, 61, req)
            if payload:
                return list_resp(payload, pg)
        except Exception:
            pass
        return {'list': [], 'page': pg, 'pagecount': 1, 'limit': 20, 'total': 0}

    # ---------------- 详情 ----------------

    def detailContent(self, array):
        self.init()
        ids = array if isinstance(array, (list, tuple)) else [array]
        out = []

        for one in ids:
            try:
                vid = int(str(one).strip())
            except Exception:
                continue
            try:
                payload, code, msg = self.gw.call(3, 62, fv(1, vid))
            except Exception:
                continue
            if not payload:
                continue

            d = pb_parse(payload)
            self.gw.boot(False)

            type_names = {}
            for c in self.gw.classes:
                type_names[c['type_id']] = c['type_name']

            vod = {
                'vod_id': str(vid),
                'vod_name': pb_str(first_of(d, 5)),
                'vod_pic': pb_str(first_of(d, 13)) or pb_str(first_of(d, 15)),
                'vod_year': pb_str(first_of(d, 30)),
                'vod_area': pb_str(first_of(d, 28)),
                'vod_remarks': pb_str(first_of(d, 22)),
            }

            tid = first_of(d, 2)
            if tid is not None:
                vod['type_name'] = type_names.get(str(tid), '')

            cls = [x for x in (pb_strs(d, 11) + pb_strs(d, 12)) if x]
            if cls:
                seen = []
                for x in cls:
                    if x not in seen:
                        seen.append(x)
                vod['vod_class'] = ','.join(seen)

            actors = [x for x in pb_strs(d, 17) if x]
            if actors:
                vod['vod_actor'] = ','.join(actors)
            directors = [x for x in pb_strs(d, 18) if x]
            if directors:
                vod['vod_director'] = ','.join(directors)

            content = pb_str(first_of(d, 21))
            if not content:
                content = re.sub(r'<[^>]+>', '', pb_str(first_of(d, 71)))
            vod['vod_content'] = content or u'暂无简介'

            score = pb_float32(first_of(d, 52))
            if score:
                vod['vod_score'] = '%.1f' % score

            # 播放源 f75: VodPlaySource{1: from, 2: eps[{3: url, 4: name}]}
            froms = []
            urls = []
            idx = 0
            for srcb in d.get(75, []):
                if not isinstance(srcb, bytes):
                    continue
                src = pb_parse(srcb)
                frm = pb_str(first_of(src, 1))
                eps = []
                i = 0
                for epb in src.get(2, []):
                    if not isinstance(epb, bytes):
                        continue
                    ep = pb_parse(epb)
                    url = pb_str(first_of(ep, 3))
                    if not url:
                        for cand in (2, 1):
                            v = first_of(ep, cand)
                            if isinstance(v, bytes):
                                url = pb_str(v)
                                break
                    if not url:
                        continue
                    name = pb_str(first_of(ep, 4)) or (u'第%d集' % (i + 1))
                    i += 1
                    eps.append(u'%s$%s' % (name, e64(json.dumps({'u': url, 'f': frm}))))
                if frm and eps:
                    # 直接显示网关下发的真实线路名（如 4K臻彩 / 蓝光1），不再加"线路N()"前缀
                    label = self.gw.src_label(frm) or frm
                    if not label:
                        label = u'线路%d' % (idx + 1)
                    # 同名去重，避免 TVBox 线路列表混淆
                    if label in froms:
                        n = 2
                        while (u'%s-%d' % (label, n)) in froms:
                            n += 1
                        label = u'%s-%d' % (label, n)
                    froms.append(label)
                    urls.append('#'.join(eps))
                    idx += 1

            vod['vod_play_from'] = '$$$'.join(froms)
            vod['vod_play_url'] = '$$$'.join(urls)
            out.append(vod)

        return {'list': out}

    # ---------------- 播放 ----------------

    def _gw_parse(self, api_id, url):
        """网关服务端解析 (3,69)：解析器带 IP 白名单，只能由网关代调"""
        try:
            req = fv(1, int(api_id) or 0) + fs(2, url) + fv(3, 0)
            payload, code, msg = self.gw.call(3, 69, req)
            if code and code != 200:
                return '', {}
            if not payload:
                return '', {}
            d = pb_parse(payload)
            play = pb_str(first_of(d, 2))
            headers = {}
            for entry in d.get(3, []):
                if not isinstance(entry, bytes):
                    continue
                e = pb_parse(entry)
                k = pb_str(first_of(e, 1))
                if k:
                    headers[k] = pb_str(first_of(e, 2))
            return play, headers
        except Exception:
            return '', {}

    @staticmethod
    def _looks_playable(u):
        if not u or not re.match(r'^https?://', u, re.I):
            return False
        m = re.match(r'^https?://[^/]+(/.*)?$', u, re.I)
        if not m:
            return False
        path = (m.group(1) or '').rstrip('/')
        return len(path) > 0

    @staticmethod
    def _inject_whip(play_url, hdr):
        """ppvod 等 CDN 用 X-Forwarded-For 比对 URL 里的 whip 参数做 IP 白名单；
        客户端直连会 403，必须把 whip 值注入该请求头（TVBox 会透传到 m3u8 与所有分片）。"""
        mm = re.search(r'[?&]whip=([^&#]+)', play_url or '')
        if mm:
            ip = _urp.unquote(mm.group(1))
            hdr = dict(hdr or {})
            hdr['X-Forwarded-For'] = ip
            hdr['X-Real-IP'] = ip
        return hdr

    @staticmethod
    def _extract_play_url(text):
        urls = []
        try:
            obj = json.loads(text)
            stack = [obj]
            while stack:
                cur = stack.pop()
                if isinstance(cur, dict):
                    for k, v in cur.items():
                        if k == 'url' and isinstance(v, str) and v.startswith('http'):
                            urls.append(v)
                        else:
                            stack.append(v)
                elif isinstance(cur, list):
                    stack.extend(cur)
        except Exception:
            pass
        if not urls:
            urls = re.findall(r'https?://[^\s"\'\\<>]+', text or '')
        for u in urls:
            if '.m3u8' in u:
                return u
        return urls[0] if urls else ''

    def playerContent(self, flag, id, vipFlags=None):
        self.init()
        payload = None
        try:
            payload = json.loads(d64(id))
        except Exception:
            payload = {'u': str(id or ''), 'f': flag or ''}

        url = str((payload or {}).get('u') or '')
        if not url:
            return {'parse': 1, 'url': '', 'header': {}}

        # 直链 m3u8 / mp4 / flv 不需要解析
        if re.match(r'^https?://', url, re.I) and re.search(r'\.(m3u8|mp4|flv)(\?|#|$)', url, re.I):
            return {'parse': 0, 'url': url, 'header': {'User-Agent': UA_PC}}

        self.gw.boot(False)
        parsers = self.gw.parsers or []
        code = (payload or {}).get('f')
        code = str(code).lower() if code else self.gw.src_code(flag)

        # 只取真实带 api 的解析器；注意：4K影视网关下发的 supports 为空，
        # 不能依赖它匹配，必须按"逐个试"策略。先把有 supports 精确匹配的排前面。
        real = [p for p in parsers if p.get('api')]

        api_ids = [p['id'] for p in real if p.get('supports') and code in p['supports']]
        if not api_ids and code in self._parser_cache:
            api_ids = [self._parser_cache[code]]          # 本源之前成功过的解析器
        if not api_ids:
            # supports 为空：遍历全部真实网关解析器；parser 1 通用性最强放最前，
            # 9 能解 1 解不了的 BBA 类源，紧随其后，其余按网关下发顺序。
            order = {1: 0, 9: 1, 5: 2, 8: 3, 7: 4}
            api_ids = [p['id'] for p in sorted(real, key=lambda p: order.get(p['id'], 9))]

        # 主路：网关代理解析
        for api_id in api_ids:
            play, headers = self._gw_parse(api_id, url)
            if self._looks_playable(play):
                self._parser_cache[code] = api_id   # 记下来，下次同一源直奔此解析器
                hdr = headers if headers else {'User-Agent': UA_PC}
                hdr = self._inject_whip(play, hdr)  # ppvod 等 whip 白名单源注入解锁头
                return {'parse': 0, 'url': play, 'header': hdr}

        # 兜底：直连解析器
        by_id = dict((p['id'], p) for p in parsers)
        for api_id in api_ids:
            p = by_id.get(api_id)
            if not p or not p.get('api'):
                continue
            try:
                text = _http_get(p['api'] + _urp.quote(url, safe=''), {'User-Agent': UA_PC}).decode('utf-8', 'replace')
                found = self._extract_play_url(text)
                if self._looks_playable(found):
                    hdr = self._inject_whip(found, {'User-Agent': UA_PC})
                    return {'parse': 0, 'url': found, 'header': hdr}
            except Exception:
                continue

        return {'parse': 1, 'url': url, 'header': {'User-Agent': UA_PC}}

    # ---------------- 杂项 ----------------

    def isVideoFormat(self, url):
        return bool(url and re.search(r'\.(m3u8|mp4|flv|mkv|ts)(\?|#|$)', url, re.I))

    def manualVideoCheck(self):
        return False

    def localProxy(self, param):
        return None

    def destroy(self):
        return 'destroy success'
