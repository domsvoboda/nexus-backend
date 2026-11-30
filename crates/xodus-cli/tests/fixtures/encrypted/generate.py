"""Synthetic EXPH fixtures only; no account or proprietary package material.

Independent oracle: Python hashlib/zlib + cryptography's OpenSSL AES-XTS.
EXPH layout follows tuxuser/eappx-rs e392228 and WalkingCat's UnpEax:
raw DEFLATE is the outer storage layer, so encrypted+deflated data expands to
complete XTS sectors before decryption. Each sector uses a fresh LE tweak.
Run this manually to regenerate the committed fixture; Rust never generates its
own expected ciphertext. The fixed key is public test data, bytes(range(32)).
"""
from pathlib import Path
import base64
import hashlib
import struct
import zlib
from xml.sax.saxutils import escape
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

KEY = bytes(range(32))
KEY_ID = bytes(range(32, 64))
PFN = 'Example.Reader_2.3.4.5_x64__samplepublisher'
HASH = 'http://www.w3.org/2001/04/xmlenc#sha256'


def digest(data):
    return hashlib.sha256(data).digest()


def b64(data):
    return base64.b64encode(data).decode()


def deflate(data):
    c = zlib.compressobj(wbits=-15)
    return c.compress(data) + c.flush()


def encrypt(name, data):
    parts = PFN.split('_')
    identity = (parts[0] + '_' + parts[4]).lower()
    hashed = digest(('\\' + name + identity).encode('utf-16-le'))
    tweak = int.from_bytes(bytes(a ^ b ^ c ^ d for a, b, c, d in zip(*[hashed[i:i+8] for i in range(0, 32, 8)])), 'little')
    padded = data + bytes(-len(data) % 512)
    output = bytearray()
    for offset in range(0, len(padded), 512):
        sector_tweak = (tweak + offset // 512).to_bytes(16, 'little')
        enc = Cipher(algorithms.AES(KEY), modes.XTS(sector_tweak)).encryptor()
        block = enc.update(padded[offset:offset+512]) + enc.finalize()
        dec = Cipher(algorithms.AES(KEY), modes.XTS(sector_tweak)).decryptor()
        assert dec.update(block) + dec.finalize() == padded[offset:offset+512]
        output.extend(block)
    return bytes(output)


def utf16(text):
    data = text.encode('utf-16-le')
    return struct.pack('<H', len(data)) + data


def package(entries, magic=b'EXPH', external=()):
    # entries: (name, original bytes, encrypted, compressed)
    records = []
    files = []
    for i, (name, plain, encrypted, compressed) in enumerate(entries):
        raw = encrypt(name, plain) if encrypted else plain
        stored = deflate(raw) if compressed else raw
        records.append((i + 17, stored, len(plain), 0 if encrypted else 0xffff, int(compressed)))
        blocks = ''.join(f'<Block Hash="{b64(digest(raw[j:j+65536]))}"/>' for j in range(0, len(raw), 65536))
        files.append(f'<b2:File Name="{escape(name)}" Id="{i+17:X}" Size="{len(plain)}" Encrypted="{str(encrypted).lower()}">{blocks}<b2:FileHash Hash="{b64(digest(plain))}"/></b2:File>')
    bm = (f'<b2:BlockMap xmlns:b2="http://schemas.microsoft.com/appx/2015/blockmap" HashMethod="{HASH}">' + ''.join(files) + '</b2:BlockMap>').encode()
    blockmap_id = max(999, len(entries) + 17)
    records.append((blockmap_id, deflate(bm), len(bm), 0xffff, 1))
    def header(footer_offset, signature_offset, ci_offset):
        h = magic + struct.pack('<HQQQQ', 0, 1 << 48, footer_offset, 40 * len(records), len(records))
        h += struct.pack('<QHII', signature_offset, 1 if external else 0, len(external[0]) if external else 0, len(deflate(external[0])) if external else 0)
        h += struct.pack('<QHII', ci_offset, 0, len(external[1]) if external else 0, len(external[1]) if external else 0)
        h += struct.pack('<QIH', blockmap_id, 32, 1) + (KEY_ID if magic == b'EXPH' else bytes(range(64, 96)))
        h += struct.pack('<H', len(PFN)) + utf16(PFN) + utf16('XTS-AES') + struct.pack('<H', 0) + utf16(HASH) + struct.pack('<H', 32) + digest(bm)
        return h[:4] + struct.pack('<H', len(h)) + h[6:]
    h = header(0, 0, 0)
    payload = bytearray()
    footers = bytearray()
    for file_id, stored, plain_len, key, compression in records:
        footers.extend(struct.pack('<HHHHQQQQ', 0x4645, 40, key, compression, file_id, len(h)+len(payload), plain_len, len(stored) if compression or key == 0xffff else plain_len))
        payload.extend(stored)
    end = len(h) + len(payload) + len(footers)
    h = header(len(h)+len(payload), end if external else 0, end+len(deflate(external[0])) if external else 0)
    return h + payload + footers + (deflate(external[0]) + external[1] if external else b'')


if __name__ == '__main__':
    entries = [
        ('AppxManifest.xml', b'<Package><Identity Name="Example.Reader" Version="2.3.4.5" ProcessorArchitecture="x64" Publisher="CN=Example"/></Package>', True, False),
        ('Assets\\Data.bin', bytes((i * 29 + i // 7) % 256 for i in range(66001)), True, True),
        ('Empty.dat', b'', True, False),
        ('Plain.txt', b'independently checked deflate\n', False, True),
    ]
    result = package(entries, external=(b'original signature bytes', b'original integrity bytes'))
    Path(__file__).with_name('synthetic.exph').write_bytes(result)
    print('synthetic.exph SHA-256', digest(result).hex())
    # EXBH with two applications and a plain resource. Nested EXPH footprints
    # use absolute outer-file addresses, outside each member's declared body.
    import io
    import zipfile
    app = package(entries, external=(b'original signature bytes', b'original integrity bytes'))
    signature_length = len(deflate(b'original signature bytes'))
    external_length = signature_length + len(b'original integrity bytes')
    body = app[:-external_length]
    resource_plain = b'plain resource bytes\n'
    resource_map = (f'<BlockMap HashMethod="{HASH}"><File Name="resource.dat" Size="{len(resource_plain)}"><Block Hash="{b64(digest(resource_plain))}"/></File></BlockMap>').encode()
    resource = io.BytesIO()
    def write_plain(z, name, data):
        info = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        info.create_system = 3
        info.external_attr = 0o100644 << 16
        z.writestr(info, data)

    with zipfile.ZipFile(resource, 'w', zipfile.ZIP_DEFLATED) as z:
        write_plain(z, 'AppxManifest.xml', '<Package/>')
        write_plain(z, 'resource.dat', resource_plain)
        # All ordinary files need their original block hashes.
        resource_map = resource_map.replace(b'</BlockMap>', f'<File Name="AppxManifest.xml" Size="10"><Block Hash="{b64(digest(b"<Package/>"))}"/></File></BlockMap>'.encode())
        write_plain(z, 'AppxBlockMap.xml', resource_map)
        write_plain(z, 'AppxSignature.p7x', b'original plain signature')
    members = [('Different.appx', body, 'application', 'x64'), ('Neutral.appx', body, 'application', 'neutral'), ('Locales.appx', resource.getvalue(), 'resource', 'neutral')]
    # The header is independent of payload size. Bundle manifest offsets are
    # finalized by a short fixed-point iteration (decimal string lengths vary).
    offsets = [0] * len(members)
    for _ in range(10):
        manifest = ('<Bundle><Identity Name="Example.Reader" Version="2.3.4.5"/><Packages>' + ''.join(f'<Package FileName="{name}" Type="{typ}" Architecture="{arch}" Offset="{off}" Size="{len(data)}"/>' for (name, data, typ, arch), off in zip(members, offsets)) + '</Packages></Bundle>').encode()
        outer = package([('AppxMetadata\\AppxBundleManifest.xml', manifest, False, False)], magic=b'EXBH')
        header_size = struct.unpack_from('<H', outer, 4)[0]
        new_offsets = []
        current = header_size
        for _, data, _, _ in members:
            new_offsets.append(current)
            current += len(data)
        # Manifest and blockmap follow the nested members. Footer IDs differ
        # from manifest order, deliberately exercising range-based binding.
        delta = sum(len(data) for _, data, _, _ in members)
        if offsets == new_offsets:
            break
        offsets = new_offsets
    h = bytearray(outer[:header_size])
    footer_offset, footer_len, count = struct.unpack_from('<QQQ', h, 14)
    struct.pack_into('<QQQ', h, 14, footer_offset+delta, footer_len+40*len(members), count+len(members))
    old_records = outer[footer_offset:footer_offset+footer_len]
    moved_records = bytearray()
    for i in range(0, len(old_records), 40):
        record = list(struct.unpack_from('<HHHHQQQQ', old_records, i));record[5] += delta
        moved_records.extend(struct.pack('<HHHHQQQQ', *record))
    member_records = b''.join(struct.pack('<HHHHQQQQ', 0x4645, 40, 0, 0, 100+i, off, len(data), len(data)) for i, ((_, data, _, _), off) in enumerate(zip(members, offsets)))
    result = bytearray(h)
    external_offset = footer_offset+delta+len(moved_records)+len(member_records)
    external_bytes = bytearray()
    for i, ((_, data, _, _), off) in enumerate(zip(members, offsets)):
        if i < 2:
            data = bytearray(data)
            struct.pack_into('<Q', data, 38, external_offset+len(external_bytes))
            struct.pack_into('<Q', data, 56, external_offset+len(external_bytes)+signature_length)
            external_bytes.extend(app[-external_length:])
        result.extend(data)
    result.extend(outer[header_size:footer_offset])
    result.extend(moved_records+member_records)
    result.extend(external_bytes)
    Path(__file__).with_name('mixed.exbh').write_bytes(result)
    print('mixed.exbh SHA-256', digest(result).hex())
