"""Independent synthetic encrypted command fixture; public test keys only."""
import generate as g
import struct
from pathlib import Path

g.PFN = 'Example.Reader_2.3.4.5_x64__8wekyb3d8bbwe'
manifest = b'<Package><Identity Name="Example.Reader" Version="2.3.4.5" ProcessorArchitecture="x64" Publisher="CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"/><Applications><Application Id="Play" Executable="Game.exe"/></Applications></Package>'
def build(manifest, output, arch="x64", plaintext=False, payload=b'synthetic executable'):
    output = Path(output)
    if not output.is_absolute():
        output = Path(__file__).with_name(str(output))
    app = g.package([('AppxManifest.xml', manifest, True, True), ('Game.exe', payload, True, False)])
    if plaintext:
        import io, zipfile
        payloads = [('AppxManifest.xml', manifest), ('Game.exe', payload)]
        blockmap = (f'<BlockMap HashMethod="{g.HASH}">' + ''.join(f'<File Name="{name}" Size="{len(data)}"><Block Hash="{g.b64(g.digest(data))}"/></File>' for name, data in payloads) + '</BlockMap>').encode()
        out = io.BytesIO()
        with zipfile.ZipFile(out, 'w') as archive:
            for name, data in payloads + [('AppxBlockMap.xml', blockmap), ('AppxSignature.p7x', b'synthetic original signature')]:
                info = zipfile.ZipInfo(name, date_time=(2020,1,1,0,0,0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                archive.writestr(info, data)
        app = out.getvalue()

    offset = 0
    for _ in range(10):
        bm = f'<Bundle><Identity Name="Example.Reader" Version="2.3.4.5" Publisher="CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"/><Packages><Package FileName="Game.appx" Type="application" Architecture="{arch}" Version="2.3.4.5" Offset="{offset}" Size="{len(app)}"/></Packages></Bundle>'.encode()
        outer = g.package([('AppxMetadata\\AppxBundleManifest.xml', bm, False, False)], magic=b'EXBH')
        new = struct.unpack_from('<H', outer, 4)[0]
        if new == offset:
            break
        offset = new
    h = bytearray(outer[:offset])
    footer, length, count = struct.unpack_from('<QQQ', h, 14)
    struct.pack_into('<QQQ', h, 14, footer+len(app), length+40, count+1)
    records = bytearray()
    for i in range(footer, footer+length, 40):
        record = list(struct.unpack_from('<HHHHQQQQ', outer, i))
        record[5] += len(app)
        records.extend(struct.pack('<HHHHQQQQ', *record))
    records.extend(struct.pack('<HHHHQQQQ', 0x4645, 40, 0, 0, 100, offset, len(app), len(app)))
    output.write_bytes(h+app+outer[offset:footer]+records)

if __name__ == '__main__':
    import sys
    if len(sys.argv) == 3 and sys.argv[1] == '--many-files':
        entries = [('AppxManifest.xml', manifest, True, True), ('Game.exe', b'synthetic executable', True, False)]
        entries.extend((f'Assets/{i:05}.dat', b'', False, False) for i in range(12397))
        Path(sys.argv[2]).write_bytes(g.package(entries))
    elif len(sys.argv) == 2:
        # Generate the large regression fixture on demand.
        build(manifest, sys.argv[1], payload=b'synthetic executable' * (1024 * 1024))
    else:
        build(manifest, 'install.exbh')
        Path(__file__).with_name('install.exph').write_bytes(g.package([('AppxManifest.xml', manifest, True, True), ('Game.exe', b'synthetic executable', True, False)]))
        dependency = b'<Dependencies><PackageDependency Name="Framework.A" Publisher="CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US" MinVersion="1.0.0.0"/></Dependencies>'
        build(manifest.replace(b'<Applications>', dependency+b'<Applications>'), 'install-framework.exbh')
        Path(__file__).with_name('install-framework.exph').write_bytes(g.package([('AppxManifest.xml', manifest.replace(b'<Applications>', dependency+b'<Applications>'), True, True), ('Game.exe', b'synthetic executable', True, False)]))

        build(manifest.replace(b'ProcessorArchitecture="x64"', b'ProcessorArchitecture="neutral"'), 'install-neutral.exbh', arch='neutral')
        build(manifest, 'install-plaintext.exbh', plaintext=True)

        # Same independent EXPH oracle, with an x86 application and required framework.
        g.PFN = 'Example.Reader_2.3.4.5_x86__8wekyb3d8bbwe'
        x86_manifest = manifest.replace(b'ProcessorArchitecture="x64"', b'ProcessorArchitecture="x86"').replace(b'<Applications>', dependency+b'<Applications>')
        Path(__file__).with_name('install-x86.exph').write_bytes(g.package([('AppxManifest.xml', x86_manifest, True, True), ('Game.exe', b'synthetic executable', True, False)]))
