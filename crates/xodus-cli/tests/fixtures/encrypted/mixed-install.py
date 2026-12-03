"""Mixed normal-install fixtures; independent Python crypto and ZIP oracle."""
import io
import struct
import sys
import zipfile
from pathlib import Path
import generate as g
from install import manifest

g.PFN = 'Example.Reader_2.3.4.5_x64__8wekyb3d8bbwe'
publisher = 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US'


def package(entries, encrypted):
    if encrypted:
        return g.package([(n, b, True, True) for n, b in entries])
    blockmap = (f'<BlockMap HashMethod="{g.HASH}">' + ''.join(
        f'<File Name="{n}" Size="{len(b)}"><Block Hash="{g.b64(g.digest(b))}"/></File>'
        for n, b in entries) + '</BlockMap>').encode()
    output = io.BytesIO()
    with zipfile.ZipFile(output, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries + [('AppxBlockMap.xml', blockmap), ('AppxSignature.p7x', b'original synthetic signature')]:
            archive.writestr(name, data)
    return output.getvalue()


def build(output, scenario):
    members = []
    def add(name, typ, arch, data, qualifiers='', resource_id=''):
        members.append((name, typ, arch, data, qualifiers, resource_id))
    app_arch = 'neutral' if scenario == 'neutral' else 'x64'
    # An ineligible application comes first; filenames carry no selection policy.
    add('first.data', 'application', 'arm64', b'not a selected container')
    app_manifest = manifest.replace(b'ProcessorArchitecture="x64"', f'ProcessorArchitecture="{app_arch}"'.encode())
    if scenario == 'app-identity':
        app_manifest = app_manifest.replace(b'Example.Reader', b'Other.Reader')
    app = package([('AppxManifest.xml', app_manifest), ('Game.exe', b'synthetic executable')], scenario != 'plain-app')
    add('arbitrary.payload', 'application', app_arch, app)
    if app_arch == 'x64':
        add('neutral.fallback', 'application', 'neutral', b'unselected neutral container')
    if scenario == 'ambiguous':
        add('another.payload', 'application', app_arch, app)
    for i, language in enumerate(['en-US', 'fr-FR']):
        qualifier = f'<Resource Language="{language}"/>'
        rid = 'lang.0' if scenario == 'id-conflict' else f'lang.{i}'
        resource_qualifier = qualifier
        namespace = ''
        if i == 0 and scenario in ['uap-scale', 'alias-scale', 'foreign-scale', 'duplicate-scale']:
            prefix = 'q' if scenario == 'alias-scale' else 'uap'
            uri = 'urn:unsupported' if scenario == 'foreign-scale' else 'http://schemas.microsoft.com/appx/manifest/uap/windows10'
            namespace = f' xmlns:{prefix}="{uri}"'
            qualifier = '<Resource Scale="100"/>'
            duplicate = ' Scale="100"' if scenario == 'duplicate-scale' else ''
            resource_qualifier = f'<Resource {prefix}:Scale="100"{duplicate}/>'
        resource = f'<Package{namespace}><Identity Name="Example.Reader" Version="2.3.4.5" Publisher="{publisher}" ProcessorArchitecture="neutral" ResourceId="{rid}"/><Properties><ResourcePackage>true</ResourcePackage></Properties><Resources>{resource_qualifier}</Resources></Package>'
        if i == 0 and scenario == 'resource-identity':
            resource = resource.replace('Example.Reader', 'Other.Reader')
        if i == 0 and scenario == 'qualifier':
            resource = resource.replace('en-US', 'de-DE')
        index = Path(__file__).parent.parent / 'resources' / ('en.pri' if i == 0 else 'fr.pri')
        if scenario == 'pri':
            index = index.with_name('invalid-decision.pri')
        if i == 0 and scenario in ['file-resource', 'binary-resource', 'unsafe-file-resource']:
            index = index.with_name({'file-resource': 'app-file.pri', 'binary-resource': 'app-binary.pri', 'unsafe-file-resource': 'file-traversal.pri'}[scenario])
        pri = index.read_bytes()
        if i == 0 and scenario in ['alternate-light', 'alternate-invalid', 'sparse-resource', 'invalid-empty-slot']:
            import importlib.util
            spec = importlib.util.spec_from_file_location('resource_oracle', index.with_name('generate.py'))
            oracle = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(oracle)
            value = 'LIGHTUNPLATED' if scenario == 'alternate-light' else 'UNSUPPORTED-FORM'
            pri = oracle.sparse_pri(empty_candidate=int(scenario == 'invalid-empty-slot')) if scenario in ['sparse-resource', 'invalid-empty-slot'] else oracle.pri('icon resource', value, kind=7, key='Icon')
        # Give the encrypted resource its own complete key ID.
        g.KEY_ID = bytes(range(96, 128))
        entries = [('AppxManifest.xml', resource.encode()), ('resources.pri', pri)]
        if i == 0 and scenario == 'file-resource':
            entries.append(('Assets/test image.png', b'original resource image'))
        data = package(entries, i == 0)
        g.KEY_ID = bytes(range(32, 64))
        if i == 0 and scenario == 'contents':
            data = b'unsupported member contents'
        if i == 1 and scenario == 'conflict':
            qualifier = '<Resource Language="en-US"/>'
        add(f'resource.{i}', 'resource', 'neutral', data, qualifier, rid)
    # Incompatible resource is skipped without demanding its key or contents.
    add('arm.resource', 'resource', 'arm64', b'unselected resource', '<Resource Language="es-ES"/>', 'lang.arm')
    if scenario == 'reordered':
        members.reverse()
    offset = 0
    for _ in range(20):
        at = offset
        declarations = []
        for name, typ, arch, data, qualifiers, rid in members:
            architecture = f' Architecture="{arch}"'
            if scenario == 'resource-no-architecture' and typ == 'resource' and arch == 'neutral':
                architecture = ''
            elif scenario == 'app-no-architecture' and typ == 'application':
                architecture = ''
            elif scenario == 'resource-empty-architecture' and typ == 'resource':
                architecture = ' Architecture=""'
            declarations.append(f'<Package FileName="{name}" Type="{typ}"{architecture} Version="2.3.4.5" Offset="{at}" Size="{len(data)}" ResourceId="{rid}"><Resources>{qualifiers}</Resources></Package>')
            at += len(data)
        bm = (f'<Bundle><Identity Name="Example.Reader" Version="2.3.4.5" Publisher="{publisher}"/><Packages>' + ''.join(declarations) + '</Packages></Bundle>').encode()
        outer = g.package([('AppxMetadata\\AppxBundleManifest.xml', bm, False, False)], magic=b'EXBH')
        new = struct.unpack_from('<H', outer, 4)[0]
        if new == offset:
            break
        offset = new
    else:
        raise ValueError('offset did not converge')
    payload = b''.join(m[3] for m in members)
    header = bytearray(outer[:offset])
    footer, length, count = struct.unpack_from('<QQQ', header, 14)
    struct.pack_into('<QQQ', header, 14, footer + len(payload), length + 40 * len(members), count + len(members))
    records = bytearray()
    for at in range(footer, footer + length, 40):
        record = list(struct.unpack_from('<HHHHQQQQ', outer, at))
        record[5] += len(payload)
        records.extend(struct.pack('<HHHHQQQQ', *record))
    at = offset
    for i, member in enumerate(members):
        data = member[3]
        records.extend(struct.pack('<HHHHQQQQ', 0x4645, 40, 0, 0, 100 + i, at, len(data), len(data)))
        at += len(data)
    Path(output).write_bytes(header + payload + outer[offset:footer] + records)


if __name__ == '__main__':
    build(sys.argv[1], sys.argv[2])
