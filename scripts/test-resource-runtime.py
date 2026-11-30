#!/usr/bin/env python3
"""Run synthetic Store command -> prepared resource lookup with a companion Wine.

Uses an existing compatible Wine build tree for headers, libraries and link flags.
All objects, the uniquely named test DLL, and its isolated prefix live in --work.
The installed runtime and existing prefixes are never modified.
"""
import argparse
import os
from pathlib import Path
import re
import shlex
import subprocess

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--wine-source', required=True, type=Path)
parser.add_argument('--wine-build', required=True, type=Path)
parser.add_argument('--wine', required=True, type=Path)
parser.add_argument('--work', required=True, type=Path)
args = parser.parse_args()
root = Path(__file__).resolve().parent.parent
build = args.wine_build.resolve()
work = args.work.resolve()
work.mkdir(parents=True, exist_ok=False)
fixture = root / 'crates/xodus-cli/tests/fixtures/resources'
makefile = (build / 'Makefile').read_text()
lines = makefile.splitlines()
variables = dict(re.findall(r'^(\w+) = (.*)$', makefile, re.M))
module = 'dlls/windows.applicationmodel.resources.core/x86_64-windows/'


def recipe(target):
    position = next(i for i, line in enumerate(lines) if line.startswith(target + ':')) + 1
    while not lines[position].startswith('\t'):
        position += 1
    parts = []
    while True:
        line = lines[position]
        parts.append(line.rstrip('\\').strip())
        position += 1
        if not line.endswith('\\'):
            break
    command = ' '.join(parts).replace('$@', str(work / Path(target).name))
    command = re.sub(r'\$\((\w+)\)', lambda match: variables[match[1]], command)
    return shlex.split(command)


compile_args = recipe(module + 'pri.o')
compile_args = [str(args.wine_source.resolve() / 'dlls/windows.applicationmodel.resources.core/pri.c')
                if part.endswith('/dlls/windows.applicationmodel.resources.core/pri.c') else part
                for part in compile_args]
subprocess.run(compile_args, cwd=build, check=True)
link_args = recipe(module + 'windows.applicationmodel.resources.core.dll')
link_args = [str(work / 'pri.o') if part == module + 'pri.o' else
             part.replace('windows.applicationmodel.resources.core.dll', 'xodus-resource-test.dll')
             if part.startswith('-Wb,-F,') or part == str(work / 'windows.applicationmodel.resources.core.dll') else part
             for part in link_args]
subprocess.run(link_args, cwd=build, check=True)
for source, output, flags in [('lookup.c', 'lookup.exe', ['-lole32']),
                               ('device.c', 'd3d11.dll', ['-shared'])]:
    subprocess.run(['x86_64-w64-mingw32-gcc', '-Wall', '-Werror', str(fixture / source),
                    *flags, '-o', str(work / output)], check=True)
# Use a distinct module name: Wine can substitute an installed builtin when a
# freshly linked DLL has the same name. Do not mistake baseline execution for this test.
(work / 'x86_64-windows').mkdir()
(work / 'x86_64-windows/xodus-resource-test.dll').write_bytes((work / 'xodus-resource-test.dll').read_bytes())
env = dict(os.environ)
env.update(WINEPREFIX=str(work / 'prefix'), WINEDEBUG='-all',
           WINEDLLPATH=str(work), WINEDLLOVERRIDES='d3d11=n',
           LANG='en_US.UTF-8', LC_ALL='en_US.UTF-8',
           XODUS_TEST_WINE=str(args.wine.resolve()),
           XODUS_TEST_RESOURCE_EXE=str(work / 'lookup.exe'),
           XODUS_TEST_RESOURCE_DEVICE=str(work / 'd3d11.dll'),
           XODUS_TEST_RESOURCE_DLL='Z:' + str(work / 'xodus-resource-test.dll').replace('/', '\\'))
subprocess.run(['cargo', 'test', '--locked', '--offline', '--no-default-features', '-p', 'xodus-cli',
                '--bin', 'xodus-cli', 'store_command_resource_lookup_with_supplied_runtime',
                '--', '--nocapture'], cwd=root, env=env, check=True)
