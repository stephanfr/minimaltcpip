#!/usr/bin/env python3
# Copyright 2026 Stephan Friedl. All rights reserved.
# Use of this source code is governed by a BSD-style
# license that can be found in the LICENSE file.

"""Checks that the README's examples are the code the tests run:

    check_readme.py README.md --examples TEST.cpp SECTION [SECTION ...] [--examples ...]

Each ```cpp block in the named "## " sections, in README order, must be the text between a "//  README: begin" line
and the next "//  README: end" line in TEST.cpp, in order, less its indentation.  Lines from a "//  README: pause" line
to the next "//  README: resume" line are left out: the test's own code, run where the README says "...".  Exits 1,
naming the first that differs."""

import argparse
import re
import sys
import textwrap


def readme_blocks(text, sections):
    blocks = []

    for name, body in re.findall(r'^## (.*?)\n(.*?)(?=^## |\Z)', text, re.MULTILINE | re.DOTALL):
        if name in sections:
            blocks += [(name, block.rstrip('\n')) for block in re.findall(r'^```cpp\n(.*?)^```$', body, re.MULTILINE | re.DOTALL)]

    missing = set(sections) - set(re.findall(r'^## (.*?)$', text, re.MULTILINE))

    if missing:
        sys.exit(f'check_readme: no "## {sorted(missing)[0]}" section in the README')

    return blocks


def test_regions(text):
    regions = re.findall(r'^[ \t]*//  README: begin\n(.*?)^[ \t]*//  README: end$', text, re.MULTILINE | re.DOTALL)
    paused = re.compile(r'^[ \t]*//  README: pause\n.*?^[ \t]*//  README: resume\n', re.MULTILINE | re.DOTALL)

    return [textwrap.dedent(paused.sub('', region)).rstrip('\n') for region in regions]


def check(readme, test_path, sections):
    blocks = readme_blocks(readme, sections)

    with open(test_path, encoding='utf-8') as test:
        regions = test_regions(test.read())

    for index, ((section, block), region) in enumerate(zip(blocks, regions), 1):
        if block != region:
            print(f'check_readme: example {index} ("{section}") differs from {test_path}\'s:\n--- README\n{block}\n--- test\n{region}')
            return False

    if len(blocks) != len(regions):
        print(f'check_readme: the README has {len(blocks)} examples for {test_path}, which has {len(regions)}')
        return False

    print(f'OK ({len(blocks)} README examples in {test_path})')
    return True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('readme')
    parser.add_argument('--examples', nargs='+', action='append', required=True, metavar=('TEST', 'SECTION'))
    arguments = parser.parse_args()

    with open(arguments.readme, encoding='utf-8') as readme:
        text = readme.read()

    for test_path, *sections in arguments.examples:
        if not sections:
            sys.exit(f'check_readme: no sections named for {test_path}')

        if not check(text, test_path, sections):
            return 1

    return 0


if __name__ == '__main__':
    sys.exit(main())
