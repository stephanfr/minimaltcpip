#!/usr/bin/env python3
# Copyright 2026 Stephan Friedl. All rights reserved.
# Use of this source code is governed by a BSD-style
# license that can be found in the LICENSE file.

"""Checks that the README's TCP examples are the code the tests run: check_readme.py README.md TEST.cpp

Each ```cpp block in the README's "## TCP" section must be, in order, the text between a "//  README: begin" line and
the next "//  README: end" line in the test, less its indentation.  Exits 1, naming the first that differs."""

import re
import sys
import textwrap


def readme_blocks(text):
    section = re.search(r'^## TCP\n(.*?)(?=^## )', text, re.MULTILINE | re.DOTALL)

    if not section:
        sys.exit('check_readme: no "## TCP" section in the README')

    return [block.rstrip('\n') for block in re.findall(r'^```cpp\n(.*?)^```$', section.group(1), re.MULTILINE | re.DOTALL)]


def test_regions(text):
    regions = re.findall(r'^[ \t]*//  README: begin\n(.*?)^[ \t]*//  README: end$', text, re.MULTILINE | re.DOTALL)

    return [textwrap.dedent(region).rstrip('\n') for region in regions]


def main():
    readme_path, test_path = sys.argv[1], sys.argv[2]

    with open(readme_path, encoding='utf-8') as readme, open(test_path, encoding='utf-8') as test:
        blocks = readme_blocks(readme.read())
        regions = test_regions(test.read())

    for index, (block, region) in enumerate(zip(blocks, regions), 1):
        if block != region:
            print(f'check_readme: TCP example {index} differs from the test\'s:\n--- README\n{block}\n--- test\n{region}')
            return 1

    if len(blocks) != len(regions):
        print(f'check_readme: the README has {len(blocks)} TCP examples, the test {len(regions)}')
        return 1

    print(f'OK ({len(blocks)} README examples in {test_path})')
    return 0


if __name__ == '__main__':
    sys.exit(main())
