#!/usr/bin/env python3

import argparse
import re
import shutil
import subprocess
from pathlib import Path


CONTROL_NAMES = {"catch", "for", "if", "switch", "while"}
NON_METHOD_PREFIXES = {"co_await", "co_return", "co_yield", "return", "static_assert"}


def code_mask(source: str) -> str:
    masked = list(source)
    state = "code"
    quote = ""
    index = 0

    while index < len(source):
        char = source[index]
        following = source[index + 1] if index + 1 < len(source) else ""

        if state == "code":
            if char == "/" and following == "/":
                masked[index] = masked[index + 1] = " "
                index += 2
                state = "line_comment"
                continue
            if char == "/" and following == "*":
                masked[index] = masked[index + 1] = " "
                index += 2
                state = "block_comment"
                continue
            if char in ("'", '"'):
                quote = char
                masked[index] = " "
                state = "string"
        elif state == "line_comment":
            if char == "\n":
                state = "code"
            else:
                masked[index] = " "
        elif state == "block_comment":
            if char == "*" and following == "/":
                masked[index] = masked[index + 1] = " "
                index += 2
                state = "code"
                continue
            if char != "\n":
                masked[index] = " "
        elif state == "string":
            if char == "\\":
                masked[index] = " "
                if following:
                    if following != "\n":
                        masked[index + 1] = " "
                    index += 2
                    continue
            elif char == quote:
                masked[index] = " "
                state = "code"
            elif char != "\n":
                masked[index] = " "
        index += 1

    return "".join(masked)


def brace_depth(masked: str, position: int) -> int:
    return masked[:position].count("{") - masked[:position].count("}")


def parenthesis_depth(masked: str, position: int) -> int:
    return masked[:position].count("(") - masked[:position].count(")")


def class_scopes(masked: str) -> list[dict[str, int | str]]:
    scopes = []
    declaration = re.compile(r"\b(class|struct)\s+([A-Za-z_]\w*)[^;{}]*\{")

    for match in declaration.finditer(masked):
        prefix = masked[max(0, match.start() - 12) : match.start()]
        if re.search(r"\benum\s+$", prefix):
            continue

        opening = match.end() - 1
        depth = 1
        closing = opening + 1
        while closing < len(masked) and depth:
            if masked[closing] == "{":
                depth += 1
            elif masked[closing] == "}":
                depth -= 1
            closing += 1

        if depth == 0:
            scopes.append(
                {
                    "start": opening,
                    "end": closing - 1,
                    "depth": brace_depth(masked, opening) + 1,
                    "name": match.group(2),
                }
            )

    return scopes


def method_signatures(source: str) -> list[dict[str, int | str]]:
    masked = code_mask(source)
    scopes = class_scopes(masked)
    signatures = []
    lines = source.splitlines(keepends=True)
    offset = 0
    declaration_name = re.compile(
        r"(?P<prefix>.*?)(?P<name>operator\s*(?:\[\]|\(\)|[^\s(]+)|~?[A-Za-z_]\w*)\s*$"
    )

    for line in lines:
        line_end = offset + len(line)
        code = masked[offset:line_end].rstrip("\r\n")
        original = source[offset:line_end].rstrip("\r\n")
        opening = code.find("(")

        if opening < 0 or original.lstrip().startswith("//"):
            offset = line_end
            continue

        before = code[:opening].strip()
        match = declaration_name.match(before)
        if not match:
            offset = line_end
            continue

        name = " ".join(match.group("name").split())
        prefix = " ".join(match.group("prefix").split())
        if (
            name in CONTROL_NAMES
            or prefix.rstrip().endswith(":")
            or (prefix.split() and prefix.split()[-1] in NON_METHOD_PREFIXES)
        ):
            offset = line_end
            continue

        line_start = offset + len(original) - len(original.lstrip())
        scope_matches = [
            scope
            for scope in scopes
            if scope["start"] < line_start < scope["end"]
            and scope["depth"] == brace_depth(masked, line_start)
        ]
        if not scope_matches:
            offset = line_end
            continue

        scope = min(scope_matches, key=lambda item: int(item["end"]) - int(item["start"]))
        if not prefix and name not in (scope["name"], f"~{scope['name']}") and not name.startswith("operator"):
            offset = line_end
            continue

        opening += offset
        depth = 0
        closing = opening
        while closing < len(masked):
            if masked[closing] == "(":
                depth += 1
            elif masked[closing] == ")":
                depth -= 1
                if depth == 0:
                    break
            closing += 1

        if depth != 0:
            raise ValueError(f"unmatched method parameter list at line {source.count(chr(10), 0, opening) + 1}")

        suffix_end = source.find("\n", closing)
        if suffix_end < 0:
            suffix_end = len(source)

        signatures.append(
            {
                "start": offset,
                "open": opening,
                "close": closing,
                "end": suffix_end,
                "prefix": prefix,
                "name": name,
                "scope": int(scope["start"]),
            }
        )
        offset = line_end

    return signatures


def split_parameters(source: str, masked: str) -> list[str]:
    if not source.strip():
        return []

    segments = []
    start = 0
    parens = angles = brackets = braces = 0

    for index, char in enumerate(masked):
        if char == "(":
            parens += 1
        elif char == ")":
            parens -= 1
        elif char == "<":
            angles += 1
        elif char == ">":
            angles = max(0, angles - 1)
        elif char == "[":
            brackets += 1
        elif char == "]":
            brackets -= 1
        elif char == "{":
            braces += 1
        elif char == "}":
            braces -= 1
        elif char == "," and parens == angles == brackets == braces == 0:
            segments.append(source[start:index].strip())
            start = index + 1

    segments.append(source[start:].strip())
    return segments


def normalize_parameter(parameter: str) -> tuple[str, str] | None:
    parameter = " ".join(parameter.split())
    if not parameter or parameter == "void":
        return None

    default_index = parameter.find("=")
    default = ""
    declaration = parameter
    if default_index >= 0:
        declaration = parameter[:default_index].rstrip()
        default = " = " + parameter[default_index + 1 :].strip()

    match = re.match(
        r"(?P<type>.+?)[ \t]+(?P<name>[A-Za-z_]\w*(?:\s*\[[^\]]*\])*)$",
        declaration,
    )
    if not match:
        return None

    type_name = " ".join(match.group("type").split())
    name = " ".join(match.group("name").split()) + default
    return type_name, name


def visual_width(text: str, tab_width: int = 4) -> int:
    width = 0
    for char in text:
        width = width + tab_width - width % tab_width if char == "\t" else width + 1
    return width


def format_method_parameters(
    source: str, signature: dict[str, int | str], name_column: int
) -> str:
    opening = int(signature["open"])
    closing = int(signature["close"])
    parameters_text = source[opening + 1 : closing]
    parameters_mask = code_mask(parameters_text)
    parameters = split_parameters(parameters_text, parameters_mask)
    if not parameters:
        return ""

    formatted = [normalize_parameter(parameter) for parameter in parameters]
    named_types = [item[0] for item in formatted if item]
    parameter_name_column = max((len(item) for item in named_types), default=0) + 8
    rendered = []
    for parameter, item in zip(parameters, formatted):
        if item:
            type_name, name = item
            rendered.append(type_name + " " * (parameter_name_column - len(type_name)) + name)
        else:
            rendered.append(" ".join(parameter.split()))

    first_parameter_column = name_column + 1
    if len(rendered) == 1:
        return " " + rendered[0] + " "

    continuation = " " * first_parameter_column
    return (
        " "
        + rendered[0]
        + ",\n"
        + "".join(continuation + item + ",\n" for item in rendered[1:-1])
        + continuation
        + rendered[-1]
        + " "
    )


def format_methods(source: str) -> str:
    signatures = method_signatures(source)
    if not signatures:
        return source

    groups: dict[int, list[dict[str, int | str]]] = {}
    for signature in signatures:
        groups.setdefault(int(signature["scope"]), []).append(signature)

    replacements = []
    for group in groups.values():
        return_type_width = max((len(str(item["prefix"])) for item in group), default=0)

        for signature in group:
            prefix = str(signature["prefix"])
            name = str(signature["name"])
            start = int(signature["start"])
            opening = int(signature["open"])
            closing = int(signature["close"])
            end = int(signature["end"])
            indent = source[start : start + len(source[start:opening]) - len(source[start:opening].lstrip())]
            head = indent + prefix

            if prefix:
                head += " " * (return_type_width - len(prefix) + 1)
            head += name + "("
            name_column = visual_width(head)
            parameters = format_method_parameters(source, signature, name_column)
            suffix = source[closing + 1 : end]
            replacements.append((start, end, head + parameters + ")" + suffix))

    for start, end, replacement in sorted(replacements, reverse=True):
        source = source[:start] + replacement + source[end:]

    return source


def member_declaration(line: str, masked_line: str) -> tuple[str, str, str] | None:
    code = masked_line.rstrip("\r\n")
    original = line.rstrip("\r\n")
    if not code.strip() or "(" in code or code.lstrip().startswith(
        ("class ", "enum ", "friend ", "struct ", "typedef ", "using ")
    ):
        return None

    angle = brackets = 0
    marker = len(code)
    for index, char in enumerate(code):
        if char == "<":
            angle += 1
        elif char == ">":
            angle = max(0, angle - 1)
        elif char == "[":
            brackets += 1
        elif char == "]":
            brackets -= 1
        elif angle == brackets == 0 and char in "=;{":
            marker = index
            break

    lhs = code[:marker].rstrip()
    match = re.match(r"(?P<type>.*\S)[ \t]+(?P<name>[A-Za-z_]\w*)$", lhs)
    if not match:
        return None

    indentation = original[: len(original) - len(original.lstrip())]
    trailing = original[marker:]
    if trailing.startswith("="):
        trailing = " " + trailing
    return indentation, " ".join(match.group("type").split()), match.group("name") + trailing


def format_members(source: str) -> str:
    masked = code_mask(source)
    scopes = class_scopes(masked)
    lines = source.splitlines(keepends=True)
    mask_lines = masked.splitlines(keepends=True)
    offsets = []
    position = 0
    for line in lines:
        offsets.append(position)
        position += len(line)

    entries: dict[int, list[tuple[int, tuple[str, str, str]]]] = {}
    for index, (line, mask_line, start) in enumerate(zip(lines, mask_lines, offsets)):
        scope_matches = [
            scope
            for scope in scopes
            if scope["start"] < start < scope["end"]
            and scope["depth"] == brace_depth(masked, start)
        ]
        if not scope_matches or parenthesis_depth(masked, start) != 0:
            continue
        scope = min(scope_matches, key=lambda item: int(item["end"]) - int(item["start"]))
        member = member_declaration(line, mask_line)
        if member:
            entries.setdefault(int(scope["start"]), []).append((index, member))

    replacements: dict[int, str] = {}
    for declarations in entries.values():
        groups: list[list[tuple[int, tuple[str, str, str]]]] = []
        for entry in declarations:
            if not groups or entry[0] != groups[-1][-1][0] + 1:
                groups.append([entry])
            else:
                groups[-1].append(entry)

        for group in groups:
            name_column = max(len(item[1][1]) for item in group) + 8
            for line_index, (indentation, type_name, name_and_tail) in group:
                name = re.match(r"[A-Za-z_]\w*", name_and_tail)
                if not name:
                    continue
                member_name = name.group(0)
                tail = name_and_tail[len(member_name) :]
                newline = "\n" if lines[line_index].endswith("\n") else ""
                replacements[line_index] = (
                    indentation
                    + type_name
                    + " " * (name_column - len(type_name))
                    + member_name
                    + tail
                    + newline
                )

    return "".join(replacements.get(index, line) for index, line in enumerate(lines))


def add_method_spacing(source: str) -> str:
    signatures = method_signatures(source)
    groups: dict[int, list[dict[str, int | str]]] = {}
    for signature in signatures:
        groups.setdefault(int(signature["scope"]), []).append(signature)

    lines = source.splitlines()
    insert_before: set[int] = set()
    for group in groups.values():
        for signature in group[1:]:
            line_index = source.count("\n", 0, int(signature["start"]))
            comment_start = line_index
            while comment_start > 0 and lines[comment_start - 1].lstrip().startswith(("//", "/*", "*", "*/")):
                comment_start -= 1

            if comment_start == 0 or not lines[comment_start - 1].strip():
                continue
            if lines[comment_start - 1].strip() in {"public:", "protected:", "private:", "{"}:
                continue
            insert_before.add(comment_start)

    if not insert_before:
        return source

    output = []
    for index, line in enumerate(lines):
        if index in insert_before:
            output.append("")
        output.append(line)
    return "\n".join(output) + ("\n" if source.endswith("\n") else "")


def tighten_constructor_initializers(source: str) -> str:
    lines = source.splitlines()
    output = []

    for index, line in enumerate(lines):
        if (
            line.strip()
            or not output
            or index + 1 == len(lines)
            or not output[-1].rstrip().endswith(")")
            or not lines[index + 1].lstrip().startswith(":")
        ):
            output.append(line)

    return "\n".join(output) + ("\n" if source.endswith("\n") else "")


def trailing_comment_position(line: str, masked_line: str) -> int | None:
    for position in range(len(line) - 1):
        if line[position : position + 2] == "//" and masked_line[position : position + 2] == "  ":
            if masked_line[:position].strip():
                return position
            return None
    return None


def align_trailing_comments(source: str) -> str:
    lines = source.splitlines(keepends=True)
    masked_source = code_mask(source)
    masked_lines = masked_source.splitlines(keepends=True)
    blocks: list[list[int]] = []
    current: list[int] = []
    current_depth: tuple[int, int] | None = None
    offset = 0

    for index, (line, masked_line) in enumerate(zip(lines, masked_lines)):
        code = masked_line.rstrip("\r\n").strip()
        depth = (brace_depth(masked_source, offset), parenthesis_depth(masked_source, offset))
        is_directive = code.startswith("#")
        is_brace = code in {"{", "}", "};"}
        can_group = bool(code) and not is_directive and not is_brace and depth[1] == 0

        if not can_group or (current and depth != current_depth):
            if current:
                blocks.append(current)
            current = []
            current_depth = None

        if can_group:
            current.append(index)
            current_depth = depth

        offset += len(line)

    if current:
        blocks.append(current)

    replacements: dict[int, str] = {}
    for block in blocks:
        comments = [
            (index, trailing_comment_position(lines[index], masked_lines[index]))
            for index in block
        ]
        comments = [(index, position) for index, position in comments if position is not None]
        if not comments:
            continue

        target_column = max(
            visual_width(masked_lines[index].rstrip("\r\n").rstrip())
            for index in block
        ) + 8

        for index, position in comments:
            line = lines[index]
            newline = "\n" if line.endswith("\n") else ""
            comment = line[position:].rstrip("\r\n")
            code = line[:position].rstrip()
            code_width = visual_width(code)
            padding = ""
            column = code_width
            while column + 4 - column % 4 <= target_column:
                tab_width = 4 - column % 4
                padding += "\t"
                column += tab_width
            padding += " " * (target_column - column)
            replacements[index] = code + padding + comment + newline

    return "".join(replacements.get(index, line) for index, line in enumerate(lines))


def format_file(path: Path, clang_format: str) -> None:
    subprocess.run([clang_format, "-i", str(path)], check=True)
    source = path.read_text()
    source = format_methods(source)
    source = format_members(source)
    source = add_method_spacing(source)
    source = tighten_constructor_initializers(source)
    source = align_trailing_comments(source)
    path.write_text(source)


def main() -> None:
    parser = argparse.ArgumentParser(description="Apply clang-format and declaration alignment.")
    parser.add_argument("files", nargs="+", type=Path)
    parser.add_argument("--clang-format", default="clang-format")
    arguments = parser.parse_args()

    clang_format = shutil.which(arguments.clang_format)
    if clang_format is None:
        parser.error(f"clang-format executable not found: {arguments.clang_format}")

    for path in arguments.files:
        if not path.is_file():
            parser.error(f"not a file: {path}")
        format_file(path, clang_format)


if __name__ == "__main__":
    main()
