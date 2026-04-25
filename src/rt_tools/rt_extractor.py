from __future__ import annotations
import re
import string
from collections import Counter
RT_START_PATTERN = re.compile(r"rt_")
SEPARATOR_RUN_PATTERN = re.compile(r"[^A-Za-z0-9\s]{3,}")
RT_ALLOWED_CHARS = set(string.ascii_letters + string.digits + "._-")

def detect_repeated_separators(line: str) -> set[str]:
    counts = Counter(match.group(0) for match in SEPARATOR_RUN_PATTERN.finditer(line))
    return {separator for separator, count in counts.items() if count >= 2}

def normalize_repeated_separators(line: str) -> str:
    normalized_line = line
    for separator in sorted(detect_repeated_separators(line), key=len, reverse=True):
        normalized_line = normalized_line.replace(separator, " ")
    return normalized_line

def extract_rts_from_line(line: str) -> list[str]:
    normalized_line = normalize_repeated_separators(line)
    separator_runs = {
        match.start(): match.group(0)
        for match in SEPARATOR_RUN_PATTERN.finditer(normalized_line)
    }
    results: list[str] = []
    for match in RT_START_PATTERN.finditer(normalized_line):
        start = match.start()
        end = start
        while end < len(normalized_line):
            separator = separator_runs.get(end)
            if separator and end > start:
                break
            if normalized_line[end] in RT_ALLOWED_CHARS:
                end += 1
                continue
            break
        token = normalized_line[start:end]
        if token != "rt_":
            results.append(token)
    return results

def extract_rts_from_text(text: str) -> list[str]:
    results: list[str] = []
    for line in text.splitlines():
        results.extend(extract_rts_from_line(line))
    return results

def extract_rts(text: str) -> list[str]:
    return extract_rts_from_text(text)
