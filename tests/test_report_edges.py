"""Edge tests for the text and markdown reporters."""

from __future__ import annotations

from dataclasses import replace

from syscall_tracer.model import ProcessScore
from syscall_tracer.report import render_markdown, render_text
from syscall_tracer.rules import load_rules
from tests.helpers import analyze_file


def test_render_text_without_processes() -> None:
    rules = load_rules()
    analysis = analyze_file("clean.trace", rules)
    empty = replace(analysis, processes=[])
    text = render_text(empty, rules)
    assert "  none" in text


def test_render_markdown_skips_process_without_findings() -> None:
    rules = load_rules()
    analysis = analyze_file("multi.trace", rules)
    fake = ProcessScore(pid=999, tids=[], score=0, severity="none", findings=0)
    filtered = replace(analysis, processes=[fake])
    md = render_markdown(filtered, rules)
    assert "999" not in md
