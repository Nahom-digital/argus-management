"""Static checks for the file browser search and multi-select UI.

No browser and no database. Search, selection and bulk delete are wiring that
only the JavaScript can show, so these assertions read management.js and
dash.css the way the other static tests do: one small function at a time, and
no request is ever made.
"""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def _fn(js, name):
    """The body of one top level function, up to the next declaration.

    Every function in this file starts at column 0, so a line that opens a
    new one is a safe end marker even when it is an async function.
    """
    start = js.index("function " + name + "(")
    match = re.search(r"\n(?:async )?function ", js[start + 1:])
    end = start + 1 + match.start() if match else len(js)
    return js[start:end]


def test_search_is_wired_to_a_client_side_filter():
    js = _read("static_mgmt", "management.js")
    search = _fn(js, "fbSearchHtml")
    assert 'type="search"' in search
    assert 'placeholder="Search this folder"' in search
    assert 'aria-label="Search this folder"' in search
    assert 'oninput="fbOnSearch(this.value)"' in search
    assert 'onkeydown="fbSearchKey(event)"' in search
    assert "fb-search-count" in search
    assert "fb-search-clear" in search

    apply_filter = _fn(js, "fbApplyFilter")
    assert "querySelectorAll('.fb-row[data-path]')" in apply_filter
    assert "toLowerCase()" in apply_filter
    assert "indexOf(needle)" in apply_filter
    assert "row.hidden" in apply_filter
    assert " of ${rows.length}" in apply_filter
    assert "No files match" in apply_filter
    # Filtering the rows already on screen must not become a request.
    assert "api(" not in apply_filter
    assert "fetch(" not in apply_filter

    key = _fn(js, "fbSearchKey")
    assert "Escape" in key
    assert "fbClearSearch()" in key

    browse = _fn(js, "browseDir")
    assert browse.index("fbSearchHtml()") < browse.index("fbClipBar()")
    assert browse.index("fbSearchHtml()") < browse.index("fb-hint")
    assert 'id="fb-search-empty"' in browse
    assert "fbApplyFilter()" in browse


def test_the_row_menu_offers_select_and_a_selection_bar():
    js = _read("static_mgmt", "management.js")
    menu = _fn(js, "fbOpenMenu")
    assert "fbMenuBtn('select','Select','ic-check')" in menu

    action = _fn(js, "fbRunAction")
    assert "action==='select'" in action
    assert "fbSelEnter(target)" in action

    enter = _fn(js, "fbSelEnter")
    assert "_fbSelOn=true" in enter
    assert "_fbSel.add(entry.path)" in enter

    bar = _fn(js, "fbSelBarHtml")
    for label in ("0 selected", "Select all", "Clear", "Exit select"):
        assert label in bar, label

    sprite = _read("static_mgmt", "sprite.html")
    assert 'id="ic-check"' in sprite


def test_the_selection_menu_is_bulk_aware_and_keeps_the_clipboard_single():
    js = _read("static_mgmt", "management.js")
    menu = _fn(js, "fbOpenSelMenu")
    for action in ("bulk-download", "bulk-delete", "bulk-props",
                   "exit-select", "refresh"):
        assert action in menu, action
    assert "Copy (one item only)" in menu
    assert "Cut (one item only)" in menu
    # Single target actions stay out of the multi menu.
    for single in ("'rename'", "'paste'", "'mkdir'", "'open'"):
        assert single not in menu, single

    bulk = _fn(js, "fbSelEntries")
    assert "fbRowEntry(row)" in bulk


def test_bulk_delete_loops_and_skips_rows_that_cannot_be_deleted():
    js = _read("static_mgmt", "management.js")
    delete = _fn(js, "fbSelDelete")
    assert "entries.filter(fbCanDelete)" in delete
    assert "targets.map(entry=>entry.path)" in delete
    assert "uiConfirm(" in delete
    assert "could not be deleted" in delete
    assert "browseDir(_fbPath)" in delete
    assert "fbSelReset()" in delete

    loop = _fn(js, "fbDeleteMany")
    assert "for(const path of paths)" in loop
    assert "method:'DELETE'" in loop
    assert "JSON.stringify({path:path})" in loop
    assert "_fbClip.path===path" in loop

    single = _fn(js, "fbDelete")
    assert "fbDeleteUrl()" in single
    assert "fbDeleteUrl()" in loop


def test_navigation_drops_the_query_and_the_selection():
    js = _read("static_mgmt", "management.js")
    browse = _fn(js, "browseDir")
    assert "_fbQuery=''" in browse
    assert "fbSelReset()" in browse

    reset = _fn(js, "fbSelReset")
    assert "_fbSel.clear()" in reset
    assert "_fbSelOn=false" in reset
    assert "_fbSelAnchor=null" in reset

    # A refresh re-enters browseDir, so it clears both as well.
    action = _fn(js, "fbRunAction")
    assert "action==='refresh'" in action
    assert "browseDir(_fbPath)" in action


def test_selection_and_search_styles_use_theme_tokens():
    css = _read("static_mgmt", "dash.css")
    for selector in (".fb-search", ".fb-search-clear", ".fb-selbar",
                     ".fb-selbtn", ".fb-row.selected", ".fb-check"):
        assert selector in css, selector

    match = re.search(r"\.fb-row\.selected\s*\{([^}]*)\}", css)
    assert match, "the selected row has no rule"
    assert "var(--accent)" in match.group(1)
    assert "#" not in match.group(1)

    check = re.search(r"\.fb-check\s*\{([^}]*)\}", css)
    assert check, "the check indicator has no rule"
    body = check.group(1)
    for token in ("var(--gray-300)", "var(--white)"):
        assert token in body, token
    on = re.search(r"\n  \.fb-row\.selected \.fb-check \{([^}]*)\}", css)
    assert on, "the checked indicator has no rule"
    assert "var(--accent)" in on.group(1)

    # The row is display:flex, so the hidden attribute needs its own rule.
    assert ".fb-row[hidden]" in css
    assert ".fb-selbar[hidden]" in css
