#!/usr/bin/env python3
"""Streaming V8 native callback -> static DFA state lookup.

This is an offline/live-event *adapter*, not an enforcement hook. It does not
pause V8, authorize a transition, or activate kernel policy.

V8 locations are 1-based line/column. Esprima locations are 1-based line,
0-based column. TSV fields: time_ns, tid, callback, script, line, col, function.
"""
import argparse
import json
from pathlib import Path
import sys
from collections import defaultdict


class RuntimeStateMatcher:
    def __init__(self, callsites_path, bitmap_index_path=None, script_alias=None):
        self.root = Path(callsites_path).resolve().parent
        self.manifest = json.loads(Path(callsites_path).read_text())
        self.source = Path(self.manifest.get('source', '')).name
        self.script_alias = script_alias
        self.functions = {f['function_id']: f for f in self.manifest['functions']}
        self.by_line = defaultdict(list)
        for c in self.manifest['callsites']:
            loc = c.get('exact_call_expression_location')
            if not loc:
                continue
            start = loc['start']['line'], loc['start']['column']
            end = loc['end']['line'], loc['end']['column']
            for ln in range(start[0], end[0] + 1):
                self.by_line[ln].append((start, end, c))
        self.bitmaps = {}
        if bitmap_index_path is None:
            bitmap_index_path = self.root / 'bitmap_index.json'
        path = Path(bitmap_index_path)
        if path.exists():
            index = json.loads(path.read_text())
            # Allow either a flat list or an object with a `states` list/dict.
            entries = index if isinstance(index, list) else index.get('states', [])
            if isinstance(entries, dict):
                entries = entries.values()
            for item in entries:
                if 'state_id' in item:
                    self.bitmaps[int(item['state_id'])] = item

    def match(self, *, tid, callback, script, line, column):
        """Return a structured match; never infer authorization from a match."""
        script_name = Path(script).name
        if script_name != (self.script_alias or self.source):
            return {'status': 'other_script', 'tid': str(tid), 'script': script_name}
        # V8 column is 1-based; the static AST column is 0-based.
        pos = (int(line), int(column) - 1)
        hits = [(s, e, c) for s, e, c in self.by_line.get(pos[0], ()) if s <= pos <= e]
        if not hits:
            return {'status': 'no_callsite', 'tid': str(tid), 'script': script_name,
                    'line': int(line), 'column': int(column)}
        # Prefer the narrowest enclosing call expression (nested API calls).
        hits.sort(key=lambda t: (t[0], tuple(-x for x in t[1])), reverse=True)
        c = hits[0][2]
        fid, sid = c['function_id'], c['state_id']
        entry = self.bitmaps.get(sid)
        path = entry.get('bitmap_path') if entry else None
        # Never imply a policy is available without verifying its file.
        available = bool(path and (self.root / path).is_file())
        return {'status': 'matched', 'tid': str(tid), 'callback': callback,
                'script': script_name, 'line': int(line), 'column': int(column),
                'callsite_id': c['callsite_id'], 'function_id': fid,
                'function_name': self.functions[fid]['function_name'],
                'state_id': sid, 'local_state': c['local_state'],
                'api_candidate': c.get('api_candidate'),
                'bitmap_available': available, 'bitmap_path': path if available else None}


def parse_tsv_event(line):
    fields = line.rstrip('\n').split('\t')
    if len(fields) < 6 or fields[0] == 'time_ns':
        return None
    try:
        int(fields[0], 0)
        ln, col = int(fields[4], 0), int(fields[5], 0)
    except ValueError:
        return None
    return dict(tid=fields[1], callback=fields[2], script=fields[3], line=ln, column=col)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('callsites')
    ap.add_argument('--trace', help='Trace TSV; default: stdin (stream)')
    ap.add_argument('--script', help='Override source name for controlled renamed-script tests')
    ap.add_argument('--bitmap-index')
    args = ap.parse_args()
    matcher = RuntimeStateMatcher(args.callsites, args.bitmap_index, args.script)
    stream = open(args.trace, encoding='utf-8') if args.trace else sys.stdin
    try:
        for line in stream:
            event = parse_tsv_event(line)
            if event:
                print(json.dumps(matcher.match(**event)), flush=True)
    finally:
        if args.trace:
            stream.close()


if __name__ == '__main__':
    main()
