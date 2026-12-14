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


class ThreadStateTracker:
    """Track active native API contexts independently for each TID."""

    def __init__(self):
        self.stacks = {}

 
    def enter(self, match):
        tid = str(match["tid"])
        stack = self.stacks.setdefault(tid, [])
    
        # Preserve unmatched callback contexts for correct nesting.
        # An unmatched context must never authorize a syscall policy.
        stack.append(match)
    
        return {
            "event": "entry",
            "tid": tid,
            "status": match["status"],
            "state_id": match.get("state_id"),
            "depth": len(stack),
        }



    def exit(self, tid, callback):
        tid = str(tid)
        stack = self.stacks.get(tid)
    
        if not stack:
            raise ValueError(f"Exit without entry on TID {tid}")
    
        current = stack[-1]
    
        if current["callback"] != callback:
            raise ValueError(
                f"Callback mismatch on TID {tid}: "
                f"expected {current['callback']}, got {callback}"
            )
    
        completed = stack.pop()
        previous = stack[-1] if stack else None
    
        if not stack:
            del self.stacks[tid]
    
        return {
            "event": "exit",
            "tid": tid,
            "completed_state_id": completed.get("state_id"),
            "restored_state_id": (
                previous.get("state_id") if previous else None
            ),
            "depth": len(stack),
        }


    
    
    def process_event(self, event, matcher):
        """Process a native API entry or exit event."""

        event_type = event["event"].lower()

        if event_type == "entry":
            match = matcher.match(
                tid=event["tid"],
                callback=event["callback"],
                script=event["script"],
                line=event["line"],
                column=event["column"],
            )
            match["callback"] = event["callback"]
            return self.enter(match)

        if event_type == "exit":
            return self.exit(
                event["tid"],
                event["callback"],
            )

        raise ValueError(
            f"Unknown event type: {event_type}"
        )






def parse_tsv_event(line):
    """Parse legacy, raw probe, or resolved entry/exit traces."""

    import re

    # Split on tabs or multiple spaces, preserving spaces
    # inside C++ callback names.
    fields = re.split(r"\t+| {2,}", line.strip())

    if not fields or fields[0] in ("time_ns", "# time_ns"):
        return None

    try:
        int(fields[0], 0)
    except ValueError:
        return None

    # Femke's resolved entry/exit format:
    # time_ns pid tid kind callback script line col function
    if len(fields) >= 8 and fields[3].lower() in ("enter", "exit"):
        kind = fields[3].lower()

        event = {
            "event": "entry" if kind == "enter" else "exit",
            "tid": fields[2],
            "callback": fields[4],
        }

        if kind == "enter":
            try:
                event.update({
                    "script": fields[5],
                    "line": int(fields[6], 0),
                    "column": int(fields[7], 0),
                })
            except (ValueError, IndexError):
                return None

        return event

    # Raw tracer format:
    # time_ns event pid tid ip rdi rsi rdx rcx r8
    if len(fields) >= 10 and fields[1] in ("ENTRY", "EXIT"):
        return {
            "event": fields[1].lower(),
            "tid": fields[3],
            "pid": fields[2],
            "ip": fields[4],
            "callback_address": fields[5],
        }

    # Legacy resolved format:
    # time_ns tid callback script line column
    if len(fields) >= 6:
        try:
            ln = int(fields[4], 0)
            col = int(fields[5], 0)
        except ValueError:
            return None

        return {
            "tid": fields[1],
            "callback": fields[2],
            "script": fields[3],
            "line": ln,
            "column": col,
        }

    return None



def parse_stream_event(line):
    """Parse legacy TSV or new ENTRY/EXIT events."""
    line = line.strip()

    if not line:
        return None

    if line.startswith("{"):
        event = json.loads(line)

        if event.get("event") not in ("entry", "exit"):
            raise ValueError("Expected an entry or exit event")

        return event

    event = parse_tsv_event(line)

    if event is None:
        return None

    # Legacy V8 traces have no event type.
    # Treat them as standalone matches, not stack entries.
    if "event" not in event:
        event["event"] = "legacy"

    return event




def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('callsites')
    ap.add_argument('--trace', help='Trace file; default: stdin')
    ap.add_argument('--script', help='Override source name')
    ap.add_argument('--bitmap-index')

    args = ap.parse_args()

    matcher = RuntimeStateMatcher(
        args.callsites,
        args.bitmap_index,
        args.script
    )

    tracker = ThreadStateTracker()

    stream = (
        open(args.trace, encoding='utf-8')
        if args.trace else sys.stdin
    )

    try:
        for line in stream:
            try:
                event = parse_stream_event(line)

                if event is None:
                    continue

                if event["event"] == "legacy":
                    event.pop("event")
                    result = matcher.match(**event)

                else:
                        
                    if event["event"] in ("entry", "exit") and "callback" not in event:
                        raise ValueError(
                            "Raw probe event requires callback/source resolution "
                            "before DFA state tracking"
                        )

                    result = tracker.process_event(
                        event, matcher
                    )

                print(json.dumps(result), flush=True)

            except (ValueError, KeyError, TypeError) as error:
                print(
                    json.dumps({
                        "status": "error",
                        "message": str(error)
                    }),
                    flush=True
                )
    finally:
        if args.trace:
            stream.close()



if __name__ == '__main__':
    main()
