"""Build deterministic, provisional application-wide IDs from per-function policies.

Optionally use an Esprima AST (ast.js output) to distinguish individual API
CallExpression ranges inside CFG nodes.  Does not claim V8 event coverage.
"""
import argparse
import json
import re
from collections import defaultdict
from pathlib import Path


def state_order(state_id):
    match = re.fullmatch(r'q(\d+)', state_id)
    return (0, int(match.group(1))) if match else (1, state_id)


def loc_tuple(location):
    try:
        a, b = location['start'], location['end']
        return ((int(a['line']), int(a['column'])), (int(b['line']), int(b['column'])))
    except (KeyError, TypeError, ValueError):
        return None


def contains(outer, inner):
    a, b = loc_tuple(outer) or (None, None)
    c, d = loc_tuple(inner) or (None, None)
    return a is not None and c is not None and a <= c and d <= b


def member_name(callee):
    if not isinstance(callee, dict):
        return None
    if callee.get('type') == 'Identifier':
        return callee.get('name')
    if callee.get('type') == 'MemberExpression':
        obj, prop = member_name(callee.get('object')), callee.get('property')
        if callee.get('computed'):
            # Literal properties only; dynamic access is not resolved.
            name = prop.get('value') if isinstance(prop, dict) and prop.get('type') == 'Literal' else None
        else:
            name = prop.get('name') if isinstance(prop, dict) and prop.get('type') == 'Identifier' else None
        if obj and isinstance(name, str):
            return f'{obj}.{name}'
    return None


def collect_function_calls(ast):
    """Return top-level named function -> CallExpressions; do not descend into nested functions."""
    result = defaultdict(list)

    def walk(obj, target):
        if isinstance(obj, list):
            for item in obj:
                walk(item, target)
            return
        if not isinstance(obj, dict):
            return
        kind = obj.get('type')
        if kind in {'FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression'}:
            return  # nested function body must not be credited to enclosing function
        if kind == 'CallExpression':
            name = member_name(obj.get('callee'))
            if name and obj.get('loc'):
                result[target].append({'api': name, 'location': obj['loc']})
        for key, value in obj.items():
            if key not in {'loc', 'range'}:
                walk(value, target)

    body = ast.get('body', [])
    for node in body:
        if not isinstance(node, dict):
            continue
        if node.get('type') == 'FunctionDeclaration':
            name = (node.get('id') or {}).get('name')
            if name:
                walk(node.get('body'), name)
        else:
            walk(node, 'global')
    for calls in result.values():
        calls.sort(key=lambda x: (loc_tuple(x['location']), x['api']))
    return result


def collect_manifest(policies_root: Path, source: str, ast=None):
    policies_root = Path(policies_root)
    policy_files = sorted(policies_root.rglob('policy.json'),
                          key=lambda p: p.relative_to(policies_root).as_posix())
    if not policy_files:
        raise ValueError(f'No policy.json files found under {policies_root}')

    calls_by_function = collect_function_calls(ast) if ast is not None else {}
    manifest = {
        'schema_version': 2,
        'source': source,
        'scope': 'discovered_policies_only',
        'matching_status': 'static_ast_ranges_not_v8_verified' if ast is not None else 'missing_ast',
        'functions': [], 'states': [], 'callsites': [], 'warnings': [],
    }
    next_state_id = next_callsite_id = 0

    for function_id, policy_path in enumerate(policy_files):
        policy = json.loads(policy_path.read_text(encoding='utf-8'))
        function_name = policy.get('name', policy_path.parent.name)
        states = policy['states']
        id_map = {}
        for local_id in sorted(states, key=state_order):
            id_map[local_id] = next_state_id
            next_state_id += 1
        initial = policy['initial_state']
        if initial not in id_map:
            raise ValueError(f'Unknown initial state {initial} in {policy_path}')
        manifest['functions'].append({
            'function_id': function_id,
            'function_name': function_name,
            'policy_path': policy_path.relative_to(policies_root).as_posix(),
            'initial_state_id': id_map[initial],
        })
        # Assign each AST call to the smallest enclosing non-structural CFG node.
        # Only calls with a corresponding API candidate in that state qualify.
        assignments = defaultdict(list)
        for call in calls_by_function.get(function_name, []):
            matching = []
            for local_id, state in states.items():
                if state.get('state_class') == 'structural' or state.get('node_type') in {'entry', 'exit', 'exception', 'exceptional-exit'}:
                    continue
                if call['api'] not in state.get('apis', []):
                    continue
                location = state.get('location')
                if contains(location, call['location']):
                    span = loc_tuple(location)
                    # Narrowest source span wins; if ambiguous, do not silently assign.
                    matching.append((span, local_id))
            if matching:
                # Inner enclosed intervals sort after enclosing intervals by their start.
                # Choose range enclosed by all other candidates, if unique.
                innermost = [(span, local_id) for span, local_id in matching
                             if all(other == span or (other[0] <= span[0] and span[1] <= other[1])
                                    for other, _ in matching)]
                if len(innermost) == 1:
                    assignments[(innermost[0][1], call['api'])].append(call['location'])
                else:
                    manifest['warnings'].append(f'Ambiguous enclosing state for {function_name}/{call["api"]} at {call["location"]}')
            else:
                manifest['warnings'].append(f'No matching CFG state for AST call {function_name}/{call["api"]} at {call["location"]}')

        for local_id in sorted(states, key=state_order):
            state = states[local_id]
            manifest['states'].append({
                'state_id': id_map[local_id], 'function_id': function_id,
                'local_state': local_id, 'state_class': state.get('state_class'),
                'mapping_status': state.get('mapping_status'),
            })
            for api in sorted(set(state.get('apis', []))):
                exact_locations = assignments.get((local_id, api), [])
                if not exact_locations:
                    exact_locations = [None]
                for exact in exact_locations:
                    manifest['callsites'].append({
                        'callsite_id': next_callsite_id,
                        'function_id': function_id,
                        'state_id': id_map[local_id], 'local_state': local_id,
                        'api_candidate': api,
                        'enclosing_cfg_node_location': state.get('location'),
                        'exact_call_expression_location': exact,
                        'match_status': ('exact_ast_syntax_not_v8_verified' if exact
                                         else 'unmatched_exact_ast_location'),
                    })
                    next_callsite_id += 1
                if not assignments.get((local_id, api)):
                    manifest['warnings'].append(f'No exact call range for {function_name}/{local_id}/{api}')

    manifest['counts'] = {
        'functions': len(manifest['functions']), 'states': len(manifest['states']),
        'api_candidates': len(manifest['callsites']),
        'exact_call_ranges': sum(c['exact_call_expression_location'] is not None for c in manifest['callsites']),
    }
    manifest['warnings'].append('Call-site IDs are build-specific, and AST syntax is not proof of a V8 native event')
    manifest['warnings'].append('Only discovered top-level function policies are covered; global/nested/dynamic code may be absent')
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--policies', type=Path, required=True)
    parser.add_argument('--source', required=True)
    parser.add_argument('--ast', type=Path, help='Esprima AST generated by source_to_apis/ast.js')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    ast = json.loads(args.ast.read_text(encoding='utf-8')) if args.ast else None
    result = collect_manifest(args.policies, args.source, ast=ast)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print('Generated:', args.output)
    print('Counts:', result['counts'])
    for warning in result['warnings']:
        print('WARNING:', warning)


if __name__ == '__main__':
    main()